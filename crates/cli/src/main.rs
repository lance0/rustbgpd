#![deny(unsafe_code)]
#![deny(clippy::all)]
// The CLI calls no deprecated RPC: bounded page RPCs replace every deprecated
// whole-table read. `forbid` would also refuse the `allow` that clap's derives
// emit, so a test in `connection.rs` refuses a local `allow` or `expect`.
#![deny(deprecated)]

mod commands;
mod connection;
#[cfg(unix)]
#[path = "../../api/src/credential_file.rs"]
#[allow(
    dead_code,
    reason = "doctor judges metadata only; the daemon-side open path is shared source, used by its own tests here"
)]
mod credential_file;
mod error;
mod grpc_size;
#[cfg(target_os = "linux")]
#[path = "../../../src/host_ipv6.rs"]
mod host_ipv6;
#[path = "../../api/src/neighbor_observation.rs"]
mod neighbor_observation;
mod output;
mod pager;
#[cfg(test)]
mod test_support;
mod tui;

pub mod proto {
    #![allow(
        clippy::large_enum_variant,
        reason = "generated protobuf types preserve the wire schema"
    )]

    tonic::include_proto!("rustbgpd.v1");
}

use crate::connection::{TlsOptions, connect_with_tls};
use crate::error::CliError;
use crate::output::parse_family;
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use clap_complete::{Generator, Shell};
use rustbgpctl::ribdiff_snapshot::parse_community_str;
use std::path::PathBuf;

use pager::PagerMode;

const BINARY_NAME: &str = "rbgp";

fn parse_route_limit(value: &str) -> Result<u32, String> {
    let limit = value
        .parse::<u32>()
        .map_err(|_| "route limit must be an integer from 1 through 1000".to_string())?;
    if !(1..=1000).contains(&limit) {
        return Err("route limit must be from 1 through 1000".to_string());
    }
    Ok(limit)
}

/// `--limit` counts rows; everything is spelled `--all`, never 0.
fn parse_limit_or_all(value: &str) -> Result<u32, String> {
    match value.parse::<u32>() {
        Ok(0) => Err("0 is not a limit; use --all to request everything".to_string()),
        Ok(limit) => Ok(limit),
        Err(_) => Err("limit must be a positive integer".to_string()),
    }
}

fn parse_nonzero_asn(value: &str) -> Result<u32, String> {
    let asn = value
        .parse::<u32>()
        .map_err(|_| "ASN must be a canonical unsigned decimal integer".to_string())?;
    if asn == 0 {
        return Err("ASN 0 is not valid for AS-path membership".to_string());
    }
    if asn.to_string() != value {
        return Err("ASN must use canonical unsigned decimal notation".to_string());
    }
    Ok(asn)
}

/// `ListRoutesRequest.origin_asn = 0` means "no origin filter" in the API,
/// so an explicit `--origin-asn 0` must fail rather than widen a listing.
fn parse_origin_asn(value: &str) -> Result<u32, String> {
    let asn = value
        .parse::<u32>()
        .map_err(|_| "origin ASN must be an unsigned 32-bit integer".to_string())?;
    if asn == 0 {
        return Err(
            "origin ASN 0 is not a filter; omit --origin-asn to match every origin".to_string(),
        );
    }
    Ok(asn)
}

/// An empty address selects every peer or the global chain on the daemon, so
/// a scope-selecting `--neighbor` must name one.
fn parse_scope_neighbor(value: &str) -> Result<String, String> {
    if value.trim().is_empty() {
        return Err("neighbor address must not be empty".to_string());
    }
    Ok(value.to_string())
}

fn parse_lookup_target(value: &str) -> Result<String, String> {
    output::parse_prefix(value)?;
    Ok(value.to_string())
}

/// `rib add --origin` takes the names every output prints; the numeric codes
/// stay accepted as-is and the daemon validates their range.
fn parse_origin(value: &str) -> Result<u32, String> {
    match value.to_ascii_lowercase().as_str() {
        "igp" => Ok(0),
        "egp" => Ok(1),
        "incomplete" => Ok(2),
        _ => value
            .parse()
            .map_err(|_| "origin must be igp, egp, incomplete, or a number".to_string()),
    }
}

/// Each value has one spelling, the one output echoes. A value that differs
/// from an accepted spelling only in `-` vs `_` is a usage error naming that
/// spelling; any other value passes through to the command's own validation,
/// so an unknown value keeps its exit code.
fn reject_case_variant(value: &str, accepted: impl Fn(&str) -> bool) -> Result<String, String> {
    if !accepted(value) {
        for spelling in [value.replace('-', "_"), value.replace('_', "-")] {
            if spelling != value && accepted(&spelling) {
                return Err(format!("`{value}` was removed; use `{spelling}`"));
            }
        }
    }
    Ok(value.to_owned())
}

/// `--family`: every spelling the shared family parser accepts, case variants refused.
fn family_value(value: &str) -> Result<String, String> {
    reject_case_variant(value, |family| output::canonical_family(family).is_some())
}

fn ignore_attribute_value(value: &str) -> Result<String, String> {
    reject_case_variant(value, |name| {
        commands::diff::IGNORABLE_ATTRIBUTES.contains(&name)
    })
}

fn snapshot_view_value(value: &str) -> Result<String, String> {
    reject_case_variant(value, |view| {
        ["adj-rib-out-capture", "loc-rib", "adj-rib-in"].contains(&view)
    })
}

/// `--type` event filters: refuses a case variant of any name the event
/// parser accepts, aliases included, and lists the scope's canonical names for
/// help and completions. Validation stays in the command, so an unknown type
/// keeps its argument-error exit code.
#[derive(Clone)]
struct EventTypeValues(commands::watch::EventTypeScope);

impl clap::builder::TypedValueParser for EventTypeValues {
    type Value = String;

    fn parse_ref(
        &self,
        command: &clap::Command,
        arg: Option<&clap::Arg>,
        value: &std::ffi::OsStr,
    ) -> Result<String, clap::Error> {
        let value = clap::builder::StringValueParser::new().parse_ref(command, arg, value)?;
        reject_case_variant(&value, |name| {
            commands::watch::parse_bgp_event_type(name).is_ok()
        })
        .map_err(|message| {
            clap::Error::raw(clap::error::ErrorKind::InvalidValue, message).with_cmd(command)
        })
    }

    fn possible_values(
        &self,
    ) -> Option<Box<dyn Iterator<Item = clap::builder::PossibleValue> + '_>> {
        Some(Box::new(
            self.0.names().map(clap::builder::PossibleValue::new),
        ))
    }
}

fn parse_coverage_percentage(value: &str) -> Result<f64, String> {
    let percentage = value
        .parse::<f64>()
        .map_err(|_| "coverage percentage must be a number from 0 through 100".to_string())?;
    if !(0.0..=100.0).contains(&percentage) {
        return Err("coverage percentage must be a number from 0 through 100".to_string());
    }
    Ok(percentage)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum RouteRpkiState {
    Valid,
    Invalid,
    #[value(name = "not_found")]
    NotFound,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub enum RouteAspaState {
    Valid,
    Invalid,
    Unknown,
}

// ======================= CLI conventions =======================
// New commands and flags must follow these rules (LAN-329):
//
// - Neighbor noun: the canonical flag for selecting a BGP peer is
//   `--neighbor` (the proto and product language), with no `--peer`
//   alias; commands that take the address as a positional
//   (`rbgp neighbor <ADDRESS>`) keep it positional. The old `--address`
//   spelling is removed, not kept as a hidden alias.
// - One short flag has one meaning across the whole tree. Add a short
//   form only when it maps to the same long name everywhere it appears.
// - Enum values: one spelling per value, matching what JSON output, the
//   proto and the config echo back: snake_case (`ipv4_unicast`,
//   `not_found`, `best_changed`), except `diff snapshot --view`, which
//   keeps the kebab-case spelling written into the ribsnap header. No
//   value accepts a second spelling that differs only in `-` vs `_`;
//   `reject_case_variant` makes one a usage error naming the accepted
//   spelling. Deliberate short names (`ipv4`, `labeled-v4`, `rs`,
//   `rs-client`) are not case variants and stay. Never rename a value
//   that output echoes.
// - Pagination: a paged read takes `--limit N` plus `--page-token` and
//   prints the next token. `--limit` never accepts 0 as "all": omit it for
//   the default, or offer `--all` where a whole-set read exists.
// - A flag name shared across commands has the same default everywhere,
//   or is required (as `--direction` is on every `policy` subcommand).
// - `flag_vocabulary_is_consistent` in the tests enforces the short-flag,
//   neighbor, default and pagination rules with no exceptions.
// - Next-hop address: use `--next-hop`, with no `--nexthop` alias.
// - ASNs: a remote AS flag is `--remote-asn` (`--neighbor-asn` where it
//   pairs with `--neighbor`), never `--asn` or `--peer-asn`; an
//   unqualified "ASN" in output means the local AS.
// - Renamed spellings are removed, not aliased. A removed spelling listed
//   in `REMOVED_SPELLINGS` fails with a tip naming its replacement, and
//   the vocabulary guard rejects it as a flag, alias or subcommand name.
// - TOML and policy-program file arguments are positional (`policy check
//   FILE`, `policy fmt FILE...`, `config diff CANDIDATE`), never
//   `--from-file` flags. The JSON CRUD commands (`policy set`,
//   `neighbor-set set`, and `peer-group set`) retain their established
//   `--from-file` spelling.
// - `-j`/`--json` purity: JSON goes to stdout and carries the
//   complete result. A command where `-j` provably has no effect
//   (`json_no_effect`) warns once on stderr instead of silently
//   ignoring it. One exception to completeness: `evpn instances -j` keeps
//   its established array shape, so the response-level host-wide L2
//   apply-failure count appears only in human output, the gRPC response
//   and the `evpn_current_apply_failures{vni="unscoped"}` metric.
// - Empty results: JSON list output prints `[]` (or `{}` for
//   objects), never nothing, except event output, which is one object per
//   line and prints no line; human list output prints a one-line
//   empty state ("No ... recorded/configured").
// - Exit codes: parser/usage failures are 64 (EX_USAGE), so they never
//   collide with a detailed code; after parsing, 0 success / 1 error by
//   default, with detailed contracts only where documented. Any new detailed
//   contract must be added to EXIT_CODES_HELP and after_help.
// - Help text: list entries (`about`) are one terse line; details go
//   in `long_about` (the doc-comment paragraph after a blank line).
// - Verbs describe behavior: list/get inspect collections/one object; set
//   creates or replaces a full definition; add creates a resource or injects
//   a route; delete removes it; explain diagnoses a decision. Do not alias
//   create-only add to replacing set. Keep existing bare-noun inspection
//   shortcuts and EVPN route-type mutation names compatible.
// ===============================================================

/// The one authoritative exit-code list: rendered in `rbgp --help`
/// and in the EXTRA section of `rbgp man`.
const EXIT_CODES_HELP: &str = "Exit codes:\n  \
    0  success\n  \
    1  error (argument validation, declined confirmation, connection, daemon, or runtime failure)\n  \
    64 parser or usage error (unknown flag or subcommand, missing or malformed argument)\n\n\
    Exit status is authoritative: a nonzero exit can still print a complete result document on stdout;\n  \
    error messages are plain text on stderr, with no common JSON error envelope. A partial --json-lines\n  \
    or streamed listing on stdout is not a complete result.\n\n\
    Detailed contracts after parsing (also in each subcommand's --help):\n  \
    diff advertised      0 no differences / 1 differences / 2 non-comparable input or error\n  \
    diff snapshots       0 no differences / 1 differences / 2 non-comparable input or error\n  \
    diff snapshot ...    0 snapshot emitted / 2 refused or malformed input\n  \
    config diff          0 no changes / 1 changes present / 2 error / 3 --history rollback plan rejected\n  \
    config plan          0 no changes / 1 error / 2 changes present / 3 rejected\n  \
    config apply         0 committed or noop / 1 error / 3 rejected\n  \
    config confirm       0 confirmed / 1 error\n  \
    config abort         0 aborted / 1 error\n  \
    config rollback      0 committed or noop / 1 error / 3 rejected\n  \
    config import        0 clean / 1 error / 2 warnings or skips / 3 nothing translatable\n  \
    reload               0 complete / 1 error or timeout / 2 known partial / 3 rejected or failed\n  \
    doctor               0 no red checks (warnings allowed) / 1 error / 2 red checks found\n  \
    policy check         0 clean / 1 error or compile diagnostics / 2 failing test or no tests under --fail-on-empty / 3 coverage below a threshold / 4 a lint denied by --deny-lints\n  \
    policy test          0 ran / 1 error or compile diagnostics\n  \
    policy compare       0 ran / 1 error or compile diagnostics\n  \
    policy fmt           0 clean or formatted / 1 needs formatting (--check) or error";

const ROOT_EXAMPLES: &str = "Examples:
  # Check the daemon and inspect peers
  rbgp health
  rbgp neighbor
  # Inspect a bounded route page and explain one prefix
  rbgp rib --limit 20
  rbgp rib --prefix 203.0.113.0/24 --explain
  # Preview a configuration change without applying it
  rbgp config plan config.toml";

const NEIGHBOR_EXAMPLES: &str = "Examples:
  # Tx Pfx counts only IPv4 and IPv6 unicast paths.
  # For EVPN exports use: rbgp evpn advertised 192.0.2.1
  rbgp neighbor --wide
  # Inspect one peer; an IPv6 link-local peer always needs its interface
  rbgp neighbor 192.0.2.1
  rbgp neighbor fe80::1%eth0
  # Act on an unnumbered (interface-only) peer by its interface name
  rbgp neighbor swp1 delete
  # Compare two peers' live update-group membership
  rbgp neighbor 192.0.2.1 --compare 192.0.2.2";

const RIB_EXAMPLES: &str = "Examples:
  # Inspect bounded best, received, and advertised views
  # (an IPv6 link-local peer always needs its interface)
  rbgp rib --limit 20
  rbgp rib received fe80::1%eth0 --limit 20
  rbgp rib advertised 192.0.2.1 --limit 20
  # Explain best-path selection and export to one peer
  rbgp rib --prefix 203.0.113.0/24 --explain
  rbgp rib --prefix 203.0.113.0/24 advertised 192.0.2.1 --explain";

const DEFAULT_ADDR: &str = "unix:///var/lib/rustbgpd/grpc.sock";

#[derive(Parser)]
#[command(
    name = "rbgp",
    bin_name = "rbgp",
    about = "CLI for rustbgpd",
    version,
    after_help = ROOT_EXAMPLES,
    after_long_help = format!("{ROOT_EXAMPLES}\n\n{EXIT_CODES_HELP}")
)]
struct Cli {
    /// gRPC server address or unix:///path/to/socket
    #[arg(
        long,
        short = 's',
        default_value = DEFAULT_ADDR,
        env = "RUSTBGPD_ADDR",
        global = true
    )]
    addr: String,

    /// Bearer token file for authenticated gRPC endpoints
    #[arg(long, env = "RUSTBGPD_TOKEN_FILE", global = true)]
    token_file: Option<String>,

    #[command(flatten)]
    tls: TlsOptions,

    /// Output in JSON format
    #[arg(long, short = 'j', global = true, conflicts_with = "json_lines")]
    json: bool,

    /// Wrap supported JSON documents in a versioned envelope (requires --json;
    /// works on global, neighbor/summary, bfd, rpki, rib, topology, orr,
    /// flowspec, evpn, health, reload, shutdown, gshut, neighbor-set,
    /// peer-group, dynamic-neighbor, fib-table, vrf, config (except
    /// check/diff/import), and policy (except check/fmt); major 2 for neighbor,
    /// summary, and flowspec; 1 elsewhere)
    #[arg(long, global = true, value_parser = ["1", "2"], value_name = "MAJOR")]
    json_version: Option<String>,

    /// Stream accepted unicast RIB routes as versioned JSON lines
    #[arg(long, global = true, conflicts_with = "json")]
    json_lines: bool,

    /// Disable colored output
    ///
    /// Setting the `NO_COLOR` environment variable to any value also
    /// disables color.
    #[arg(long, global = true)]
    no_color: bool,

    /// Page complete human unicast RIB listings
    #[arg(long, value_enum, default_value_t = PagerMode::Auto, global = true)]
    pager: PagerMode,

    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Show daemon global configuration
    Global,

    /// Plan, apply, confirm, roll back, and inspect runtime configuration
    Config {
        #[command(subcommand)]
        action: ConfigAction,
    },

    /// Reload the config file (SIGHUP) and wait for the reload's outcome
    ///
    /// Sends SIGHUP to the daemon behind the local Unix socket, then waits
    /// for a reload that read the config file after the signal to settle and
    /// prints its receipt, as `config last-reload` does. A signal that
    /// arrives during another reload is served by one follow-up reload,
    /// which counts as this command's reload. Needs the daemon's local Unix
    /// socket and permission to signal its process (its user or root).
    #[command(after_help = "Exit codes:\n  \
        0  complete (including a reload with no changes)\n  \
        1  error (no local socket, signal refused, daemon exited or restarted, connection failure, or timeout)\n  \
        2  known_partial (some reload operations applied, others did not)\n  \
        3  rejected_no_effect or task_failed")]
    Reload {
        /// Seconds the whole command may take, connecting included (1-3600)
        #[arg(long, value_name = "SECONDS", default_value_t = 600,
            value_parser = clap::value_parser!(u64).range(1..=3600))]
        timeout: u64,
    },

    /// Manage BGP neighbors
    #[command(visible_alias = "summary", after_help = NEIGHBOR_EXAMPLES)]
    Neighbor {
        /// Neighbor address, scoped link-local address (fe80::1%eth0), or the
        /// interface name of an unnumbered peer (omit to list all)
        #[arg(value_parser = commands::neighbor::parse_neighbor_selector)]
        address: Option<String>,

        #[command(subcommand)]
        action: Option<NeighborAction>,

        /// Alpha: select the neighbor of this VRF, or list only its neighbors
        #[arg(long, value_name = "NAME", global = true, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        vrf: Option<String>,

        /// Append summary columns to the list: Source (static or dynamic),
        /// MsgRcvd, MsgSent, Flaps, RRC (route-reflector client), Slow (`!`
        /// marks a slow peer), and PfxRcd (received prefix count, or `-` when
        /// not Established). Display-only; JSON
        /// is unaffected by --wide and may omit optional false healthy-state fields
        #[arg(long, conflicts_with = "address")]
        wide: bool,

        /// Show only neighbors in this session state: established,
        /// not-established, idle, connect, active, open-sent, or open-confirm
        #[arg(long, value_enum, conflicts_with = "address")]
        state: Option<commands::neighbor::NeighborStateFilter>,

        /// Show only neighbors in this peer group
        #[arg(long = "peer-group", value_name = "NAME", conflicts_with = "address")]
        peer_group: Option<String>,

        /// Compare this peer's live update-group membership with another
        /// configured peer without exposing internal group identifiers
        #[arg(
            long,
            value_name = "NEIGHBOR",
            requires = "address",
            conflicts_with = "wide"
        )]
        compare: Option<String>,
    },

    /// Inspect single-hop and multihop BFD sessions
    Bfd {
        #[command(subcommand)]
        action: Option<BfdAction>,
    },

    /// Show configured BMP collectors and their connection state
    Bmp,

    /// Inspect RPKI caches and validate origins or AS paths
    Rpki {
        #[command(subcommand)]
        action: RpkiAction,
    },

    /// Query and manage the RIB
    #[command(after_help = RIB_EXAMPLES)]
    Rib {
        #[command(subcommand)]
        action: Option<RibAction>,

        /// Alpha: read the unicast routes of this VRF instead of the global table
        #[arg(long, value_name = "NAME", global = true, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        vrf: Option<String>,

        /// Address family filter (ipv4_unicast, ipv6_unicast)
        #[arg(short = 'a', long, value_parser = family_value)]
        family: Option<String>,

        /// Prefix filter (e.g., 10.0.0.0/24)
        #[arg(short = 'p', long)]
        prefix: Option<String>,

        /// Show longer (more specific) prefixes matching --prefix
        #[arg(short = 'l', long, requires = "prefix")]
        longer: bool,

        /// Show why the best route was selected (requires --prefix)
        #[arg(long, requires = "prefix", conflicts_with = "count")]
        explain: bool,

        /// Route Distinguisher for VPNv4/VPNv6 best-path explain (requires --explain)
        #[arg(long, requires = "explain", conflicts_with = "explain_peer", value_parser = clap::builder::NonEmptyStringValueParser::new())]
        rd: Option<String>,

        /// Print only the number of matching best, received, or advertised routes
        #[arg(long, conflicts_with = "age")]
        count: bool,

        /// Append the original route receive age to best, received, or advertised rows
        #[arg(long, conflicts_with = "explain")]
        age: bool,

        /// Scope --explain to a specific peer's Add-Path send view.
        /// When set, candidates are filtered by the peer's export gates
        /// and policy, and the paths within the peer's Add-Path send
        /// limit are tagged with their outbound path ID. Omit for the
        /// global Loc-RIB view.
        #[arg(long, requires = "explain", value_parser = clap::builder::NonEmptyStringValueParser::new())]
        explain_peer: Option<String>,

        /// Filter by origin ASN (last ASN in AS_PATH; 0 is rejected)
        #[arg(long, value_parser = parse_origin_asn)]
        origin_asn: Option<u32>,

        /// Filter by community (e.g., 65001:100 or BLACKHOLE); may be repeated
        #[arg(short = 'c', long, value_delimiter = ',')]
        community: Vec<String>,

        /// Filter by large community (e.g., 65001:100:200); may be repeated
        #[arg(long, value_delimiter = ',', value_parser = parse_large_community_str)]
        large_community: Vec<String>,

        /// Filter by recorded RPKI verdict
        #[arg(long)]
        rpki_state: Option<RouteRpkiState>,

        /// Filter by recorded ASPA verdict
        #[arg(long)]
        aspa_state: Option<RouteAspaState>,

        /// Filter by exact ASN membership in the represented AS path
        #[arg(long, value_parser = parse_nonzero_asn)]
        as_path_contains: Option<u32>,

        /// Return at most this many routes without walking the full table (1-1000)
        #[arg(
            long,
            value_parser = parse_route_limit,
            conflicts_with_all = ["count", "explain"]
        )]
        limit: Option<u32>,

        /// Continue a --limit listing from the next-page token a previous page printed
        #[arg(long, value_name = "TOKEN")]
        page_token: Option<String>,
    },

    /// Show the RFC 9107 ORR topology graph derived from BGP-LS
    Topology {
        #[command(subcommand)]
        action: TopologyAction,
    },

    /// Show RFC 9107 ORR per-vantage status (resolution, SPF reach, peers)
    Orr,

    /// Show next-hop state from tracking and recursive resolution
    Nexthop {
        /// Next-hop address (omit to list every known next hop)
        address: Option<String>,

        /// Show only unreachable next hops
        #[arg(long)]
        unreachable: bool,
    },

    /// Compare live RIB views against an external snapshot (read-only)
    Diff {
        #[command(subcommand)]
        action: DiffAction,
    },

    /// Manage FlowSpec routes
    ///
    /// Listings request 1,000 rules per page. If a rule change interrupts
    /// the walk, the CLI starts over (three attempts total). A failed
    /// walk prints no rules.
    Flowspec {
        #[command(subcommand)]
        action: Option<FlowspecAction>,

        /// Address family (ipv4_flowspec, ipv6_flowspec, l3vpn_ipv4_flowspec, l3vpn_ipv6_flowspec)
        #[arg(short = 'a', long, value_parser = family_value)]
        family: Option<String>,
    },

    /// List, explain, inject, and withdraw EVPN routes; inspect VTEP state
    Evpn {
        #[command(subcommand)]
        action: Option<EvpnAction>,

        /// Route type filter (1..=6) — applies when no subcommand is given.
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=6))]
        route_type: Option<u32>,

        /// Neighbor IP address filter (list mode only)
        #[arg(long = "neighbor", value_name = "NEIGHBOR")]
        peer: Option<String>,

        /// Route Distinguisher filter (list mode only), e.g. "65000:100"
        #[arg(long)]
        rd: Option<String>,
    },

    /// List configured SRv6 VPN-edge VRFs and their status
    Vrf,

    /// Watch route updates (streaming)
    Watch {
        /// Neighbor address filter
        address: Option<String>,

        /// Address family filter
        #[arg(short = 'a', long, value_parser = family_value)]
        family: Option<String>,
    },

    /// Show recent route update events
    Events {
        #[command(subcommand)]
        action: Option<EventsAction>,

        /// Neighbor address filter
        #[arg(long = "neighbor", value_name = "NEIGHBOR")]
        address: Option<String>,

        /// Address family filter
        #[arg(short = 'a', long, value_parser = family_value)]
        family: Option<String>,

        /// Exact prefix filter, e.g. 203.0.113.0/24
        #[arg(long)]
        prefix: Option<String>,

        /// Maximum recent route events to return (default 100; route history only)
        #[arg(long, value_parser = parse_limit_or_all)]
        limit: Option<u32>,

        /// Return the daemon's full retained route-event window (route history only)
        #[arg(long, conflicts_with = "limit")]
        all: bool,
    },

    /// Check daemon health
    Health {
        /// Check only authenticated gRPC responsiveness, without actor readiness or topology
        #[arg(long)]
        liveness: bool,
    },

    /// Run red/green triage checks and write a redacted support bundle
    ///
    /// Prints live checks (peer stuck in Connect, flap loops, daemon
    /// rlimits, recent panic reports) while collecting one
    /// `rustbgpd-doctor-<ts>.tar.gz` with manifest.json,
    /// config/effective.toml (the daemon's secret-redacted dump), peers/,
    /// logs/, crashes/, and system/. The raw daemon config file and
    /// bearer-token material are never collected. A bundle is still
    /// produced when the daemon is down; the manifest records which
    /// sections are missing. `--pre-upgrade CONFIG` adds the read-only
    /// pre-upgrade checks (`upgrade.*`) under the same exit contract.
    #[command(after_help = "Exit codes:\n  \
        0  no checks red (green and yellow warnings may be present)\n  \
        1  error (no bundle written, or its report could not be printed)\n  \
        2  bundle written but one or more checks are red")]
    Doctor {
        /// Output tarball path. Defaults to `rustbgpd-doctor-<unix-seconds>.tar.gz`
        /// in the first writable of: the working directory, the daemon's
        /// runtime state dir, the temp dir.
        #[arg(long, value_name = "FILE")]
        output: Option<PathBuf>,

        /// Daemon log file to tail (last 1000 lines) into the bundle.
        /// Without it the manifest records that the daemon logs to
        /// stdout/journald.
        #[arg(long, value_name = "FILE")]
        log_file: Option<PathBuf>,

        /// Add the pre-upgrade checks against CONFIG, the file the upgraded
        /// daemon will boot. A pending or ambiguous confirmed transaction, an
        /// active runtime-config settlement owner, unavailable or denied
        /// evidence, and a candidate/live RFC 8212 posture mismatch are red
        /// with the operator action to take. Read-only: nothing is confirmed,
        /// aborted, rewritten, or stopped. Samples are taken separately,
        /// not atomically. Follow a green result with the coordinated stop.
        #[arg(long, value_name = "CONFIG")]
        pre_upgrade: Option<PathBuf>,
    },

    /// Show Prometheus metrics
    Metrics,

    /// Request daemon shutdown
    ///
    /// Stops the daemon and drops every BGP session. When stdin and stdout
    /// are both terminals, asks for confirmation first; `--yes` skips it.
    /// This command does not use a prepared restart (`rbgp prepare-restart`):
    /// it ends every session with a Cease.
    Shutdown {
        /// Shutdown reason
        #[arg(long)]
        reason: Option<String>,

        /// Skip the confirmation prompt (asked only on a terminal)
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Prepare the daemon for a planned restart
    ///
    /// For 5 minutes, the next SIGTERM or SIGINT can close plain graceful
    /// restart sessions without a NOTIFICATION. This excludes dynamic and
    /// interface-only neighbors, and sessions with an address family that the
    /// daemon forwards for: kernel route tables, its own EVPN instances and
    /// IP-VRFs, or SRv6 VRFs. On a route reflector without these, EVPN and
    /// VPN sessions qualify. Check each neighbor's result and time limit.
    /// Move traffic off kernel routes before stopping.
    ///
    /// Preparation fails during restart recovery or if the daemon cannot
    /// write its restart marker. Daemons through v0.90.4 skip the disk check.
    /// `rbgp shutdown` does not use the preparation.
    ///
    /// Example: rbgp prepare-restart && systemctl restart rustbgpd
    PrepareRestart {
        /// End the preparation; the next stop is an ordinary one
        #[arg(long)]
        cancel: bool,
    },

    /// Trigger an on-demand MRT dump
    MrtDump,

    /// Toggle the RFC 8326 GRACEFUL_SHUTDOWN community on outbound updates
    ///
    /// Applies to one neighbor (`--neighbor X`) or every
    /// currently-managed peer (`--all`). Receivers that honor
    /// RFC 8326 will set local_pref = 0 on tagged paths, draining
    /// traffic ahead of planned maintenance. An all-peers change asks for
    /// confirmation when stdin and stdout are terminals; `--yes` skips it.
    #[command(group(clap::ArgGroup::new("scope").required(true).args(["neighbor", "all"])))]
    Gshut {
        /// Neighbor address; this or --all is required
        #[arg(
            long = "neighbor",
            conflicts_with = "all",
            value_parser = parse_scope_neighbor
        )]
        neighbor: Option<String>,

        /// Alpha: the VRF the neighbor is in
        #[arg(long, value_name = "NAME", requires = "neighbor", value_parser = clap::builder::NonEmptyStringValueParser::new())]
        vrf: Option<String>,

        /// Toggle every currently-managed peer
        #[arg(long, conflicts_with = "neighbor")]
        all: bool,

        /// Clear instead of enabling.
        #[arg(long)]
        clear: bool,

        /// Skip the confirmation prompt for an all-peers change (asked only on a terminal)
        #[arg(short = 'y', long)]
        yes: bool,
    },

    /// Live TUI dashboard
    Top {
        /// Poll interval in seconds (1-60)
        #[arg(short = 'i', long, default_value = "2")]
        interval: u64,
    },

    /// Manage policy definitions and import/export chains
    ///
    /// Manages named `[policy.definitions.NAME]` entries and the global /
    /// per-neighbor import/export chains.
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },

    /// Manage named neighbor sets used by policy
    ///
    /// Manages named `[[neighbor_sets]]` entries used by policy
    /// `match_neighbor_set`.
    NeighborSet {
        #[command(subcommand)]
        action: NeighborSetAction,
    },

    /// Manage peer groups and neighbor membership
    ///
    /// Manages named `[[peer_groups]]` entries and binds/unbinds
    /// neighbors to them.
    PeerGroup {
        #[command(subcommand)]
        action: PeerGroupAction,
    },

    /// Manage dynamic-neighbor prefix ranges
    ///
    /// Manages `[[dynamic_neighbors]]` prefix ranges that auto-accept
    /// inbound peers into a peer group.
    DynamicNeighbor {
        #[command(subcommand)]
        action: DynamicNeighborAction,
    },

    /// Manage general unicast FIB export tables at runtime
    ///
    /// Manages `[[fib_tables]]` general unicast FIB export tables.
    /// Hot-applies through the FIB reconciler and persists to the config.
    FibTable {
        #[command(subcommand)]
        action: FibTableAction,
    },

    /// Generate shell completions
    Completions {
        /// Shell to generate completions for
        shell: Shell,
    },

    /// Print the rbgp man page (roff) to stdout
    ///
    /// Render it with `rbgp man | man -l -` or install it with
    /// `rbgp man > /usr/local/share/man/man1/rbgp.1`.
    Man,
}

#[derive(Subcommand)]
enum ConfigAction {
    /// Validate a local file with rustbgpd --check from the same directory as rbgp
    Check {
        /// Configuration file to check without contacting a running daemon
        #[arg(value_name = "CANDIDATE", value_hint = clap::ValueHint::FilePath)]
        candidate: std::path::PathBuf,
        /// Treat configuration warnings as errors
        #[arg(long)]
        strict: bool,
    },

    /// Diff a candidate TOML file or preview a retained rollback against the daemon's live runtime snapshot
    ///
    /// Changed neighbor / peer-group fields are annotated with their
    /// live-impact class ([hot-applied], [session reset: ...], [restart
    /// required]) and the diff ends with a plan summary line. Exit codes
    /// follow diff(1), like `rbgp diff advertised`: 0 no changes, 1 changes,
    /// 2 or higher an error. With --history, prints the diff of a rollback that
    /// would commit, and otherwise the plan with its status and rejection
    /// reasons; JSON is always the redacted plan, as in `config plan`. The
    /// preview does not reserve the row index for a later rollback.
    #[command(after_help = "Exit codes:\n  \
        0  candidate matches the runtime config (no changes)\n  \
        1  changes present\n  \
        2  error (unreadable candidate, invalid config, connection or daemon failure)\n  \
        3  history rollback plan rejected (receipt printed)")]
    Diff {
        /// Candidate TOML file to validate and compare
        #[arg(value_name = "CANDIDATE", value_hint = clap::ValueHint::FilePath,
            required_unless_present = "history", conflicts_with = "history")]
        candidate: Option<String>,
        /// Preview rollback to retained history row N (>= 1), without applying
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(1..))]
        history: Option<u32>,
    },

    /// Validate and classify a candidate transaction without mutation
    ///
    /// Exit codes are terraform-style detailed codes; `config diff` and
    /// `rbgp diff` follow diff(1) instead.
    #[command(after_help = "Exit codes:\n  \
        0  no changes (plan is a noop)\n  \
        1  error (unreadable candidate, invalid config, connection or daemon failure)\n  \
        2  changes present (plan is committable)\n  \
        3  rejected by the daemon (the plan receipt is still printed)")]
    Plan {
        /// Candidate TOML file to validate and classify
        #[arg(value_name = "CANDIDATE", value_hint = clap::ValueHint::FilePath)]
        candidate: String,

        /// Optional runtime snapshot token to check while planning
        #[arg(long, value_name = "TOKEN", value_parser = clap::builder::NonEmptyStringValueParser::new())]
        expected_runtime_snapshot_token: Option<String>,
    },

    /// Commit a previously planned candidate transaction
    #[command(after_help = "Exit codes:\n  \
        0  committed, or nothing to commit (noop)\n  \
        1  error (unreadable candidate, invalid config, connection or daemon failure)\n  \
        3  rejected by the daemon (the receipt is still printed; nothing was committed)")]
    Apply {
        /// Candidate TOML file to validate and commit
        #[arg(value_name = "CANDIDATE", value_hint = clap::ValueHint::FilePath)]
        candidate: String,

        /// Runtime snapshot token returned by config plan
        #[arg(long, value_name = "TOKEN")]
        expected_runtime_snapshot_token: String,

        /// Ephemeral token returned by a streamed config plan
        #[arg(long, value_name = "TOKEN")]
        plan_token: Option<String>,

        /// Optional audit/correlation identifier
        #[arg(long, value_name = "ID")]
        client_request_id: Option<String>,

        /// Optional human change note; not logged verbatim by the daemon
        #[arg(long, value_name = "TEXT")]
        comment: Option<String>,

        /// Optional confirmed-commit handle; requires explicit confirm/abort
        #[arg(long, value_name = "ID")]
        confirm_id: Option<String>,

        /// Timeout in seconds; requires --confirm-id. Zero uses 600, maximum 86400
        #[arg(
            long = "confirm-timeout",
            value_name = "SECONDS",
            requires = "confirm_id"
        )]
        confirm_timeout_seconds: Option<u32>,
    },

    /// Confirm a pending confirmed config transaction
    #[command(after_help = "Exit codes:\n  \
        0  confirmed\n  \
        1  error (unknown handle, connection or daemon failure)")]
    Confirm {
        /// Confirmed-commit handle passed to config apply
        confirm_id: String,
    },

    /// Abort a pending confirmed config transaction and roll back immediately
    #[command(after_help = "Exit codes:\n  \
        0  aborted and rolled back\n  \
        1  error (unknown handle, connection or daemon failure)")]
    Abort {
        /// Confirmed-commit handle passed to config apply
        confirm_id: String,
    },

    /// Show pending or last confirmed-transaction lifecycle state
    ///
    /// Pending with a zero timeout and deadline means the daemon is still
    /// applying the change. Confirm once both are set, before the deadline.
    Status,

    /// Show the latest process-local SIGHUP outcome and bounded effect receipt
    LastReload,

    /// List retained config-history rows (newest first)
    ///
    /// Each line shows the index (0 = newest config-history row), timestamp,
    /// content hash, provenance, principal and summary. The principal is `unknown` if not
    /// recorded and `none (local or automatic)` for boot, reload or automatic
    /// rollback. History does not identify the running config. Preview the
    /// intended recorded row with `config diff --history N` before `config rollback N`.
    History,

    /// Roll back to an eligible config snapshot (Junos `rollback N`)
    ///
    /// Restores eligible history entry N (see `config history`; N >= 1)
    /// through the same transaction path as `config apply`: same plan
    /// classification, reload-impact annotations, and receipts. Pass --confirm-id /
    /// --confirm-timeout to make the rollback itself auto-revert unless
    /// confirmed.
    #[command(after_help = "Exit codes:\n  \
        0  rolled back, or nothing to roll back (noop)\n  \
        1  error (ineligible or unreadable row, connection or daemon failure)\n  \
        3  rejected by the daemon (the receipt is still printed; nothing was committed)")]
    Rollback {
        /// History row to restore (N >= 1)
        index: u32,

        /// Optional runtime snapshot token to guard against concurrent changes
        #[arg(long, value_name = "TOKEN", value_parser = clap::builder::NonEmptyStringValueParser::new())]
        expected_runtime_snapshot_token: Option<String>,

        /// Optional audit/correlation identifier
        #[arg(long, value_name = "ID")]
        client_request_id: Option<String>,

        /// Optional human change note; not logged verbatim by the daemon
        #[arg(long, value_name = "TEXT")]
        comment: Option<String>,

        /// Optional confirmed-commit handle; requires explicit confirm/abort
        #[arg(long, value_name = "ID")]
        confirm_id: Option<String>,

        /// Timeout in seconds; requires --confirm-id. Zero uses 600, maximum 86400
        #[arg(
            long = "confirm-timeout",
            value_name = "SECONDS",
            requires = "confirm_id"
        )]
        confirm_timeout_seconds: Option<u32>,
    },

    /// Dump the daemon's effective running config (defaults resolved)
    ///
    /// Prints the live post-defaults config as normalized TOML: peer-group
    /// inheritance and computed defaults (hold_time, send_hold_time, GR
    /// timers, families) are resolved to the values the daemon is using;
    /// selected default-empty policy lists are omitted.
    /// Secret material (md5_password, tcp_ao key) is replaced with
    /// `<redacted>` before it leaves the daemon; a dump containing the
    /// placeholder fails `rustbgpd --check` loudly, so restore real secrets
    /// before reusing it as a config file. Use --json (-j) for a JSON
    /// rendering; the default output is TOML.
    Effective,

    /// Import a BIRD 2/3 / FRR / GoBGP config into a rustbgpd config.toml
    ///
    /// Deliberately bounded structural importer: translates local AS,
    /// router-id, neighbors (address, remote AS, description), peer
    /// groups, address families, hold timers, graceful restart, max-prefix
    /// limits, route reflector clients, cluster IDs, administrative-down
    /// state (`admin_down`), BIRD route-server client settings, BFD and
    /// BMP of FRR and `GoBGP`, and RPKI caches.
    /// Routing POLICY IS NEVER translated — BIRD filters, FRR
    /// route-maps/prefix-lists, and GoBGP policy-definitions are listed,
    /// with source line numbers, in the import report (stderr; stdout
    /// with --json) for hand-translation to .rpol. Secrets are never
    /// imported: MD5/auth presence is flagged instead. Runs locally, no
    /// daemon needed. Validate the result with `rustbgpd --check`, then
    /// follow the migration guide named in the report before carrying traffic.
    #[command(after_help = "Exit codes:\n  \
        0  clean full structural translation (no warnings or skips)\n  \
        1  error (unreadable source, unrecognized format, parse failure)\n  \
        2  translated with warnings or skips (config written; review the report)\n  \
        3  refused (no translatable BGP structure in the source)")]
    Import {
        /// Source config: BIRD 2/3 (.conf), FRR running-config (.conf), or GoBGP (.toml)
        #[arg(value_name = "SOURCE", value_hint = clap::ValueHint::FilePath)]
        source: String,

        /// Source format (default: auto-detect from content)
        #[arg(long, value_parser = ["bird", "frr", "gobgp"])]
        format: Option<String>,

        /// Write the translated config here (default: stdout; required with --json)
        #[arg(long, value_name = "PATH")]
        out: Option<String>,
    },
}

#[derive(Subcommand)]
enum PolicyAction {
    /// List configured TOML policy definitions (names + statement counts)
    ///
    /// Definitions come from `[policy.definitions]`; `.rpol` policies are not listed.
    List,
    /// Check an `.rpol` policy file locally (parse, typecheck, tests)
    ///
    /// Resolves the file's `import` graph, parses, typechecks, runs
    /// its in-language `test` blocks (from every module), and computes
    /// static lints. No daemon connection. Exit codes, in precedence
    /// order: 1 error or compile diagnostics, 2 failing tests (or no tests under
    /// --fail-on-empty), 3 coverage below an explicit threshold, 4 a
    /// lint denied by --deny-lints; 0 otherwise. `-j` prints the
    /// rbgp-policy-check/2.0 document with located findings.
    Check {
        /// Path to the main `.rpol` file
        #[arg(value_hint = clap::ValueHint::FilePath)]
        file: String,
        /// Additional policy root for `import` resolution (repeatable;
        /// the main file's directory is always a root) — mirror of the
        /// daemon's `[policy] rpol_roots`
        #[arg(long = "root")]
        roots: Vec<String>,
        /// Total source-byte budget for the resolved import graph —
        /// mirror of the daemon's `[policy] rpol_max_graph_bytes`
        /// (default 256 MiB). Set this to match a daemon whose budget
        /// was raised, so the offline verdict matches the daemon's.
        #[arg(long = "max-graph-bytes")]
        max_graph_bytes: Option<usize>,
        /// Print the resolved import graph — each module's path,
        /// SHA-256 content hash, and imports — instead of running
        /// tests (audit/packaging aid)
        #[arg(long)]
        list_deps: bool,
        /// Report which policy terms the in-language tests exercised
        /// (evaluated vs. matched, per term) plus the static lints that
        /// --deny-lints names. A report only — it never changes the exit
        /// code by itself
        #[arg(long)]
        coverage: bool,
        /// Minimum acceptable exercised-term percentage, from 0 through
        /// 100 (implies --coverage): exit 3 when coverage falls below
        /// PCT (CI gate). Diagnostics (1) and test failures (2) take
        /// precedence
        #[arg(
            long,
            value_name = "PCT",
            value_parser = parse_coverage_percentage,
            conflicts_with = "list_deps"
        )]
        coverage_min: Option<f64>,
        /// Minimum acceptable matched-term percentage, from 0 through
        /// 100 (implies --coverage): exit 3 when fewer source terms
        /// match a test route. Independent of --coverage-min;
        /// diagnostics (1) and test failures (2) take precedence.
        /// Does not guarantee branch coverage or detect every widened guard
        #[arg(
            long,
            value_name = "PCT",
            value_parser = parse_coverage_percentage,
            conflicts_with = "list_deps"
        )]
        coverage_matched_min: Option<f64>,
        /// Fail the check (exit 4) on the named lints, comma-separated:
        /// unused-set, unused-dataset, unused-fn, unreachable-term,
        /// unreachable-branch, unreferenced-policy, optional-field-negation.
        /// Bare `--deny-lints`
        /// denies every lint.
        /// Lints are always computed; without this flag they are
        /// warnings and never change the exit code. Exit codes 1, 2
        /// and 3 take precedence
        #[arg(
            long,
            value_name = "LINT",
            num_args = 0..,
            require_equals = true,
            value_delimiter = ',',
            conflicts_with = "list_deps",
            value_parser = clap::builder::PossibleValuesParser::new(
                rustbgpd_policy::rpol::LintKind::ALL.map(rustbgpd_policy::rpol::LintKind::label)
            )
        )]
        deny_lints: Option<Vec<String>>,
        /// Exit 2 when the file and its imports define no `test` block,
        /// so an empty suite cannot pass a CI gate
        #[arg(long, conflicts_with = "list_deps")]
        fail_on_empty: bool,
    },
    /// Format `.rpol` files in the one canonical style
    ///
    /// Rewrites each file in place (atomic write). Formatting never
    /// adds, removes, or reorders tokens — comments and semicolons
    /// are preserved, and the output is verified to lex identically
    /// before anything is written. No daemon connection. Exit codes:
    /// 0 all files clean/formatted, 1 a file needs formatting under
    /// --check or an error (unreadable file, syntax errors — broken
    /// files are refused, never formatted).
    Fmt {
        /// `.rpol` files to format; `-` reads stdin and writes the
        /// formatted source to stdout (editor integration)
        #[arg(required = true, value_hint = clap::ValueHint::FilePath)]
        files: Vec<String>,
        /// Rewrite nothing; print a diff and exit 1 when any file is
        /// not canonically formatted (CI mode)
        #[arg(long)]
        check: bool,
    },
    /// Dry-run a candidate `.rpol` policy against the live RIB
    ///
    /// The file compiles server-side and evaluates read-only over a
    /// route snapshot — counts, per-term hit counters, and
    /// before/after attribute diffs. No route state or session is
    /// touched. The daemon stops a walk after 60 s; narrow a large one with
    /// --limit, --neighbor or --family. Exit codes: 0 ran, 1 error or
    /// compile diagnostics.
    Test {
        /// Path to the `.rpol` file
        #[arg(value_hint = clap::ValueHint::FilePath)]
        file: String,
        /// Policy to evaluate: a name, or a call-form for parameterized
        /// policies, e.g. "customer-in(200, cust-65001)"
        #[arg(long)]
        policy: String,
        /// Evaluation direction: import (retained post-policy
        /// Adj-RIB-In: routes admitted when received or last
        /// re-evaluated; newly admitted routes are not visible) or export
        /// (Loc-RIB best routes)
        #[arg(long, value_parser = ["import", "export"])]
        direction: String,
        /// Neighbor address: restricts the import snapshot to one
        /// peer's retained post-policy Adj-RIB-In, or sets the export
        /// evaluation target
        #[arg(long = "neighbor")]
        neighbor: Option<String>,
        /// Address family filter (ipv4_unicast, ipv6_unicast)
        #[arg(short = 'a', long, value_parser = family_value)]
        family: Option<String>,
        /// Maximum routes to evaluate (default: every route in the snapshot)
        #[arg(long, value_parser = parse_limit_or_all)]
        limit: Option<u32>,
        /// Evaluate every route in the snapshot (the default)
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        /// Maximum before/after attribute diffs to show (up to 1000)
        #[arg(long, default_value_t = 10)]
        show_changes: u32,
        /// Candidate dataset binding NAME=PATH (repeat for each declared dataset)
        #[arg(long = "dataset")]
        datasets: Vec<String>,
        /// Maximum currently carried routes rejected by the candidate to show
        /// (up to 1000)
        #[arg(long, default_value_t = 0)]
        show_rejected: u32,
    },
    /// Compare a candidate chain with the one installed for a peer
    ///
    /// Evaluates the peer's installed chain and the candidate over the same
    /// routes and reports the routes that would change: newly rejected,
    /// newly accepted, and accepted with different attributes. Export uses
    /// the live Loc-RIB best routes. Import uses every route the peer
    /// announced, so it needs retain_pre_policy and a complete family in
    /// `rib received <addr> --pre-policy`. Policy chains only: native egress
    /// steps (split horizon, iBGP/RR rules, RS control communities, OTC,
    /// NO_EXPORT, NO_ADVERTISE, ORF, family negotiation, LLGR restrictions
    /// and conditional advertisements) apply to neither side. Read-only.
    /// The daemon stops a walk after
    /// 60 s, as for `policy test`. Exit codes: 0 ran, 1 error or compile
    /// diagnostics.
    Compare {
        /// Path to the candidate `.rpol` file
        #[arg(value_hint = clap::ValueHint::FilePath)]
        file: String,
        /// Candidate policy, a name or call form such as "customer-in(200)";
        /// repeat in chain order to compare a whole candidate chain
        #[arg(long = "policy", required = true)]
        policies: Vec<String>,
        /// Installed chain member that the single --policy replaces; every
        /// other installed member stays in place
        #[arg(long, value_name = "MEMBER", value_parser = clap::builder::NonEmptyStringValueParser::new())]
        replace: Option<String>,
        /// Neighbor whose installed chain is the baseline
        #[arg(long = "neighbor")]
        neighbor: String,
        /// Which of the neighbor's chains to compare
        #[arg(long, value_parser = ["import", "export"], default_value = "export")]
        direction: String,
        /// Address family filter (ipv4_unicast, ipv6_unicast)
        #[arg(short = 'a', long, value_parser = family_value)]
        family: Option<String>,
        /// Maximum routes to evaluate (default: every route in the snapshot)
        #[arg(long, value_parser = parse_limit_or_all)]
        limit: Option<u32>,
        /// Evaluate every route in the snapshot (the default)
        #[arg(long, conflicts_with = "limit")]
        all: bool,
        /// Maximum sample routes to show per class (up to 1000)
        #[arg(long, default_value_t = 10)]
        max_samples: u32,
        /// Candidate dataset binding NAME=PATH (repeat for each declared dataset)
        #[arg(long = "dataset")]
        datasets: Vec<String>,
    },
    /// Show one TOML policy definition by name
    ///
    /// Looks up `[policy.definitions]` only, not `.rpol` policies.
    Get {
        /// Policy name
        name: String,
    },
    /// Set (create or replace) a policy from a JSON file
    Set {
        /// Policy name
        name: String,
        /// JSON file containing the policy definition
        #[arg(long, value_name = "PATH")]
        from_file: String,
    },
    /// Delete a policy by name
    Delete {
        /// Policy name
        name: String,
    },
    /// Manage global / per-neighbor import/export chains
    Chain {
        #[command(subcommand)]
        action: PolicyChainAction,
    },
    /// Show live per-term policy hit counters
    ///
    /// Reports how many routes matched each term of the installed
    /// import/export chains since chain install. Counters
    /// reset when a chain is replaced (policy reload / hot-apply), and
    /// export counters also when a session re-registers; import chains
    /// report their install generation and export chains their
    /// counter-instance id, so a reset is visible.
    #[command(visible_alias = "counters")]
    Stats {
        /// Restrict to one neighbor's installed chain
        #[arg(long = "neighbor", conflicts_with = "allow_partial")]
        neighbor: Option<String>,
        /// Direction: import, export, or both
        #[arg(long, value_parser = ["import", "export", "both"])]
        direction: String,
        /// Return usable fleet import rows when selected sessions exit
        #[arg(long, conflicts_with = "neighbor")]
        allow_partial: bool,
        /// Also show chains and term rows with no evaluations or hits
        #[arg(long)]
        all: bool,
    },
    /// Explain the policy decision for a prefix on a neighbor
    ///
    /// `--direction import` explains why a prefix was permitted /
    /// denied / withdrawn, or not-seen / evicted / stale.
    /// After eviction history fills up, unknown paths also return
    /// `evicted` until session reset, even if never advertised.
    /// Reads the per-session decision cache; requires
    /// `[policy.explain].enabled` on the daemon (errors distinctly
    /// when the cache is disabled or the neighbor has no live session
    /// — those are not `not_seen`). `--direction export` is the same
    /// answer as `rib --prefix <cidr> advertised <neighbor> --explain`.
    Explain {
        /// Neighbor (peer) address whose decision to explain
        #[arg(long)]
        neighbor: String,
        /// Prefix in CIDR form, e.g. `192.0.2.0/24` or `2001:db8::/32`
        #[arg(long)]
        prefix: String,
        /// Add-Path identifier (import only); omit to show all retained paths
        #[arg(long)]
        path_id: Option<u32>,
        /// Direction: import or export
        ///
        /// `import` reads the daemon's per-session import-decision
        /// cache and requires `[policy.explain] enabled = true` in the
        /// daemon config. `export` runs the read-only export dry run
        /// (the same answer as `rib --prefix <cidr> advertised
        /// <neighbor> --explain`) and needs no configuration.
        #[arg(long, value_parser = ["import", "export"])]
        direction: String,
    },
    /// Show conditional-advertisement state
    ///
    /// One entry per installed definition (attached to at least one
    /// static neighbor, directly or through its peer group): each
    /// condition prefix's observation, the applied gate (pending,
    /// advertise, or suppress), the settle timer, and the attached
    /// neighbors.
    #[command(name = "conditional-advertisements", visible_alias = "conditional")]
    ConditionalAdvertisements,
}

#[derive(Subcommand)]
enum PolicyChainAction {
    /// Show the global or per-neighbor chain assignments
    ///
    /// With `--neighbor`, shows that neighbor's own assigned chain only.
    /// It does not resolve an inline policy, a peer-group chain, or the
    /// global fallback, so an empty listing is not proof that no policy
    /// applies.
    Show {
        /// Neighbor address (omit for the global chains)
        #[arg(long)]
        neighbor: Option<String>,
    },
    /// Replace the import chain
    ///
    /// An empty list is rejected — use `clear-import` instead. Pass
    /// `--global` or `--neighbor`; a global change asks for confirmation
    /// when stdin and stdout are terminals.
    SetImport {
        #[command(flatten)]
        scope: ChainScope,
        /// Ordered policy names that compose the chain
        policies: Vec<String>,
    },
    /// Replace the export chain
    ///
    /// An empty list is rejected — use `clear-export` instead. Pass
    /// `--global` or `--neighbor`; a global change asks for confirmation
    /// when stdin and stdout are terminals.
    SetExport {
        #[command(flatten)]
        scope: ChainScope,
        /// Ordered policy names that compose the chain
        policies: Vec<String>,
    },
    /// Clear the import chain entirely
    ///
    /// Pass `--global` or `--neighbor`; a global change asks for
    /// confirmation when stdin and stdout are terminals.
    ClearImport {
        #[command(flatten)]
        scope: ChainScope,
    },
    /// Clear the export chain entirely
    ///
    /// Pass `--global` or `--neighbor`; a global change asks for
    /// confirmation when stdin and stdout are terminals.
    ClearExport {
        #[command(flatten)]
        scope: ChainScope,
    },
}

/// Which chain a `policy chain` set or clear changes.
#[derive(Args)]
#[command(group(clap::ArgGroup::new("scope").required(true).args(["neighbor", "global"])))]
struct ChainScope {
    /// Neighbor address; this or --global is required
    #[arg(
        long,
        conflicts_with = "global",
        value_parser = parse_scope_neighbor
    )]
    neighbor: Option<String>,

    /// Change the global chain, used by every neighbor without its own chain
    #[arg(long, conflicts_with = "neighbor")]
    global: bool,

    /// Skip the confirmation prompt for a global change (asked only on a terminal)
    #[arg(short = 'y', long)]
    yes: bool,
}

#[derive(Subcommand)]
enum NeighborSetAction {
    /// List configured neighbor sets
    List,
    /// Show one neighbor set by name
    Get {
        /// Neighbor-set name
        name: String,
    },
    /// Set (create or replace) a neighbor set from a JSON file
    Set {
        /// Neighbor-set name
        name: String,
        /// JSON file containing the neighbor-set definition
        #[arg(long, value_name = "PATH")]
        from_file: String,
    },
    /// Delete a neighbor set
    Delete {
        /// Neighbor-set name
        name: String,
    },
}

#[derive(Subcommand)]
enum PeerGroupAction {
    /// List configured peer groups
    List,
    /// Show one peer group by name
    Get {
        /// Peer-group name
        name: String,
    },
    /// Set (create or replace) a peer group from a JSON file
    Set {
        /// Peer-group name
        name: String,
        /// JSON file containing the peer-group definition
        #[arg(long, value_name = "PATH")]
        from_file: String,
    },
    /// Delete a peer group
    Delete {
        /// Peer-group name
        name: String,
    },
    /// Bind a neighbor to a peer group
    Attach {
        /// Neighbor address
        address: String,
        /// Peer-group name
        #[arg(long)]
        group: String,
    },
    /// Unbind a neighbor from its peer group
    Detach {
        /// Neighbor address
        address: String,
    },
}

#[derive(Subcommand)]
enum DynamicNeighborAction {
    /// List configured dynamic neighbor ranges
    List,
    /// Add a dynamic neighbor range
    Add {
        /// Prefix range (e.g. 10.0.0.0/24)
        prefix: String,
        /// Peer group the dynamic peers inherit
        #[arg(long)]
        peer_group: String,
        /// Expected remote ASN (0 = wildcard; eBGP-only groups exclude the local ASN)
        #[arg(long = "remote-asn", default_value_t = 0)]
        asn: u32,
        /// Optional description
        #[arg(long)]
        description: Option<String>,
    },
    /// Delete a dynamic neighbor range by prefix
    Delete {
        /// Prefix range to remove
        prefix: String,
    },
}

#[derive(Subcommand)]
enum FibTableAction {
    /// List the configured FIB tables and runtime availability
    List,
    /// Create or replace a FIB table by name (full definition, not a patch)
    Set {
        /// Table name (unique handle)
        name: String,
        /// Linux route table id. 254 is the main table of this host and needs
        /// --max-routes and --allowed-neighbor or --allowed-peer-group.
        #[arg(long)]
        table_id: u32,
        /// Kernel route metric / priority for daemon-owned rows
        #[arg(long)]
        metric: u32,
        /// Linux route protocol number (5..=255, except 197 reserved for `SRv6`).
        /// Omitted uses the daemon default 186 (bgp).
        #[arg(long, value_parser = commands::fib_table::parse_fib_protocol)]
        protocol: Option<u32>,
        /// Optional decision-only rpol policy name evaluated on the selected best route.
        /// Omitted installs every route that passes the filters.
        #[arg(long)]
        policy: Option<String>,
        /// Linux routing table id for recursive next-hop lookup (1..=254 or
        /// 256..=4294967295, except 255 local). Omitted disables.
        #[arg(long, value_parser = commands::fib_table::parse_fib_resolve_via_table)]
        resolve_via_table: Option<u32>,
        /// Address families (comma-separated, e.g. ipv4_unicast,ipv6_unicast).
        /// Empty defaults to both unicast families.
        #[arg(long, value_delimiter = ',')]
        families: Vec<String>,
        /// Peer-group allow-list (repeatable / comma-separated). Empty = all.
        #[arg(long = "allowed-peer-group", value_delimiter = ',')]
        allowed_peer_groups: Vec<String>,
        /// Neighbor-address allow-list (repeatable / comma-separated). Empty = all.
        #[arg(long = "allowed-neighbor", value_delimiter = ',')]
        allowed_neighbors: Vec<String>,
        /// Hard cap on eligible routes (rows). Unset = no cap.
        #[arg(long)]
        max_routes: Option<u32>,
        /// Global ECMP cap (1..=256). Unset/1 = single next-hop.
        #[arg(long)]
        maximum_paths: Option<u32>,
        /// Per-class eBGP ECMP cap (overrides maximum_paths for eBGP).
        #[arg(long)]
        maximum_paths_ebgp: Option<u32>,
        /// Per-class iBGP ECMP cap (overrides maximum_paths for iBGP).
        #[arg(long)]
        maximum_paths_ibgp: Option<u32>,
        /// Main table (254) only: install a default route learned from BGP.
        #[arg(long)]
        allow_default_route: bool,
        /// Preferred source address of installed routes (`src` in `ip route`):
        /// at most one IPv4 and one IPv6 address (repeatable / comma-separated)
        #[arg(long = "preferred-source", value_delimiter = ',')]
        preferred_sources: Vec<std::net::IpAddr>,
    },
    /// Delete a FIB table by name
    Delete {
        /// Table name to remove
        name: String,
    },
}

#[derive(Subcommand)]
#[expect(
    clippy::large_enum_variant,
    reason = "CLI subcommand enum is parsed once at startup"
)]
enum NeighborAction {
    /// Add a new neighbor
    ///
    /// The neighbor address comes before the subcommand:
    /// `rbgp neighbor ADDRESS add --remote-asn ASN`.
    ///
    /// Persists by writing the config file canonically: comments and layout
    /// are lost and its mode becomes 0600.
    #[command(override_usage = "rbgp neighbor <ADDRESS> add [OPTIONS] --remote-asn <ASN>")]
    Add {
        /// Remote AS of the peer: a number, `external` (any AS but the local
        /// one) or `internal` (the local AS, shown by `rbgp global`)
        #[arg(long = "remote-asn", value_parser = commands::neighbor::parse_remote_asn)]
        asn: commands::neighbor::RemoteAsnArg,
        /// Description
        #[arg(long)]
        description: Option<String>,
        /// Hold time in seconds (0 inherits the peer-group or default hold
        /// time; unlike TOML, does not disable the timer)
        #[arg(long)]
        hold_time: Option<u32>,
        /// Minimum hold time accepted from the peer (3..=65535)
        #[arg(long)]
        min_hold_time: Option<u32>,
        /// RFC 9687 send hold time in seconds (0 disables; must exceed
        /// the hold time; default: max(480, 2 x hold time))
        #[arg(long)]
        send_hold_time: Option<u32>,
        /// Max prefix limit (0 inherits the peer-group limit; unlike TOML,
        /// does not impose a zero bound)
        #[arg(long)]
        max_prefixes: Option<u32>,
        /// Peer group to assign atomically when adding the neighbor
        #[arg(long)]
        peer_group: Option<String>,
        /// Optional local source and inbound destination IP address for this neighbor
        #[arg(long)]
        local_address: Option<String>,
        /// Optional per-neighbor local ASN override (eBGP-only)
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        local_asn: Option<u32>,
        /// How local_asn modifies AS_PATH (replace, keep-global, or prepend-both)
        #[arg(long, value_parser = ["replace", "keep-global", "prepend-both"])]
        local_asn_mode: Option<String>,
        /// Accept routes with our own AS in the path, up to N times (0 refuses them)
        #[arg(long, value_name = "N", value_parser = clap::value_parser!(u32).range(0..=10))]
        allow_own_as: Option<u32>,
        /// Put our AS in place of the neighbor's in the AS_PATH sent to it (eBGP only)
        #[arg(long, conflicts_with = "no_as_override")]
        as_override: bool,
        /// Turn off as_override inherited from a peer group
        #[arg(long)]
        no_as_override: bool,
        /// TCP port to dial the neighbor on (default 179)
        #[arg(long, value_name = "PORT", value_parser = clap::value_parser!(u32).range(1..=65535))]
        remote_port: Option<u32>,
        /// Never dial the neighbor, only accept its connection
        #[arg(long, conflicts_with = "no_passive")]
        passive: bool,
        /// Dial the neighbor even if its peer group is passive
        #[arg(long)]
        no_passive: bool,
        /// Seconds to wait before dialing again (default 5), doubled on repeated failures
        #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u32).range(1..=300))]
        connect_retry_time: Option<u32>,
        /// Restart delay after a max-prefix teardown (must be greater than zero)
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        max_prefix_restart_seconds: Option<u32>,
        /// Address families (comma-separated)
        #[arg(long, value_delimiter = ',')]
        families: Vec<String>,
        /// Families that must be negotiated (comma-separated)
        #[arg(long, value_delimiter = ',')]
        required_families: Vec<String>,
        /// Enable transparent route-server client mode (eBGP only)
        #[arg(long, conflicts_with = "no_route_server_client")]
        route_server_client: bool,
        /// Explicitly disable inherited transparent route-server client mode
        #[arg(long)]
        no_route_server_client: bool,
        /// RFC 7947 per-client best-path (path-hiding mitigation);
        /// effective route-server-client mode is validated by the daemon
        #[arg(
            long,
            conflicts_with_all = ["no_per_client_best", "no_route_server_client"]
        )]
        per_client_best: bool,
        /// Explicitly disable inherited per-client best-path
        #[arg(long)]
        no_per_client_best: bool,
        /// Local BGP Role for RFC 9234 route-leak protection
        #[arg(long, value_name = "ROLE")]
        role: Option<String>,
        /// Require the peer to advertise a compatible BGP Role capability
        #[arg(long, conflicts_with = "no_strict_role")]
        strict_role: bool,
        /// Explicitly disable inherited strict-role enforcement
        #[arg(long)]
        no_strict_role: bool,
        /// Enable Add-Path receive
        #[arg(long, conflicts_with = "no_add_path")]
        add_path_receive: bool,
        /// Enable Add-Path send
        #[arg(long, conflicts_with = "no_add_path")]
        add_path_send: bool,
        /// Max paths per prefix for Add-Path send
        #[arg(long, conflicts_with = "no_add_path")]
        add_path_send_max: Option<u32>,
        /// Experimental Paths-Limit preference for Add-Path receive families
        #[arg(long, conflicts_with = "no_add_path")]
        paths_limit_receive_max: Option<u16>,
        /// Explicitly disable the complete inherited Add-Path block
        #[arg(long)]
        no_add_path: bool,
    },
    /// Delete this neighbor
    ///
    /// The neighbor address comes before the subcommand:
    /// `rbgp neighbor ADDRESS delete`.
    ///
    /// Persists by writing the config file canonically: comments and layout
    /// are lost and its mode becomes 0600.
    #[command(override_usage = "rbgp neighbor <ADDRESS> delete")]
    Delete,
    /// Enable this neighbor
    #[command(override_usage = "rbgp neighbor <ADDRESS> enable")]
    Enable,
    /// Disable this neighbor
    #[command(override_usage = "rbgp neighbor <ADDRESS> disable [OPTIONS]")]
    Disable {
        /// Disable reason
        #[arg(long)]
        reason: Option<String>,
    },
    /// Reset this neighbor's session (static peers retry; dynamic peers reconnect inbound)
    #[command(override_usage = "rbgp neighbor <ADDRESS> reset [OPTIONS]")]
    Reset {
        /// Shutdown communication sent with the reset (RFC 9003)
        #[arg(long)]
        reason: Option<String>,
    },
    /// Re-apply import policy by requesting an inbound route refresh
    #[command(override_usage = "rbgp neighbor <ADDRESS> refresh-in [OPTIONS]")]
    RefreshIn {
        /// Address family to refresh
        #[arg(short = 'a', long, value_parser = family_value)]
        family: Option<String>,
    },
    /// Re-send this peer's current exportable outbound routes
    #[command(override_usage = "rbgp neighbor <ADDRESS> refresh-out")]
    RefreshOut,
    /// Replay this peer's negotiated IPv4/IPv6 unicast routes with terminal UPDATE EoRs
    ///
    /// Reports scheduling only. Terminal BMP EoRs mark replay completion.
    #[command(override_usage = "rbgp neighbor <ADDRESS> replay-out")]
    ReplayOut,
    /// Compare inbound prefix limits with current counts and suggest values
    ///
    /// Lists every neighbor, or only the selected one. Each limit is compared
    /// with the count it is enforced against, before or after import policy.
    /// Read-only: nothing changes a limit or the configuration.
    #[command(override_usage = "rbgp neighbor [ADDRESS] prefix-limits [OPTIONS]")]
    PrefixLimits {
        /// Print the suggestions as arouteserver clients.yml entries
        #[arg(long)]
        clients_yml: bool,
    },
}

fn neighbor_action_name(action: &NeighborAction) -> &'static str {
    match action {
        NeighborAction::Add { .. } => "add",
        NeighborAction::Delete => "delete",
        NeighborAction::Enable => "enable",
        NeighborAction::Disable { .. } => "disable",
        NeighborAction::Reset { .. } => "reset",
        NeighborAction::RefreshIn { .. } => "refresh-in",
        NeighborAction::RefreshOut => "refresh-out",
        NeighborAction::ReplayOut => "replay-out",
        NeighborAction::PrefixLimits { .. } => "prefix-limits",
    }
}

#[derive(Subcommand)]
enum DiffAction {
    /// Compare the live Adj-RIB-Out against an incumbent NDJSON snapshot
    ///
    /// The snapshot format (`rbgp-ribsnap/2`) is one JSON object per line:
    /// a header record, route records, and a counted completion trailer
    /// (see docs/how-to/ribdiff.md). Comparison is semantic (multiset of paths
    /// per peer/family/NLRI; RFC 7911 path IDs are never compared) and
    /// fail-closed: equality is never asserted from incomplete, truncated,
    /// over-limit, or drifting input.
    #[command(after_help = "Exit codes:\n  \
        0  complete inputs, no semantic differences\n  \
        1  complete inputs, differences found\n  \
        2  incomplete, malformed, stale, mixed-generation, unsupported, or \
        over-limit input, or an operational error (equality never asserted)")]
    Advertised {
        /// Neighbor address to compare; may be repeated. Omit to compare
        /// every peer present in the snapshot.
        #[arg(long = "neighbor", value_name = "NEIGHBOR")]
        peer: Vec<String>,

        /// Path to the incumbent `rbgp-ribsnap/2` NDJSON snapshot
        #[arg(long, value_name = "PATH")]
        against: String,

        /// Address family filter (ipv4_unicast, ipv6_unicast); may be repeated
        #[arg(short = 'a', long, value_parser = family_value)]
        family: Vec<String>,

        /// Maximum retained routes per side; exceeding it refuses the
        /// comparison (exit 2)
        #[arg(long, default_value_t = 4_000_000)]
        max_routes: usize,

        /// Maximum snapshot bytes read; exceeding it refuses the
        /// comparison (exit 2)
        #[arg(long, default_value_t = 1 << 30)]
        max_input_bytes: u64,

        /// Attribute to exclude from comparison on both sides (origin,
        /// as_path, next_hop, med, local_pref, communities,
        /// extended_communities, large_communities, unknown); may be
        /// repeated
        #[arg(long, value_parser = ignore_attribute_value)]
        ignore_attribute: Vec<String>,

        /// Maximum detailed difference rows in human output (--json is
        /// always complete)
        #[arg(long, default_value_t = 20)]
        detail: usize,

        /// Aggregate wall-clock budget for the live query phase, starting
        /// after bounded local snapshot parsing and shared by ListNeighbors,
        /// GetGlobal and every ListAdvertisedRoutes page; expiry refuses
        /// the comparison (exit 2)
        #[arg(long, default_value_t = 120)]
        deadline: u64,
    },

    /// Compare two complete route snapshots without a daemon
    ///
    /// Use from-bmp or from-bgp captures toward the same observer.
    /// Both snapshots must have the same capture-round generation. All peers
    /// and attributes are compared, including ORIGINATOR_ID and CLUSTER_LIST
    /// as byte-exact unknown attributes (type codes 9 and 10).
    #[command(
        after_help = "Exit codes:\n  0  complete inputs, no semantic differences\n  1  complete inputs, differences found\n  2  incomplete, malformed, mixed-generation, over-limit, or unreadable input"
    )]
    Snapshots {
        /// Incumbent post-policy Adj-RIB-Out snapshot
        #[arg(value_hint = clap::ValueHint::FilePath)]
        incumbent: PathBuf,
        /// Rustbgpd post-policy Adj-RIB-Out snapshot
        #[arg(value_hint = clap::ValueHint::FilePath)]
        rustbgpd: PathBuf,
        /// Require both captures to cover this family, even for empty tables
        #[arg(long, value_enum)]
        family: Option<rustbgpctl::ribdiff_snapshot::CaptureFamily>,
        /// Maximum retained routes per input; exceeding it exits 2
        #[arg(long, default_value_t = 4_000_000)]
        max_routes: usize,
        /// Maximum bytes per input; exceeding it exits 2
        #[arg(long, default_value_t = 1 << 30)]
        max_input_bytes: u64,
        /// Maximum detailed difference rows in human output (--json is complete)
        #[arg(long, default_value_t = 20)]
        detail: usize,
    },

    /// Produce a route snapshot from an incumbent's own output
    /// (offline; no daemon connection)
    Snapshot {
        #[command(subcommand)]
        action: SnapshotAction,
    },
}

#[derive(Subcommand)]
enum SnapshotAction {
    /// Convert one BGP session to a VPN or EVPN snapshot
    ///
    /// Capture both OPENs through End-of-RIB. See docs/how-to/ribdiff.md
    /// for the five tab-separated TCP fields and capture command.
    #[command(
        name = "from-bgp",
        after_help = "Exit codes:\n  \
        0  snapshot emitted on stdout\n  \
        2  incomplete, malformed, over-limit or unreadable capture (nothing emitted)"
    )]
    Session {
        /// Ordered TCP payload rows for one session
        #[arg(value_hint = clap::ValueHint::FilePath)]
        file: PathBuf,
        /// Client address (compare only routes sent to this endpoint)
        #[arg(long = "neighbor")]
        peer: std::net::IpAddr,
        /// Require negotiation and End-of-RIB for this family
        #[arg(long, value_enum)]
        family: rustbgpctl::ribdiff_snapshot::CaptureFamily,
        /// Capture round shared by both reflectors
        #[arg(long, default_value_t = 1)]
        generation: u64,
    },

    /// Convert an RFC 6396 TABLE_DUMP_V2 MRT dump into a snapshot
    ///
    /// TABLE_DUMP_V2 is, by default, a collector RIB view — not a
    /// per-client post-policy Adj-RIB-Out. The required --view flag is
    /// the producer's attestation of what the dump actually is: only
    /// `adj-rib-out-capture` yields a snapshot; `loc-rib` and
    /// `adj-rib-in` are refused (exit 2) because comparing them against
    /// an Adj-RIB-Out would report false divergence or false equality.
    ///
    /// RFC 8050 Add-Path subtypes are supported (path identifiers are
    /// emitted as `path_id`); AS_PATH is decoded as 4-octet per RFC 6396
    /// §4.3.4, and both the abbreviated and full RFC 4760 MP_REACH_NLRI
    /// forms are accepted. See docs/how-to/ribdiff.md for the adapter contract.
    #[command(after_help = "Exit codes:\n  \
        0  snapshot emitted on stdout\n  \
        2  refused (non-comparable view) or malformed/unreadable input \
        (nothing emitted)")]
    FromMrt {
        /// Path to the MRT TABLE_DUMP_V2 file
        #[arg(value_hint = clap::ValueHint::FilePath)]
        file: PathBuf,

        /// Attestation of what the dump is: adj-rib-out-capture (a
        /// per-client post-policy capture; accepted), loc-rib, or
        /// adj-rib-in (both refused as non-comparable)
        #[arg(long, value_name = "VIEW", value_parser = snapshot_view_value)]
        view: String,

        /// Neighbor address the captured routes were advertised to
        #[arg(long = "neighbor", value_name = "NEIGHBOR")]
        peer: String,

        /// ASN of that neighbor
        #[arg(long = "neighbor-asn", value_name = "NEIGHBOR_ASN")]
        peer_asn: u32,

        /// Free-form provenance label appended to the header `source`
        #[arg(long)]
        source: Option<String>,

        /// Capture-round generation stamped into the header
        #[arg(long, default_value_t = 1)]
        generation: u64,
    },

    /// Convert a captured RFC 7854/8671 BMP byte stream into a snapshot
    ///
    /// Input is an offline file of raw BMP version 3 messages captured
    /// from the START of the incumbent's BMP session (e.g. the TCP
    /// payload of its BMP export); streaming-socket ingestion is out of
    /// scope. Only Route Monitoring for the post-policy Adj-RIB-Out view
    /// (O=1, L=1) contributes routes: Adj-RIB-In messages (O=0) are
    /// skipped with a note, and a pre-policy Adj-RIB-Out stream (O=1,
    /// L=0) is refused as non-comparable. Add-Path decoding follows the
    /// negotiation in each Peer Up's OPENs; live updates interleaved
    /// with the initial dump supersede dump entries; a reconnect or
    /// Peer Down invalidates the affected state. Every emitted
    /// peer/family must have reached End-of-RIB — an incomplete dump is
    /// refused, never emitted. See docs/how-to/ribdiff.md.
    #[command(after_help = "Exit codes:\n  \
        0  snapshot emitted on stdout\n  \
        2  refused: pre-policy view, incomplete (missing End-of-RIB), \
        malformed, truncated, out-of-sequence, or over-limit input \
        (nothing emitted)")]
    FromBmp {
        /// Path to the captured BMP byte stream
        #[arg(value_hint = clap::ValueHint::FilePath)]
        file: PathBuf,

        /// Neighbor address to emit; may be repeated. Omit to emit every
        /// complete global-instance peer (all of which must then be
        /// complete)
        #[arg(long = "neighbor", value_name = "NEIGHBOR")]
        peer: Vec<String>,

        /// Free-form provenance label appended to the header `source`
        #[arg(long)]
        source: Option<String>,

        /// Capture-round generation stamped into the header
        #[arg(long, default_value_t = 1)]
        generation: u64,
    },
}

#[derive(Subcommand)]
enum BfdAction {
    /// Show a single BFD session by peer address
    Show {
        /// Peer address
        address: String,
    },
}

#[derive(Subcommand)]
enum RpkiAction {
    /// Look up one customer's merged ASPA provider set
    Aspa {
        /// Customer AS number whose ASPA provider set to show
        #[arg(value_parser = clap::value_parser!(u32).range(1..))]
        customer_asn: u32,
    },
    /// Verify a literal effective AS_PATH for hypothetical eBGP unicast ingress
    VerifyPath {
        /// Space-separated decimal ASNs; AS_SET uses braces, for example "64500 {64501 64502}"
        #[arg(value_parser = commands::rpki::parse_aspa_literal)]
        as_path: String,
        /// Effective neighbor ASN (never inferred from the path)
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..))]
        neighbor_asn: u32,
        /// Local receiving role; none selects unconfigured-role upstream behavior
        #[arg(long, value_enum)]
        role: commands::rpki::LocalRole,
    },
    /// List configured RTR caches and accepted validation epochs
    Caches,
    /// List effective VRPs from the current authoritative table
    List {
        /// Prefix in CIDR form; without --below, lists VRPs covering it
        prefix: Option<String>,
        /// With PREFIX, list entries equal to or more specific than PREFIX
        #[arg(long, requires = "prefix")]
        below: bool,
        /// Filter by authorized origin AS number (AS0 is valid)
        #[arg(long)]
        origin_asn: Option<u32>,
    },
    /// Validate one CIDR prefix and origin ASN
    Validate {
        /// Route prefix in CIDR form, for example 192.0.2.0/24
        prefix: String,
        /// Origin AS number (AS0 is rejected by the daemon)
        origin_asn: u32,
    },
}

#[derive(Args, Default)]
struct RouteViewArgs {
    /// Prefix filter (e.g., 10.0.0.0/24)
    #[arg(short = 'p', long)]
    prefix: Option<String>,

    /// Show longer (more specific) prefixes matching --prefix
    #[arg(short = 'l', long)]
    longer: bool,

    /// Filter by origin ASN (last ASN in AS_PATH; 0 is rejected)
    #[arg(long, value_parser = parse_origin_asn)]
    origin_asn: Option<u32>,

    /// Filter by community (e.g., 65001:100 or BLACKHOLE); may be repeated
    #[arg(short = 'c', long, value_delimiter = ',')]
    community: Vec<String>,

    /// Filter by large community (e.g., 65001:100:200); may be repeated
    #[arg(long, value_delimiter = ',', value_parser = parse_large_community_str)]
    large_community: Vec<String>,

    /// Filter by recorded RPKI verdict
    #[arg(long)]
    rpki_state: Option<RouteRpkiState>,

    /// Filter by recorded ASPA verdict
    #[arg(long)]
    aspa_state: Option<RouteAspaState>,

    /// Filter by exact ASN membership in the represented AS path
    #[arg(long, value_parser = parse_nonzero_asn)]
    as_path_contains: Option<u32>,

    /// Continue a --limit listing from the next-page token a previous page printed
    #[arg(long, value_name = "TOKEN")]
    page_token: Option<String>,
}

#[derive(Subcommand)]
enum RibAction {
    /// Find the longest-prefix match in the global best-route table
    Lookup {
        /// IPv4 or IPv6 host address or CIDR prefix
        #[arg(value_name = "IP|CIDR", value_parser = parse_lookup_target)]
        target: String,
    },
    /// Show received routes from a neighbor
    #[command(visible_alias = "recv")]
    Received {
        /// Neighbor address
        #[arg(value_parser = clap::builder::NonEmptyStringValueParser::new())]
        address: String,
        /// Address family filter
        #[arg(short = 'a', long, value_parser = family_value)]
        family: Option<String>,
        /// Print only the number of matching received routes
        #[arg(long, conflicts_with = "age")]
        count: bool,
        /// Append the original route receive age
        #[arg(long, conflicts_with = "rejected")]
        age: bool,
        /// Show the retained rejected routes with their reject reasons
        /// instead of the accepted Adj-RIB-In (the looking-glass
        /// filtered-route view; [policy.reject_retention])
        #[arg(long, conflicts_with = "count")]
        rejected: bool,
        /// Show retained unicast routes before import policy, including rejects (requires retain_pre_policy).
        /// Human output streams pages. Discard partial output on error, or use --json to wait for all pages.
        #[arg(long, conflicts_with_all = ["count", "age", "rejected"])]
        pre_policy: bool,
        /// Return at most this many routes without walking the full table (1-1000)
        #[arg(long, value_parser = parse_route_limit, conflicts_with = "count")]
        limit: Option<u32>,
        #[command(flatten)]
        filters: RouteViewArgs,
    },
    /// Show advertised routes to a neighbor
    #[command(visible_alias = "sent")]
    Advertised {
        /// Neighbor address
        address: String,
        /// Address family filter
        #[arg(short = 'a', long, value_parser = family_value)]
        family: Option<String>,
        /// Print only the number of matching advertised routes
        #[arg(long, conflicts_with = "age")]
        count: bool,
        /// Append the original route receive age
        #[arg(long, conflicts_with = "explain")]
        age: bool,
        /// Explain whether this exact prefix would be advertised to the peer
        ///
        /// Without --source-peer and --source-path-id, the explanation covers
        /// one selected candidate: the ORR vantage winner for an ORR peer, the
        /// first permitted candidate for a per-client-best peer without
        /// Add-Path send, otherwise the Loc-RIB best. It is not a verdict on
        /// every path the peer can receive: with Add-Path send negotiated,
        /// another ranked path can still be sent after this candidate stops.
        #[arg(long, conflicts_with = "count")]
        explain: bool,
        /// Route Distinguisher ("asn:nn", "ip:nn", or 0x/0X plus 16 hex digits) - explain the
        /// VPNv4/VPNv6 export ladder for the (RD, prefix) identity,
        /// including the RFC 4684 RT-Constrain membership gate
        #[arg(long, requires = "explain", value_parser = clap::builder::NonEmptyStringValueParser::new())]
        rd: Option<String>,
        /// Explain the labeled-unicast (SAFI 4, RFC 8277) export ladder
        /// for the prefix instead of the plain unicast ladder
        #[arg(long, requires = "explain", conflicts_with = "rd")]
        labeled: bool,
        /// Adj-RIB-In peer that supplied the exact Add-Path candidate to
        /// explain instead of the selected best candidate; must be paired
        /// with --source-path-id
        #[arg(
            long,
            value_name = "PEER",
            requires_all = ["explain", "source_path_id"],
            conflicts_with_all = ["rd", "labeled"]
        )]
        source_peer: Option<String>,
        /// Inbound RFC 7911 path identifier of the exact source candidate;
        /// zero is valid and distinct from omitting the selector. Omitting
        /// both source flags explains only the selected best candidate.
        #[arg(
            long,
            value_name = "ID",
            requires_all = ["explain", "source_peer"],
            conflicts_with_all = ["rd", "labeled"]
        )]
        source_path_id: Option<u32>,
        /// Return at most this many routes without walking the full table (1-1000)
        #[arg(
            long,
            value_parser = parse_route_limit,
            conflicts_with_all = ["count", "explain"]
        )]
        limit: Option<u32>,
        #[command(flatten)]
        filters: RouteViewArgs,
    },
    /// Show RFC 7999 BLACKHOLE discard install status
    Blackholes,
    /// Show general unicast FIB route install status
    Fib {
        /// FIB table-name filter
        #[arg(long)]
        table: Option<String>,
        /// FIB route state filter: installed, rejected, failed, unresolved
        #[arg(long)]
        state: Option<String>,
        /// Exact reason-code filter, e.g. owned or route_limit_exceeded
        #[arg(long)]
        reason: Option<String>,
        /// Exact prefix filter, e.g. 203.0.113.0/24
        #[arg(long)]
        prefix: Option<String>,
        /// Source neighbor-address filter
        #[arg(long = "neighbor", value_name = "NEIGHBOR")]
        peer: Option<String>,
        /// Maximum FIB status rows in this page; omit for the full snapshot
        #[arg(
            long = "limit",
            value_parser = clap::value_parser!(u32).range(1..)
        )]
        page_size: Option<u32>,
        /// Page token returned by a previous FIB status page (requires --limit)
        #[arg(long)]
        page_token: Option<String>,
    },
    /// Show BGP-LS routes learned from peers (RFC 9552)
    #[command(name = "bgpls", visible_alias = "bgp-ls")]
    BgpLs {
        /// BGP-LS family filter: linkstate (aliases bgpls, bgp_ls) or
        /// linkstate_vpn (aliases bgpls_vpn, bgp_ls_vpn)
        #[arg(short = 'a', long, value_parser = family_value)]
        family: Option<String>,
        /// Neighbor IP address filter
        #[arg(long = "neighbor", value_name = "NEIGHBOR")]
        peer: Option<String>,
        /// NLRI type filter (1..=65535; 1=node, 2=link, 3=IPv4 prefix, 4=IPv6 prefix)
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=65535))]
        nlri_type: Option<u32>,
    },
    /// Show VPNv4/VPNv6 best routes or a received/advertised view (RFC 4364/4659)
    #[command(name = "vpn")]
    Vpn {
        /// VPN family filter: l3vpn_ipv4_unicast (alias vpnv4) or
        /// l3vpn_ipv6_unicast (alias vpnv6)
        #[arg(id = "family_view_family", short = 'a', long = "family", global = true, value_parser = family_value)]
        family: Option<String>,
        /// Source neighbor filter for best routes; peer views take a positional neighbor.
        #[arg(long = "neighbor", value_name = "NEIGHBOR")]
        peer: Option<String>,
        #[command(subcommand)]
        view: Option<FamilyRibViewAction>,
        #[command(flatten)]
        page: FamilyPageArgs,
        /// Canonical IP prefix; exact unless --longer is set.
        #[arg(id = "family_view_prefix", long = "prefix", global = true, value_parser = commands::evpn::parse_exact_prefix)]
        prefix: Option<String>,
        /// Include more specific prefixes matching --prefix.
        #[arg(id = "family_view_longer", short = 'l', long = "longer", global = true)]
        longer: bool,
        /// Exact Route Distinguisher (text or 0x plus 16 raw hex digits).
        #[arg(long, global = true, value_parser = commands::evpn::parse_page_rd)]
        rd: Option<String>,
    },
    /// Show labeled-unicast best routes or a received/advertised view (RFC 8277)
    #[command(name = "labeled")]
    Labeled {
        /// Labeled family filter: ipv4_labeled_unicast (alias labeled-v4) or
        /// ipv6_labeled_unicast (alias labeled-v6)
        #[arg(id = "family_view_family", short = 'a', long = "family", global = true, value_parser = family_value)]
        family: Option<String>,
        /// Source neighbor filter for best routes; peer views take a positional neighbor.
        #[arg(long = "neighbor", value_name = "NEIGHBOR")]
        peer: Option<String>,
        #[command(subcommand)]
        view: Option<FamilyRibViewAction>,
        #[command(flatten)]
        page: FamilyPageArgs,
        /// Canonical IP prefix; exact unless --longer is set.
        #[arg(id = "family_view_prefix", long = "prefix", global = true, value_parser = commands::evpn::parse_exact_prefix)]
        prefix: Option<String>,
        /// Include more specific prefixes matching --prefix.
        #[arg(id = "family_view_longer", short = 'l', long = "longer", global = true)]
        longer: bool,
    },
    /// Show RT-Constrain routes (RFC 4684, single IPv4 family)
    #[command(name = "rtc")]
    Rtc {
        /// Filter best routes by source. Use `rtc received PEER` for the peer's subscriptions.
        #[arg(long = "neighbor", value_name = "NEIGHBOR")]
        peer: Option<String>,
        #[command(subcommand)]
        view: Option<FamilyRibViewAction>,
        #[command(flatten)]
        page: FamilyPageArgs,
        /// Exact full RT membership; any form ListRtcRibRoutes prints.
        #[arg(long, global = true)]
        route_target: Option<String>,
        /// Membership origin AS.
        #[arg(long, global = true)]
        origin_as: Option<u32>,
    },
    /// Inject a route
    Add {
        /// Prefix (e.g., 10.0.0.0/24)
        prefix: String,
        /// Next hop address
        #[arg(long = "next-hop", value_name = "NEXT_HOP")]
        nexthop: String,
        /// Origin: igp, egp, incomplete (or 0, 1, 2)
        #[arg(long, value_parser = parse_origin)]
        origin: Option<u32>,
        /// Local preference
        #[arg(long)]
        local_pref: Option<u32>,
        /// MED
        #[arg(long)]
        med: Option<u32>,
        /// AS path (space-separated)
        #[arg(long, value_delimiter = ' ')]
        as_path: Vec<u32>,
        /// Communities (e.g., 65001:100 or BLACKHOLE)
        #[arg(long, value_delimiter = ',')]
        communities: Vec<String>,
        /// Large communities (e.g., 65001:100:200)
        #[arg(long, value_delimiter = ',')]
        large_communities: Vec<String>,
        /// Path ID for Add-Path
        #[arg(long)]
        path_id: Option<u32>,
    },
    /// Withdraw a route
    Delete {
        /// Prefix (e.g., 10.0.0.0/24)
        prefix: String,
        /// Path ID for Add-Path
        #[arg(long)]
        path_id: Option<u32>,
        /// Succeed and report "not present" when no injected route matches
        #[arg(long)]
        allow_missing: bool,
        /// Lease owner the injected route belongs to; without it
        /// only an unowned route is deleted
        #[arg(long, value_name = "NAME", conflicts_with = "override_owner")]
        owner: Option<String>,
        /// Delete the injected route whatever its lease owner, for example
        /// a stuck blackhole whose controller is gone
        #[arg(long)]
        override_owner: bool,
    },
}

#[derive(Subcommand)]
enum TopologyAction {
    /// List topology nodes (BGP-LS node identities across all peers)
    Nodes,
    /// List usable directed topology links (with IGP metrics)
    Links,
}

#[derive(Subcommand)]
enum FlowspecAction {
    /// Show committed post-export-policy rules toward a destination peer
    Advertised {
        /// Destination peer IP address (fe80::1%eth0 for a link-local peer)
        #[arg(value_parser = commands::neighbor::parse_peer_address)]
        peer: String,
        /// Global or VPN FlowSpec family; defaults to both global families
        #[arg(short = 'a', long, value_parser = family_value)]
        family: Option<String>,
    },
    /// Show retained received candidates, including infeasible and nonselected rules
    Received {
        /// Source peer IP address (fe80::1%eth0 for a link-local peer)
        #[arg(value_parser = commands::neighbor::parse_peer_address)]
        peer: String,
        /// Global or VPN FlowSpec family; defaults to both global families
        #[arg(short = 'a', long, value_parser = family_value)]
        family: Option<String>,
    },
    /// Add a FlowSpec rule
    Add {
        /// Address family (ipv4_flowspec, ipv6_flowspec, l3vpn_ipv4_flowspec, l3vpn_ipv6_flowspec)
        #[arg(short = 'a', long, value_parser = family_value)]
        family: String,
        /// Route distinguisher (required for VPN families), e.g. 65000:100
        #[arg(long)]
        rd: Option<String>,
        /// VPN scope route target; repeat for multiple targets
        #[arg(long = "route-target")]
        route_targets: Vec<String>,
        /// Match components; repeat the flag or separate them with spaces
        ///
        /// Examples: --match "dest=10.0.0.0/24" --match "port>=1024 & <=65535";
        /// --match "proto==6 tcp-flags=0x0012/any"
        ///
        /// For tcp-flags and fragment, /any matches any masked bit;
        /// /match or no suffix requires all masked bits. Older daemons
        /// reject /any. Prefix a value with ! to negate the test.
        #[arg(long = "match", action = clap::ArgAction::Append)]
        components: Vec<String>,
        /// Actions (e.g., drop, rate=1000, redirect=65001:100)
        ///
        /// Use drop (rate=0) or a rate, not both. Only redirect may repeat.
        #[arg(long, value_delimiter = ' ')]
        action: Vec<String>,
    },
    /// Delete a FlowSpec rule
    Delete {
        /// Address family (ipv4_flowspec, ipv6_flowspec, l3vpn_ipv4_flowspec, l3vpn_ipv6_flowspec)
        #[arg(short = 'a', long, value_parser = family_value)]
        family: String,
        /// Route distinguisher identifying the VPN rule
        #[arg(long)]
        rd: Option<String>,
        /// Match components identifying the rule
        ///
        /// Examples: --match "dest=10.0.0.0/24" --match "port>=1024 & <=65535";
        /// --match "proto==6 tcp-flags=0x0012/any"
        ///
        /// For tcp-flags and fragment, /any matches any masked bit;
        /// /match or no suffix requires all masked bits. Older daemons
        /// reject /any. Prefix a value with ! to negate the test.
        #[arg(long = "match", action = clap::ArgAction::Append)]
        components: Vec<String>,
        /// Succeed and report "not present" when no injected rule matches
        #[arg(long)]
        allow_missing: bool,
        /// Lease owner the injected rule belongs to; without it
        /// only an unowned rule is deleted
        #[arg(long, value_name = "NAME", conflicts_with = "override_owner")]
        owner: Option<String>,
        /// Delete the injected rule whatever its lease owner, for example
        /// a stuck filter whose controller is gone
        #[arg(long)]
        override_owner: bool,
    },
}

#[derive(Subcommand)]
enum EventsAction {
    /// Watch the unified live event stream
    Watch {
        /// Event category filter: route, session, policy, dataplane, evpn, bfd
        #[arg(long = "category", value_delimiter = ',')]
        categories: Vec<String>,

        /// Neighbor address filter
        #[arg(long = "neighbor", value_name = "NEIGHBOR")]
        address: Option<String>,

        /// Address family filter (ipv4_unicast or ipv6_unicast)
        #[arg(short = 'a', long, value_parser = family_value)]
        family: Option<String>,

        /// Exact prefix filter, e.g. 203.0.113.0/24
        #[arg(long)]
        prefix: Option<String>,

        /// Event type filter (comma-separated)
        #[arg(
            long = "type",
            value_delimiter = ',',
            value_parser = EventTypeValues(commands::watch::EventTypeScope::All)
        )]
        event_types: Vec<String>,

        /// Print recent route history before tailing the live stream.
        /// Applies only to route-capable event streams. Replays the
        /// daemon's process-local route ring, which resets on restart.
        #[arg(long, default_value_t = 0)]
        backfill: u32,
    },
    /// Show recent session lifecycle events
    Sessions {
        /// Neighbor address filter
        #[arg(long = "neighbor", value_name = "NEIGHBOR")]
        address: Option<String>,

        /// Session event type filter (comma-separated)
        #[arg(
            long = "type",
            value_delimiter = ',',
            value_parser = EventTypeValues(commands::watch::EventTypeScope::Session)
        )]
        event_types: Vec<String>,

        /// Maximum recent session events to return (default 100)
        #[arg(long, value_parser = parse_limit_or_all)]
        limit: Option<u32>,

        /// Return the daemon's full retained session event window
        #[arg(long, conflicts_with = "limit")]
        all: bool,
    },
    /// Show recent policy / neighbor-set / peer-group / chain mutation events
    Policy {
        /// Neighbor address filter. Only peer-scoped policy events match.
        #[arg(long = "neighbor", value_name = "NEIGHBOR")]
        address: Option<String>,

        /// Policy event type filter (comma-separated)
        #[arg(
            long = "type",
            value_delimiter = ',',
            value_parser = EventTypeValues(commands::watch::EventTypeScope::Policy)
        )]
        event_types: Vec<String>,

        /// Maximum recent policy events to return (default 100)
        #[arg(long, value_parser = parse_limit_or_all)]
        limit: Option<u32>,

        /// Return the daemon's full retained policy event window
        #[arg(long, conflicts_with = "limit")]
        all: bool,
    },
    /// Show recent EVPN route events
    Evpn {
        /// Neighbor address filter. Matches current and previous best-path peer.
        #[arg(long = "neighbor", value_name = "NEIGHBOR")]
        address: Option<String>,

        /// EVPN route type filter (1..=6)
        #[arg(long, value_parser = clap::value_parser!(u32).range(1..=6))]
        route_type: Option<u32>,

        /// Route Distinguisher filter, e.g. "65000:100"
        #[arg(long)]
        rd: Option<String>,

        /// EVPN event type filter (comma-separated)
        #[arg(
            long = "type",
            value_delimiter = ',',
            value_parser = EventTypeValues(commands::watch::EventTypeScope::Evpn)
        )]
        event_types: Vec<String>,

        /// Maximum recent EVPN events to return (default 100)
        #[arg(long, value_parser = parse_limit_or_all)]
        limit: Option<u32>,

        /// Return the daemon's full retained EVPN event window
        #[arg(long, conflicts_with = "limit")]
        all: bool,
    },
}

#[derive(Args, Default)]
struct FamilyPageArgs {
    /// Maximum rows in the page (default 100 for peer views and filtered queries).
    #[arg(long = "limit", global = true, value_parser = clap::value_parser!(u32).range(1..=1000))]
    page_size: Option<u32>,
    /// Opaque token from the previous page. Continue with the same filters on the live table.
    #[arg(id = "family_page_token", long = "page-token", global = true)]
    page_token: Option<String>,
}

#[derive(Subcommand)]
enum FamilyRibViewAction {
    /// Retained accepted post-policy input from one source neighbor.
    Received {
        /// Source neighbor whose accepted routes to inspect.
        #[arg(value_parser = commands::neighbor::parse_peer_address)]
        peer: String,
    },
    /// Committed local export toward one destination; rows retain source peers.
    Advertised {
        /// Destination neighbor whose committed exports to inspect.
        #[arg(value_parser = commands::neighbor::parse_peer_address)]
        peer: String,
    },
}

fn family_cli_scope(
    view: Option<FamilyRibViewAction>,
    peer_filter: Option<String>,
) -> Result<(i32, String, String), CliError> {
    match view {
        None => Ok((
            proto::FamilyRouteView::Best as i32,
            String::new(),
            peer_filter.unwrap_or_default(),
        )),
        Some(view) => {
            if peer_filter.is_some() {
                return Err(CliError::Argument(
                    "peer views use a positional neighbor, not --neighbor".into(),
                ));
            }
            let (view, peer) = match view {
                FamilyRibViewAction::Received { peer } => (proto::FamilyRouteView::Received, peer),
                FamilyRibViewAction::Advertised { peer } => {
                    (proto::FamilyRouteView::Advertised, peer)
                }
            };
            Ok((view as i32, peer, String::new()))
        }
    }
}

#[derive(Args)]
struct EvpnLocViewArgs {
    /// Only this EVPN route type (1..=6).
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=6))]
    route_type: Option<u32>,
    /// Source neighbor filter for the installed best route.
    #[arg(long = "neighbor")]
    peer: Option<String>,
    /// Exact Route Distinguisher (text or 0x plus 16 raw hex digits).
    #[arg(long, value_parser = commands::evpn::parse_page_rd)]
    rd: Option<String>,
    /// Exact Type 2 MAC address.
    #[arg(long, value_parser = commands::evpn::parse_mac)]
    mac: Option<String>,
    /// Exact 10-byte Ethernet Segment Identifier.
    #[arg(long, value_parser = commands::evpn::parse_esi)]
    esi: Option<String>,
    /// VXLAN VNI in either label; MPLS routes do not match.
    #[arg(long, value_parser = clap::value_parser!(u32).range(0..=16777215))]
    vni: Option<u32>,
    #[command(flatten)]
    page: FamilyPageArgs,
}

#[derive(Args)]
struct EvpnPeerViewArgs {
    /// Source neighbor (received) or destination neighbor (advertised).
    peer: String,
    /// Only this route type (1..=6).
    #[arg(long, value_parser = clap::value_parser!(u32).range(1..=6))]
    route_type: Option<u32>,
    /// Exact Route Distinguisher (text or 0x plus 16 raw hex digits).
    #[arg(long)]
    rd: Option<String>,
    /// Exact Type 2 MAC address.
    #[arg(long, value_parser = commands::evpn::parse_mac)]
    mac: Option<String>,
    /// Exact 10-byte Ethernet Segment Identifier.
    #[arg(long, value_parser = commands::evpn::parse_esi)]
    esi: Option<String>,
    /// VXLAN VNI in either label; MPLS routes do not match.
    #[arg(long, value_parser = clap::value_parser!(u32).range(0..=16777215))]
    vni: Option<u32>,
    /// Maximum rows in this page (1..=1000).
    #[arg(
        long = "limit",
        default_value_t = 100,
        value_parser = clap::value_parser!(u32).range(1..=1000)
    )]
    page_size: u32,
    /// Opaque token from the previous live page. Keep the same peer and filters.
    #[arg(long)]
    page_token: Option<String>,
}

impl EvpnPeerViewArgs {
    fn into_request(self) -> proto::ListPeerEvpnRoutesRequest {
        proto::ListPeerEvpnRoutesRequest {
            neighbor_address: self.peer,
            route_type_filter: self.route_type.unwrap_or(0),
            rd_filter: self.rd.unwrap_or_default(),
            page_size: self.page_size,
            page_token: self.page_token.unwrap_or_default(),
            mac_filter: self.mac.unwrap_or_default(),
            esi_filter: self.esi.unwrap_or_default(),
            vni_filter: self.vni,
        }
    }
}

#[derive(Subcommand)]
enum EvpnAction {
    /// Bounded, filtered page of installed EVPN best routes.
    Best(EvpnLocViewArgs),
    /// Accepted post-policy EVPN routes from a peer; absence does not prove it sent none.
    Received(EvpnPeerViewArgs),
    /// Committed EVPN routes advertised to a peer (rows retain their source peer).
    Advertised(EvpnPeerViewArgs),
    /// Explain one exact EVPN key, its selection, and optional export destination.
    Explain {
        #[command(subcommand)]
        route: EvpnExplainSelector,
    },
    /// Inject a Type 2 MAC/IP route.
    AddMacIp {
        /// Route Distinguisher: "asn:value", "ip:value", or 0x/0X plus 16 hex digits.
        #[arg(long)]
        rd: String,
        /// Ethernet-tag identifying the EVI (default 0).
        #[arg(long, default_value_t = 0)]
        ethernet_tag: u32,
        /// MAC address "aa:bb:cc:dd:ee:ff".
        #[arg(long)]
        mac: String,
        /// Host IP (optional — MAC-only route if omitted).
        #[arg(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        ip: Option<String>,
        /// VNI for this EVI (required).
        #[arg(long)]
        label: u32,
        /// Optional second label for RFC 9135 symmetric IRB.
        #[arg(long)]
        label2: Option<u32>,
        /// VTEP loopback IP (next-hop).
        #[arg(long)]
        next_hop: String,
        /// Optional route targets, each "asn:value".
        #[arg(long, value_delimiter = ',')]
        rt: Vec<String>,
        /// Disable the RFC 8365 VXLAN encapsulation ext community.
        #[arg(long)]
        no_vxlan_encap: bool,
    },
    /// Inject a Type 3 IMET route.
    AddImet {
        /// Route Distinguisher: "asn:value", "ip:value", or 0x/0X plus 16 hex digits.
        #[arg(long)]
        rd: String,
        /// Ethernet-tag identifying the EVI (default 0).
        #[arg(long, default_value_t = 0)]
        ethernet_tag: u32,
        /// Originator IP (required for Type 3).
        #[arg(long, visible_alias = "originator-ip")]
        ip: String,
        /// VTEP loopback IP (next-hop).
        #[arg(long)]
        next_hop: String,
        /// Optional route targets, each "asn:value".
        #[arg(long, value_delimiter = ',')]
        rt: Vec<String>,
        /// Disable the RFC 8365 VXLAN encapsulation ext community.
        #[arg(long)]
        no_vxlan_encap: bool,
    },
    /// Inject a Type 5 IP Prefix route.
    AddIpPrefix {
        /// Route Distinguisher: "asn:value", "ip:value", or 0x/0X plus 16 hex digits.
        #[arg(long)]
        rd: String,
        /// Ethernet Tag ID. Must be 0 for supported Type 5 injection.
        #[arg(long, default_value_t = 0)]
        ethernet_tag: u32,
        /// IP prefix, e.g. "10.0.0.0/24" or "2001:db8::/48".
        #[arg(long)]
        prefix: String,
        /// L3VNI for this IP-VRF.
        #[arg(long)]
        label: u32,
        /// VTEP loopback IP (next-hop).
        #[arg(long)]
        next_hop: String,
        /// Optional Type 5 Gateway IP for overlay-index injection. Omit for interface-less Type 5.
        #[arg(long)]
        gateway: Option<String>,
        /// Router MAC extended community value. Required unless --no-vxlan-encap is set.
        #[arg(long)]
        router_mac: Option<String>,
        /// Optional route targets, each "asn:value".
        #[arg(long, value_delimiter = ',')]
        rt: Vec<String>,
        /// Disable the RFC 8365 VXLAN encapsulation ext community.
        #[arg(long)]
        no_vxlan_encap: bool,
    },
    /// Withdraw a Type 2 MAC/IP route by its key fields.
    DeleteMacIp {
        /// Route Distinguisher: "asn:value", "ip:value", or 0x/0X plus 16 hex digits.
        #[arg(long)]
        rd: String,
        /// Ethernet-tag identifying the EVI (default 0).
        #[arg(long, default_value_t = 0)]
        ethernet_tag: u32,
        /// MAC address "aa:bb:cc:dd:ee:ff".
        #[arg(long)]
        mac: String,
        /// Host IP (omit for the MAC-only route).
        #[arg(long, value_parser = clap::builder::NonEmptyStringValueParser::new())]
        ip: Option<String>,
    },
    /// Withdraw a Type 3 IMET route by its key fields.
    DeleteImet {
        /// Route Distinguisher: "asn:value", "ip:value", or 0x/0X plus 16 hex digits.
        #[arg(long)]
        rd: String,
        /// Ethernet-tag identifying the EVI (default 0).
        #[arg(long, default_value_t = 0)]
        ethernet_tag: u32,
        /// Originator IP.
        #[arg(long, visible_alias = "originator-ip")]
        ip: String,
    },
    /// Withdraw a Type 5 IP Prefix route by its key fields.
    DeleteIpPrefix {
        /// Route Distinguisher: "asn:value", "ip:value", or 0x/0X plus 16 hex digits.
        #[arg(long)]
        rd: String,
        /// Ethernet Tag ID. Must be 0 for Type 5 withdrawal.
        #[arg(long, default_value_t = 0)]
        ethernet_tag: u32,
        /// IP prefix, e.g. "10.0.0.0/24" or "2001:db8::/48".
        #[arg(long)]
        prefix: String,
    },
    /// Clear one duplicate-MAC local-origin quarantine.
    ClearDuplicateMac {
        /// L2VNI containing the quarantined MAC.
        #[arg(long)]
        vni: u32,
        /// MAC address "aa:bb:cc:dd:ee:ff".
        #[arg(long)]
        mac: String,
    },
    /// List active duplicate-MAC local-origin quarantines.
    DuplicateMacQuarantines,
    /// Ethernet Segment runtime controls and diagnose state.
    Es {
        #[command(subcommand)]
        action: EsAction,
    },
    /// Show the committed EVPN runtime generation.
    Runtime,
    /// List local EVPN instances configured on this VTEP
    ///
    /// Empty when the daemon is acting purely as an EVPN route
    /// reflector.
    Instances,
    /// List rustbgpd-owned FDB nexthop groups (aliasing ECMP).
    Nexthops,
    /// List managed EVPN netdev ownership/status rows.
    ManagedNetdevs,
    /// List configured IP-VRFs and their readiness verdict
    ///
    /// Lists IP-VRFs with the readiness verdict
    /// from the most recent reconcile pass.
    Vrfs {
        /// Operator-facing IP-VRF name. When provided, fetch just
        /// this one VRF with detailed not-ready reasons; otherwise
        /// list every configured IP-VRF.
        name: Option<String>,
    },
    /// Summarize EVPN VTEP alpha state and key metrics.
    Diagnose,
}

#[derive(Args)]
struct EvpnExplainArgs {
    /// Exact Route Distinguisher: text or 0x plus 16 raw hex digits.
    #[arg(long, value_parser = commands::evpn::parse_rd)]
    rd: String,
    /// Look up this accepted source; absence does not explain import rejection.
    #[arg(long, value_parser = commands::neighbor::parse_peer_address)]
    received_from: Option<String>,
    /// Evaluate current export gates and committed local state for this peer.
    #[arg(long, value_parser = commands::neighbor::parse_peer_address)]
    advertised_to: Option<String>,
}

#[derive(Subcommand)]
enum EvpnExplainSelector {
    /// Type 6: exact selective multicast key (flags are not identity).
    Smet {
        #[command(flatten)]
        common: EvpnExplainArgs,
        /// Ethernet Tag ID (default 0)
        #[arg(long, default_value_t = 0)]
        ethernet_tag: u32,
        /// Exact source IP or '*' for wildcard
        #[arg(long, value_parser = commands::evpn::parse_smet_address)]
        source: proto::EvpnSmetAddress,
        /// Exact group IP or '*' for wildcard (requires wildcard source)
        #[arg(long, value_parser = commands::evpn::parse_smet_address)]
        group: proto::EvpnSmetAddress,
        /// Originating router IP (its address family is independent)
        #[arg(long)]
        originator_ip: std::net::IpAddr,
    },
    /// Type 2: omitted IP selects the MAC-only key, not all host IPs.
    MacIp {
        #[command(flatten)]
        common: EvpnExplainArgs,
        /// Ethernet Tag ID (default 0)
        #[arg(long, default_value_t = 0)]
        ethernet_tag: u32,
        /// MAC address, e.g. "aa:bb:cc:dd:ee:ff"
        #[arg(long, value_parser = commands::evpn::parse_mac)]
        mac: String,
        /// Host IP; omit for the MAC-only key
        #[arg(long)]
        ip: Option<std::net::IpAddr>,
    },
    /// Type 3: exact inclusive multicast originator.
    Imet {
        #[command(flatten)]
        common: EvpnExplainArgs,
        /// Ethernet Tag ID (default 0)
        #[arg(long, default_value_t = 0)]
        ethernet_tag: u32,
        /// Originating router IP
        #[arg(long)]
        originator_ip: std::net::IpAddr,
        /// Exact EAD-per-ES companion RD for caller-selected SRv6 Argument inspection
        #[arg(long, requires = "argument_esi", value_parser = commands::evpn::parse_rd)]
        argument_rd: Option<String>,
        /// Nonzero ESI of the EAD-per-ES companion (Ethernet Tag is MAX_ET)
        #[arg(long, requires = "argument_rd", value_parser = commands::evpn::parse_argument_esi)]
        argument_esi: Option<String>,
    },
    /// Type 4: exact Ethernet Segment and originator.
    Es {
        #[command(flatten)]
        common: EvpnExplainArgs,
        /// Ethernet Segment Identifier: 10 colon-separated hex octets
        #[arg(long, value_parser = commands::evpn::parse_esi)]
        esi: String,
        /// Originating router IP
        #[arg(long)]
        originator_ip: std::net::IpAddr,
    },
    /// Type 5: exact canonical prefix; nonzero Ethernet Tags are supported.
    IpPrefix {
        #[command(flatten)]
        common: EvpnExplainArgs,
        /// Ethernet Tag ID (default 0)
        #[arg(long, default_value_t = 0)]
        ethernet_tag: u32,
        /// Canonical IP prefix, e.g. "10.0.0.0/24"
        #[arg(long, value_parser = commands::evpn::parse_exact_prefix)]
        prefix: String,
    },
    /// Type 1 per-ES: the Ethernet Tag is always MAX_ET.
    EadPerEs {
        #[command(flatten)]
        common: EvpnExplainArgs,
        /// Ethernet Segment Identifier: 10 colon-separated hex octets
        #[arg(long, value_parser = commands::evpn::parse_esi)]
        esi: String,
    },
    /// Type 1 per-EVI: MAX_ET is not a per-EVI key.
    EadPerEvi {
        #[command(flatten)]
        common: EvpnExplainArgs,
        /// Ethernet Segment Identifier: 10 colon-separated hex octets
        #[arg(long, value_parser = commands::evpn::parse_esi)]
        esi: String,
        /// Ethernet Tag ID (below 4294967295, which is reserved for per-ES routes)
        #[arg(long, value_parser = clap::value_parser!(u32).range(..i64::from(u32::MAX)))]
        ethernet_tag: u32,
    },
}

impl EvpnExplainSelector {
    fn into_request(self) -> proto::ExplainEvpnRouteRequest {
        use proto::evpn_route_selector::Route;
        let srv6_argument_companion = match &self {
            Self::Imet {
                argument_rd: Some(rd),
                argument_esi: Some(esi),
                ..
            } => Some(proto::EvpnRouteSelector {
                rd: rd.clone(),
                route: Some(Route::EadPerEs(proto::EvpnEadSelector {
                    esi: esi.clone(),
                    ethernet_tag: u32::MAX,
                })),
            }),
            _ => None,
        };
        let (common, route) = match self {
            Self::Smet {
                common,
                ethernet_tag,
                source,
                group,
                originator_ip,
            } => (
                common,
                Route::Smet(proto::EvpnSmetSelector {
                    ethernet_tag,
                    source: Some(source),
                    group: Some(group),
                    originator_ip: originator_ip.to_string(),
                }),
            ),
            Self::MacIp {
                common,
                ethernet_tag,
                mac,
                ip,
            } => (
                common,
                Route::MacIp(proto::EvpnMacIpSelector {
                    ethernet_tag,
                    mac,
                    ip: ip.map(|ip| ip.to_string()).unwrap_or_default(),
                }),
            ),
            Self::Imet {
                common,
                ethernet_tag,
                originator_ip,
                ..
            } => (
                common,
                Route::Imet(proto::EvpnImetSelector {
                    ethernet_tag,
                    originator_ip: originator_ip.to_string(),
                }),
            ),
            Self::Es {
                common,
                esi,
                originator_ip,
            } => (
                common,
                Route::Es(proto::EvpnEsSelector {
                    esi,
                    originator_ip: originator_ip.to_string(),
                }),
            ),
            Self::IpPrefix {
                common,
                ethernet_tag,
                prefix,
            } => (
                common,
                Route::IpPrefix(proto::EvpnIpPrefixSelector {
                    ethernet_tag,
                    prefix,
                }),
            ),
            Self::EadPerEs { common, esi } => (
                common,
                Route::EadPerEs(proto::EvpnEadSelector {
                    esi,
                    ethernet_tag: u32::MAX,
                }),
            ),
            Self::EadPerEvi {
                common,
                esi,
                ethernet_tag,
            } => (
                common,
                Route::EadPerEvi(proto::EvpnEadSelector { esi, ethernet_tag }),
            ),
        };
        proto::ExplainEvpnRouteRequest {
            key: Some(proto::EvpnRouteSelector {
                rd: common.rd,
                route: Some(route),
            }),
            received_from: common.received_from.unwrap_or_default(),
            advertised_to: common.advertised_to.unwrap_or_default(),
            srv6_argument_companion,
        }
    }
}

#[derive(Subcommand)]
enum EsAction {
    /// List configured Ethernet Segments
    ///
    /// Joins configuration with live drain, DF/AC-gate, same-ESI
    /// bias, and FDB-NHG state.
    List {
        /// Optional ESI filter as 10 colon-separated hex octets.
        esi: Option<String>,
    },
    /// Drain an Ethernet Segment before access-circuit maintenance
    ///
    /// Withdraws its Type 4 + EAD routes (exiting DF election) and the
    /// member VNIs' local Type 2 routes, and suppresses new local-MAC
    /// origination. In-memory only — a daemon restart clears the drain.
    Drain {
        /// ESI as 10 colon-separated hex octets,
        /// e.g. "00:11:22:33:44:55:66:77:88:99".
        esi: String,
    },
    /// Undrain an Ethernet Segment
    ///
    /// Re-originates its Type 4 + EAD routes, re-runs DF election, and
    /// replays cached local MAC state.
    Undrain {
        /// ESI as 10 colon-separated hex octets,
        /// e.g. "00:11:22:33:44:55:66:77:88:99".
        esi: String,
    },
}

fn resolve_family(family: &Option<String>, accepted: &[&str]) -> Result<Option<i32>, CliError> {
    family
        .as_deref()
        .map(|f| output::parse_family_in(f, accepted))
        .transpose()
}

struct RibStatusFilterArgs<'a> {
    family: &'a Option<String>,
    prefix: &'a Option<String>,
    longer: bool,
    explain: bool,
    explain_peer: &'a Option<String>,
    origin_asn: Option<u32>,
    community: &'a [String],
    large_community: &'a [String],
    rpki_state: &'a Option<RouteRpkiState>,
    aspa_state: &'a Option<RouteAspaState>,
    as_path_contains: Option<u32>,
}

fn reject_rib_status_filters(
    binary_name: &str,
    command: &str,
    filters: RibStatusFilterArgs<'_>,
) -> Result<(), CliError> {
    if filters.family.is_some()
        || filters.prefix.is_some()
        || filters.longer
        || filters.explain
        || filters.explain_peer.is_some()
        || filters.origin_asn.is_some()
        || !filters.community.is_empty()
        || !filters.large_community.is_empty()
        || filters.rpki_state.is_some()
        || filters.aspa_state.is_some()
        || filters.as_path_contains.is_some()
    {
        if command == "fib" {
            return Err(CliError::Argument(format!(
                "rib fib does not support parent route filters; put FIB status filters after `fib`, for example `{binary_name} rib fib --prefix 203.0.113.0/24`"
            )));
        }
        if (command == "vpn" || command == "labeled")
            && (filters.prefix.is_some() || filters.longer)
        {
            return Err(CliError::Argument(format!(
                "put --prefix and --longer after `{command}`; they filter `rib {command}`, for example `{binary_name} rib {command} --prefix 203.0.113.0/24 --longer`"
            )));
        }
        return Err(CliError::Argument(format!(
            "rib {command} does not support route filters; use `{binary_name} rib {command}`"
        )));
    }
    Ok(())
}

fn route_count_requested(parent_count: bool, view_count: bool) -> bool {
    parent_count || view_count
}

fn route_age_requested(parent_age: bool, view_age: bool) -> bool {
    parent_age || view_age
}

fn merge_scoped_option<T>(
    flag: &str,
    parent: Option<T>,
    view: Option<T>,
) -> Result<Option<T>, CliError> {
    if parent.is_some() && view.is_some() {
        return Err(CliError::Argument(format!(
            "{flag} may be specified either before or after the route view, not both"
        )));
    }
    Ok(parent.or(view))
}

fn merge_route_view_filters(
    mut parent: commands::rib::RouteFilterOpts,
    view: RouteViewArgs,
    view_limit: Option<u32>,
) -> Result<commands::rib::RouteFilterOpts, CliError> {
    parent.prefix = merge_scoped_option("--prefix", parent.prefix, view.prefix)?;
    parent.origin_asn = merge_scoped_option("--origin-asn", parent.origin_asn, view.origin_asn)?;
    parent.rpki_state = merge_scoped_option("--rpki-state", parent.rpki_state, view.rpki_state)?;
    parent.aspa_state = merge_scoped_option("--aspa-state", parent.aspa_state, view.aspa_state)?;
    parent.as_path_contains = merge_scoped_option(
        "--as-path-contains",
        parent.as_path_contains,
        view.as_path_contains,
    )?;
    parent.limit = merge_scoped_option("--limit", parent.limit, view_limit)?;
    parent.page_token = merge_scoped_option("--page-token", parent.page_token, view.page_token)?;
    parent.longer |= view.longer;
    parent.community.extend(
        view.community
            .iter()
            .map(|value| parse_community_str(value))
            .collect::<Result<Vec<_>, _>>()
            .map_err(CliError::Argument)?,
    );
    parent.large_community.extend(view.large_community);
    Ok(parent)
}

fn accepted_route_filters_requested(filters: &commands::rib::RouteFilterOpts) -> bool {
    filters.prefix.is_some()
        || filters.longer
        || filters.origin_asn.is_some()
        || !filters.community.is_empty()
        || !filters.large_community.is_empty()
        || filters.rpki_state.is_some()
        || filters.aspa_state.is_some()
        || filters.as_path_contains.is_some()
}

fn route_view_filters_requested(filters: &RouteViewArgs) -> bool {
    filters.prefix.is_some()
        || filters.longer
        || filters.origin_asn.is_some()
        || !filters.community.is_empty()
        || !filters.large_community.is_empty()
        || filters.rpki_state.is_some()
        || filters.aspa_state.is_some()
        || filters.as_path_contains.is_some()
}

fn reject_duplicate_route_view_option<T>(
    flag: &str,
    parent: &Option<T>,
    view: &Option<T>,
) -> Result<(), CliError> {
    if parent.is_some() && view.is_some() {
        return Err(CliError::Argument(format!(
            "{flag} may be specified either before or after the route view, not both"
        )));
    }
    Ok(())
}

fn validate_explain_family(family: Option<&str>, prefix: Option<&str>) -> Result<(), CliError> {
    let prefix = prefix.ok_or_else(|| {
        CliError::Argument("--explain requires --prefix with an exact CIDR".into())
    })?;
    let Some(family) = family else {
        return Ok(());
    };
    let ipv4 = match output::canonical_family(family) {
        Some("ipv4_unicast") => true,
        Some("ipv6_unicast") => false,
        Some(_) => {
            return Err(CliError::Argument(format!(
                "--explain does not support address family: {family}"
            )));
        }
        None => {
            return Err(output::unknown_family_error(
                family,
                output::UNICAST_FAMILIES,
            ));
        }
    };
    let (address, _) = output::parse_prefix_addr(prefix).map_err(CliError::Argument)?;
    if address.is_ipv4() != ipv4 {
        return Err(CliError::Argument(format!(
            "--family {family} does not match prefix {prefix}"
        )));
    }
    Ok(())
}

/// Reject route-view combinations before opening the gRPC transport.
///
/// Clap catches conflicts within one argument scope, but parent-compatible
/// flags and their natural post-subcommand forms occupy separate scopes. Keep
/// those cross-scope checks just as immediate as native Clap diagnostics.
fn validate_rib_route_view_action(command: &Command) -> Result<(), CliError> {
    let Command::Rib {
        action,
        family,
        prefix,
        longer,
        explain: parent_explain,
        count: parent_count,
        origin_asn,
        community,
        large_community,
        rpki_state,
        aspa_state,
        as_path_contains,
        limit,
        page_token,
        ..
    } = command
    else {
        return Ok(());
    };

    let page_token_without_limit = || {
        Err(CliError::Argument(
            "--page-token requires --limit; pass the same --limit and filters as the page that printed the token".into(),
        ))
    };
    match action {
        None => {
            if page_token.is_some() && limit.is_none() {
                return page_token_without_limit();
            }
            if *parent_explain {
                validate_explain_family(family.as_deref(), prefix.as_deref())?;
            }
            if limit.is_some() && *parent_explain {
                return Err(CliError::Argument(
                    "--explain cannot be combined with --limit".into(),
                ));
            }
        }
        Some(RibAction::Received {
            family: view_family,
            count: view_count,
            rejected,
            pre_policy,
            limit: view_limit,
            filters,
            ..
        }) => {
            reject_duplicate_route_view_option("--family", family, view_family)?;
            reject_duplicate_route_view_option("--prefix", prefix, &filters.prefix)?;
            reject_duplicate_route_view_option("--origin-asn", origin_asn, &filters.origin_asn)?;
            reject_duplicate_route_view_option("--rpki-state", rpki_state, &filters.rpki_state)?;
            reject_duplicate_route_view_option("--aspa-state", aspa_state, &filters.aspa_state)?;
            reject_duplicate_route_view_option(
                "--as-path-contains",
                as_path_contains,
                &filters.as_path_contains,
            )?;
            reject_duplicate_route_view_option("--limit", limit, view_limit)?;
            reject_duplicate_route_view_option("--page-token", page_token, &filters.page_token)?;
            if (page_token.is_some() || filters.page_token.is_some())
                && limit.is_none()
                && view_limit.is_none()
            {
                return page_token_without_limit();
            }

            if filters.longer && prefix.is_none() && filters.prefix.is_none() {
                return Err(CliError::Argument("--longer requires --prefix".into()));
            }

            let any_limit = limit.is_some() || view_limit.is_some();
            if route_count_requested(*parent_count, *view_count) && any_limit {
                return Err(CliError::Argument(
                    "--count cannot be combined with --limit".into(),
                ));
            }
            if *parent_explain {
                return Err(CliError::Argument(
                    "--explain is only valid for the default best-routes view (rib --prefix X --explain)".into(),
                ));
            }
            if *pre_policy
                && (prefix.is_some()
                    || *longer
                    || origin_asn.is_some()
                    || !community.is_empty()
                    || !large_community.is_empty()
                    || rpki_state.is_some()
                    || aspa_state.is_some()
                    || as_path_contains.is_some()
                    || page_token.is_some()
                    || route_view_filters_requested(filters)
                    || filters.page_token.is_some())
            {
                return Err(CliError::Argument(
                    "--pre-policy supports only --family and --limit".into(),
                ));
            }
            if *rejected
                && (family.is_some()
                    || view_family.is_some()
                    || prefix.is_some()
                    || *longer
                    || origin_asn.is_some()
                    || !community.is_empty()
                    || !large_community.is_empty()
                    || rpki_state.is_some()
                    || aspa_state.is_some()
                    || as_path_contains.is_some()
                    || limit.is_some()
                    || route_view_filters_requested(filters)
                    || view_limit.is_some())
            {
                return Err(CliError::Argument(
                    "--rejected does not support accepted-route family, prefix, path-attribute, or limit filters".into(),
                ));
            }
        }
        Some(RibAction::Advertised {
            family: view_family,
            count: view_count,
            explain,
            limit: view_limit,
            filters,
            ..
        }) => {
            reject_duplicate_route_view_option("--family", family, view_family)?;
            reject_duplicate_route_view_option("--prefix", prefix, &filters.prefix)?;
            reject_duplicate_route_view_option("--origin-asn", origin_asn, &filters.origin_asn)?;
            reject_duplicate_route_view_option("--rpki-state", rpki_state, &filters.rpki_state)?;
            reject_duplicate_route_view_option("--aspa-state", aspa_state, &filters.aspa_state)?;
            reject_duplicate_route_view_option(
                "--as-path-contains",
                as_path_contains,
                &filters.as_path_contains,
            )?;
            reject_duplicate_route_view_option("--limit", limit, view_limit)?;
            reject_duplicate_route_view_option("--page-token", page_token, &filters.page_token)?;
            if (page_token.is_some() || filters.page_token.is_some())
                && limit.is_none()
                && view_limit.is_none()
            {
                return page_token_without_limit();
            }

            if filters.longer && prefix.is_none() && filters.prefix.is_none() {
                return Err(CliError::Argument("--longer requires --prefix".into()));
            }

            let any_limit = limit.is_some() || view_limit.is_some();
            if route_count_requested(*parent_count, *view_count) && any_limit {
                return Err(CliError::Argument(
                    "--count cannot be combined with --limit".into(),
                ));
            }
            if *parent_explain {
                return Err(CliError::Argument(
                    "--explain is only valid for the default best-routes view (rib --prefix X --explain)".into(),
                ));
            }
            if *explain && any_limit {
                return Err(CliError::Argument(
                    "--explain cannot be combined with --limit".into(),
                ));
            }
            if *explain {
                validate_explain_family(
                    family.as_deref().or(view_family.as_deref()),
                    prefix.as_deref().or(filters.prefix.as_deref()),
                )?;
            }
        }
        Some(_) if limit.is_some() => {
            return Err(CliError::Argument(
                "--limit is only valid for best, received, or advertised routes".into(),
            ));
        }
        Some(_) if page_token.is_some() => {
            return Err(CliError::Argument(
                "--page-token is only valid for best, received, or advertised routes".into(),
            ));
        }
        Some(
            RibAction::Vpn {
                family: view_family,
                ..
            }
            | RibAction::Labeled {
                family: view_family,
                ..
            }
            | RibAction::BgpLs {
                family: view_family,
                ..
            },
        ) => reject_duplicate_route_view_option("--family", family, view_family)?,
        Some(_) => {}
    }
    Ok(())
}

/// Reject parent route filters on `rib add` and `rib delete` before connecting.
///
/// Those actions read only their own fields. The other route-view parent
/// options (`--count`, `--age`, `--limit`, `--page-token`) already have
/// dedicated validators; `--explain` keeps its existing refusal.
fn validate_rib_add_delete_route_filters(
    command: &Command,
    binary_name: &str,
) -> Result<(), CliError> {
    let Command::Rib {
        action: Some(action @ (RibAction::Add { .. } | RibAction::Delete { .. })),
        family,
        prefix,
        longer,
        explain,
        explain_peer,
        origin_asn,
        community,
        large_community,
        rpki_state,
        aspa_state,
        as_path_contains,
        ..
    } = command
    else {
        return Ok(());
    };
    if *explain || explain_peer.is_some() {
        return Err(CliError::Argument(
            "--explain is only valid for the default best-routes view (rib --prefix X --explain)"
                .into(),
        ));
    }
    let command_name = match action {
        RibAction::Add { .. } => "add",
        RibAction::Delete { .. } => "delete",
        _ => unreachable!(),
    };
    reject_rib_status_filters(
        binary_name,
        command_name,
        RibStatusFilterArgs {
            family,
            prefix,
            longer: *longer,
            explain: false,
            explain_peer: &None,
            origin_asn: *origin_asn,
            community,
            large_community,
            rpki_state,
            aspa_state,
            as_path_contains: *as_path_contains,
        },
    )
}

/// `--vrf` on a subcommand that has no form for a VRF.
fn validate_vrf_action(command: &Command) -> Result<(), CliError> {
    let refused = match command {
        Command::Neighbor {
            vrf: Some(_),
            action,
            compare,
            ..
        } => {
            compare.is_some()
                || matches!(
                    action,
                    Some(
                        NeighborAction::Add { .. }
                            | NeighborAction::Delete
                            | NeighborAction::ReplayOut
                            | NeighborAction::PrefixLimits { .. }
                    )
                )
        }
        Command::Rib {
            vrf: Some(_),
            action,
            rd,
            ..
        } => match action {
            None => rd.is_some(),
            Some(RibAction::Lookup { .. } | RibAction::Fib { .. }) => false,
            Some(RibAction::Received {
                rejected,
                pre_policy,
                ..
            }) => *rejected || *pre_policy,
            Some(RibAction::Advertised { rd, labeled, .. }) => rd.is_some() || *labeled,
            Some(_) => true,
        },
        _ => false,
    };
    if refused {
        return Err(CliError::Argument(
            "--vrf is not available with this command".into(),
        ));
    }
    Ok(())
}

/// Whether the daemon has to know the `vrf` field of the command's request.
/// The neighbor list needs no such field: the CLI filters it.
fn requests_vrf(command: &Command) -> bool {
    matches!(
        command,
        Command::Neighbor {
            vrf: Some(_),
            address: Some(_),
            ..
        } | Command::Rib { vrf: Some(_), .. }
            | Command::Gshut { vrf: Some(_), .. }
    )
}

fn validate_rib_count_action(command: &Command) -> Result<(), CliError> {
    let Command::Rib { action, count, .. } = command else {
        return Ok(());
    };
    match action {
        None => Ok(()),
        Some(RibAction::Received {
            count: view_count,
            rejected,
            pre_policy,
            ..
        }) => {
            if route_count_requested(*count, *view_count) && *rejected {
                Err(CliError::Argument(
                    "--count cannot be combined with --rejected".into(),
                ))
            } else if route_count_requested(*count, *view_count) && *pre_policy {
                Err(CliError::Argument(
                    "--count cannot be combined with --pre-policy".into(),
                ))
            } else {
                Ok(())
            }
        }
        Some(RibAction::Advertised {
            count: view_count,
            explain,
            ..
        }) => {
            if route_count_requested(*count, *view_count) && *explain {
                Err(CliError::Argument(
                    "--count cannot be combined with --explain".into(),
                ))
            } else {
                Ok(())
            }
        }
        Some(_) if *count => Err(CliError::Argument(
            "--count is only valid for best, received, or advertised routes".into(),
        )),
        Some(_) => Ok(()),
    }
}

fn validate_rib_age_action(command: &Command) -> Result<(), CliError> {
    let Command::Rib {
        action,
        count,
        age,
        explain: parent_explain,
        ..
    } = command
    else {
        return Ok(());
    };
    match action {
        None => Ok(()),
        Some(RibAction::Received {
            count: view_count,
            age: view_age,
            rejected,
            pre_policy,
            ..
        }) => {
            let age = route_age_requested(*age, *view_age);
            if age && route_count_requested(*count, *view_count) {
                Err(CliError::Argument(
                    "--age cannot be combined with --count".into(),
                ))
            } else if age && *parent_explain {
                Err(CliError::Argument(
                    "--age cannot be combined with --explain".into(),
                ))
            } else if age && *rejected {
                Err(CliError::Argument(
                    "--age cannot be combined with --rejected".into(),
                ))
            } else if age && *pre_policy {
                Err(CliError::Argument(
                    "--age cannot be combined with --pre-policy".into(),
                ))
            } else {
                Ok(())
            }
        }
        Some(RibAction::Advertised {
            count: view_count,
            age: view_age,
            explain,
            ..
        }) => {
            let age = route_age_requested(*age, *view_age);
            if age && route_count_requested(*count, *view_count) {
                Err(CliError::Argument(
                    "--age cannot be combined with --count".into(),
                ))
            } else if age && (*parent_explain || *explain) {
                Err(CliError::Argument(
                    "--age cannot be combined with --explain".into(),
                ))
            } else {
                Ok(())
            }
        }
        Some(_) if *age => Err(CliError::Argument(
            "--age is only valid for best, received, or advertised routes".into(),
        )),
        Some(_) => Ok(()),
    }
}

/// Omitted `--limit` keeps the 100-event default; `--all` asks the daemon for
/// its whole retained window, which the RPC spells as limit 0.
fn events_limit(limit: Option<u32>, all: bool) -> u32 {
    if all { 0 } else { limit.unwrap_or(100) }
}

fn reject_events_parent_filters_for_subcommand(
    subcommand: &str,
    address: &Option<String>,
    family: &Option<String>,
    prefix: &Option<String>,
    limit: Option<u32>,
) -> Result<(), CliError> {
    if address.is_some() || family.is_some() || prefix.is_some() || limit.is_some() {
        return Err(CliError::Argument(format!(
            "`events` route-history filters must be used without a subcommand; put live/history filters after `{subcommand}` instead"
        )));
    }
    Ok(())
}

/// Parse a canonical `global:local1:local2` large-community filter.
///
/// The API treats a malformed filter as matching no routes.
fn parse_large_community_str(value: &str) -> Result<String, String> {
    let invalid = || {
        format!(
            "invalid large community {value:?} (expected global:local1:local2 with canonical 32-bit values)"
        )
    };
    let mut parts = value.split(':');
    for _ in 0..3 {
        let part = parts.next().ok_or_else(invalid)?;
        if !part.as_bytes().first().is_some_and(u8::is_ascii_digit)
            || (part.len() > 1 && part.starts_with('0'))
            || part.parse::<u32>().is_err()
        {
            return Err(invalid());
        }
    }
    if parts.next().is_some() {
        return Err(invalid());
    }
    Ok(value.to_owned())
}

/// One-shot commands do not need a worker per host core: building that pool
/// dominated startup on many-core hosts. Nothing in the CLI uses
/// `block_in_place`, which panics on this flavor.
fn cli_runtime() -> std::io::Result<tokio::runtime::Runtime> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
}

fn main() {
    let runtime = match cli_runtime() {
        Ok(runtime) => runtime,
        Err(error) => {
            use std::io::Write as _;
            let _ = writeln!(std::io::stderr(), "Error: cannot start runtime: {error}");
            std::process::exit(1);
        }
    };
    runtime.block_on(async_main());
}

async fn async_main() {
    let binary_name = invoked_binary_name();
    let mut cli = parse_cli(binary_name);

    cli.no_color |= std::env::var_os("NO_COLOR").is_some()
        || std::env::var_os("TERM").is_some_and(|term| term == "dumb");
    if cli.no_color || cli.json || cli.json_lines {
        owo_colors::set_override(false);
    }

    let error_exit = error_exit_code(&cli.command);
    if let Err(error) = run(cli, binary_name).await {
        if let Some(diagnostic) = main_error_diagnostic(&error) {
            rustbgpctl::report_err!("{diagnostic}");
        }
        std::process::exit(error_exit);
    }
}

/// Exit status for an error that ends `run`. The diff commands follow
/// `diff`(1), where 1 means "differences found", so they report an error
/// as 2; every other command reports it as 1.
fn error_exit_code(command: &Command) -> i32 {
    match command {
        Command::Diff { .. }
        | Command::Config {
            action: ConfigAction::Diff { .. },
        } => commands::diff::EXIT_INCOMPARABLE,
        _ => 1,
    }
}

fn main_error_diagnostic(error: &CliError) -> Option<String> {
    if matches!(
        error,
        CliError::Io(io_error) if io_error.kind() == std::io::ErrorKind::BrokenPipe
    ) {
        None
    } else {
        Some(format!("Error: {error}"))
    }
}

fn invoked_binary_name() -> &'static str {
    BINARY_NAME
}

fn cli_command(binary_name: &'static str) -> clap::Command {
    group_root_help(scope_global_help(
        Cli::command().name(binary_name).bin_name(binary_name),
    ))
}

fn completion_command(binary_name: &'static str) -> clap::Command {
    scope_globals(Cli::command().name(binary_name).bin_name(binary_name), true)
}

/// Global flags that only some command paths accept. `Only` paths are exact;
/// an `Except` path also covers its descendants. `run` still validates the
/// flag combination; this table controls help and completion visibility.
const SCOPED_GLOBALS: &[(&str, ScopedGlobal)] = &[
    ("json_lines", ScopedGlobal::Only(PAGED_RIB_PATHS)),
    ("pager", ScopedGlobal::Only(PAGED_RIB_PATHS)),
    (
        "json_version",
        ScopedGlobal::Except(&[
            "bmp",
            "nexthop",
            "completions",
            "config diff",
            "config check",
            "config import",
            "diff",
            "doctor",
            "events",
            "man",
            "metrics",
            "mrt-dump",
            "policy check",
            "policy fmt",
            "prepare-restart",
            "top",
            "watch",
        ]),
    ),
];

const PAGED_RIB_PATHS: &[&str] = &["rib", "rib received", "rib advertised"];

enum ScopedGlobal {
    Only(&'static [&'static str]),
    Except(&'static [&'static str]),
}

impl ScopedGlobal {
    fn shown_on(&self, path: &str) -> bool {
        match self {
            // Exact: `rib` accepts the flag, `rib blackholes` does not.
            Self::Only(paths) => paths.contains(&path),
            Self::Except(paths) => !paths.iter().any(|excluded| {
                path.strip_prefix(excluded)
                    .is_some_and(|rest| rest.is_empty() || rest.starts_with(' '))
            }),
        }
    }
}

/// Subcommand help lists the global flags under their own
/// heading, after the command's own options, and hides the scoped ones on
/// paths that reject them. Parser/help mode copies every global root argument
/// to each subcommand so parsing and flag positions are unchanged. Completion
/// mode copies only those accepted on the path, without global propagation.
fn scope_global_help(command: clap::Command) -> clap::Command {
    scope_globals(command, false)
}

fn scope_globals(mut command: clap::Command, completions: bool) -> clap::Command {
    fn visit(
        mut command: clap::Command,
        path: &str,
        globals: &[clap::Arg],
        completions: bool,
    ) -> clap::Command {
        let names: Vec<String> = command
            .get_subcommands()
            .map(|sub| sub.get_name().to_owned())
            .collect();
        for name in names {
            let sub_path = if path.is_empty() {
                name.clone()
            } else {
                format!("{path} {name}")
            };
            command = command.mut_subcommand(&name, |mut sub| {
                for arg in globals {
                    let shown = SCOPED_GLOBALS
                        .iter()
                        .find(|(id, _)| arg.get_id() == id)
                        .is_none_or(|(_, scope)| scope.shown_on(&sub_path));
                    if completions && !shown {
                        continue;
                    }
                    let mut arg = arg
                        .clone()
                        .help_heading("Global options")
                        .hide(arg.is_hide_set() || !shown);
                    if completions {
                        // Every path has its own copied globals, so Clap must
                        // not propagate the root's wider set back into it.
                        arg = arg.global(false);
                        if arg.get_id() == "json"
                            && !ScopedGlobal::Only(PAGED_RIB_PATHS).shown_on(&sub_path)
                        {
                            arg = arg.conflicts_with(clap::builder::Resettable::Reset);
                        }
                        if arg.get_id() == "json_version" {
                            arg = arg.value_parser(if is_neighbor_command_path(&sub_path) {
                                clap::builder::PossibleValuesParser::new(["2"])
                            } else if is_flowspec_command_path(&sub_path) {
                                clap::builder::PossibleValuesParser::new(["1", "2"])
                            } else {
                                clap::builder::PossibleValuesParser::new(["1"])
                            });
                        }
                    }
                    sub = sub.arg(arg);
                }
                visit(sub, &sub_path, globals, completions)
            });
        }
        command
    }

    for (id, _) in SCOPED_GLOBALS {
        debug_assert!(
            command
                .get_arguments()
                .any(|arg| arg.get_id() == id && arg.is_global_set()),
            "scoped global {id} is a global root argument"
        );
    }
    let globals: Vec<_> = command
        .get_arguments()
        .filter(|arg| arg.is_global_set())
        .cloned()
        .collect();
    if completions {
        command = command.mut_args(|arg| arg.global(false));
    }
    visit(command, "", &globals, completions)
}

// Presentation only: command paths, aliases, and parser order stay in Clap.
const ROOT_HELP_GROUPS: &[(&str, &[&str])] = &[
    (
        "Inspect",
        &[
            "global", "neighbor", "bfd", "bmp", "rpki", "topology", "orr", "nexthop",
        ],
    ),
    ("Routes", &["rib", "flowspec", "evpn", "vrf", "diff"]),
    ("Policy", &["policy", "neighbor-set"]),
    (
        "Configuration",
        &[
            "config",
            "reload",
            "peer-group",
            "dynamic-neighbor",
            "fib-table",
            "gshut",
            "prepare-restart",
            "shutdown",
        ],
    ),
    (
        "Diagnostics",
        &[
            "health", "doctor", "metrics", "top", "watch", "events", "mrt-dump",
        ],
    ),
    ("Reference", &["completions", "man", "help"]),
];

fn group_root_help(command: clap::Command) -> clap::Command {
    // Native help prepares root metadata, including the generated help command,
    // without recursively building every descendant as Command::build would.
    let mut display = command.clone();
    let _ = display.render_help();
    let header = *command.get_styles().get_header();
    let mut groups = String::new();
    for (heading, names) in ROOT_HELP_GROUPS {
        let mut group = display
            .clone()
            .help_template("{subcommands}")
            .mut_subcommands(|sub| {
                let hidden = sub.is_hide_set() || !names.contains(&sub.get_name());
                sub.hide(hidden)
            });
        groups.push_str(&format!("{header}{heading}:{header:#}\n"));
        // Clap uses the same short summaries in both short and long help.
        let rendered = group.render_help().ansi().to_string();
        groups.push_str(rendered.trim_end());
        groups.push_str("\n\n");
    }
    // Root help has no existing before_help content. Using its native value
    // slot keeps braces in command descriptions from becoming template tags.
    command
        .before_help(groups.trim_end().to_string())
        .help_template(format!(
            "{{about-with-newline}}\n{{usage-heading}} {{usage}}\n\n\
         {{before-help}}{header}Options:{header:#}\n{{options}}{{after-help}}"
        ))
}

/// `EX_USAGE` from sysexits(3). Clap's default of 2 would collide with the
/// detailed "changes present" and "red checks" codes.
const USAGE_EXIT_CODE: i32 = 64;

/// Flag and subcommand spellings removed before v1, with their
/// replacements. Clap's similarity tip cannot connect `--peer` to
/// `--neighbor` (it suggests `--pager`), so a parse failure on one of
/// these adds an explicit tip.
const REMOVED_SPELLINGS: [(&str, &str); 7] = [
    ("--peer", "--neighbor"),
    ("--asn", "--remote-asn"),
    ("--peer-asn", "--neighbor-asn"),
    ("--address", "--neighbor"),
    ("--page-size", "--limit"),
    ("--nexthop", "--next-hop"),
    ("softreset", "refresh-in"),
];

/// Keep clap's error and usage, but replace misleading similarity suggestions
/// for familiar commands and removed spellings.
fn with_command_tip(mut error: clap::Error, args: &[std::ffi::OsString]) -> clap::Error {
    use clap::error::{ContextKind, ContextValue, ErrorKind};
    if error.kind() == ErrorKind::InvalidSubcommand {
        // The tips fit `rbgp WORD` only. A nested command's usage names its
        // parent: `Usage: rbgp policy [OPTIONS] <COMMAND>`.
        let nested = error.get(ContextKind::Usage).is_some_and(|usage| {
            let usage = usage.to_string();
            let word = usage.split_whitespace().nth(2);
            word.is_some_and(|word| !word.starts_with(['[', '<']))
        });
        if nested {
            return error;
        }
        let Some(ContextValue::String(name)) = error.get(ContextKind::InvalidSubcommand) else {
            return error;
        };
        let tip = match name.as_str() {
            "show" => "use `rbgp neighbor` for peers or `rbgp rib` for routes",
            "monitor" => {
                "use `rbgp watch` for route updates or `rbgp events watch` for live events"
            }
            "peer" | "peers" => "use `rbgp neighbor` to inspect peers",
            "interface" | "interfaces" => {
                "use `rbgp neighbor` and pass the interface name for an unnumbered peer"
            }
            "ls" => "use `rbgp rib` to list routes",
            _ => return error,
        };
        error.remove(ContextKind::SuggestedSubcommand);
        error.insert(
            ContextKind::Suggested,
            ContextValue::StyledStrs(vec![tip.into()]),
        );
        return error;
    }
    if error.kind() == ErrorKind::MissingRequiredArgument {
        let token = matches!(
            error.get(ContextKind::InvalidArg),
            Some(ContextValue::Strings(missing))
                if missing.iter().any(|arg| arg.starts_with("--expected-runtime-snapshot-token"))
        );
        if token {
            let tip = "`rbgp config plan CANDIDATE` prints the token, and the whole \
                       `config apply` command with it";
            error.insert(
                ContextKind::Suggested,
                ContextValue::StyledStrs(vec![tip.into()]),
            );
        }
        return error;
    }
    if error.kind() != ErrorKind::UnknownArgument {
        return error;
    }
    let Some(ContextValue::String(argument)) = error.get(ContextKind::InvalidArg) else {
        return error;
    };
    let usage = match error.get(ContextKind::Usage) {
        Some(ContextValue::StyledStr(usage)) => usage.to_string(),
        _ => String::new(),
    };
    let neighbor_usage = usage.contains("rbgp neighbor");
    let neighbor_action = usage
        .split_whitespace()
        .skip_while(|word| *word != "neighbor")
        .skip(1)
        .find(|word| {
            !word.starts_with('[')
                && !word.starts_with('<')
                && !word.starts_with('-')
                && !word.starts_with('(')
        });
    let neighbor_list = neighbor_action.is_none() && usage.contains("rbgp neighbor [");
    // A scope such as `%eth0` is part of an address here.
    let is_address = argument
        .split('%')
        .next()
        .is_some_and(|address| address.parse::<std::net::IpAddr>().is_ok());
    let flag = argument
        .split_once('=')
        .map_or(argument.as_str(), |(flag, _)| flag);
    if flag == "--address" && neighbor_usage {
        error.remove(ContextKind::SuggestedArg);
        let tip = match neighbor_action {
            Some(action) => format!(
                "`--address` was removed; put the neighbor address before the subcommand, \
                 as in `rbgp neighbor ADDRESS {action}`"
            ),
            None => "`--address` was removed; pass the neighbor address positionally: \
                     `rbgp neighbor ADDRESS`"
                .to_string(),
        };
        error.insert(
            ContextKind::Suggested,
            ContextValue::StyledStrs(vec![tip.into()]),
        );
        return error;
    }
    let change = commands::neighbor::CHANGE_EXISTING;
    let tip = match argument.as_str() {
        // Only without a selector before the action is this one misplaced. The
        // parser itself tells a selector from an option's value.
        _ if is_address && let Some(action) = neighbor_action => cli_command(BINARY_NAME)
            .ignore_errors(true)
            .try_get_matches_from(args)
            .is_ok_and(|matches| {
                matches
                    .subcommand_matches("neighbor")
                    .is_some_and(|neighbor| !neighbor.contains_id("address"))
            })
            .then(|| {
                format!(
                    "the neighbor address comes before the subcommand, as in \
                         `rbgp neighbor {argument} {action}`"
                )
            }),
        _ if !neighbor_list => None,
        "set" | "change" | "edit" | "modify" | "update" => Some(change.to_string()),
        // `rbgp neighbor set 192.0.2.1`: the command was read as the address.
        address if address.parse::<std::net::IpAddr>().is_ok() => Some(format!(
            "the address comes first, as in `rbgp neighbor {address} COMMAND`; {change}"
        )),
        _ => None,
    };
    if let Some(tip) = tip {
        error.insert(
            ContextKind::Suggested,
            ContextValue::StyledStrs(vec![tip.into()]),
        );
        return error;
    }
    let Some((removed, replacement)) = REMOVED_SPELLINGS
        .iter()
        .find(|(removed, _)| *removed == flag)
    else {
        return error;
    };
    error.remove(ContextKind::SuggestedArg);
    let tip = format!("`{removed}` was removed; use `{replacement}`");
    error.insert(
        ContextKind::Suggested,
        ContextValue::StyledStrs(vec![tip.into()]),
    );
    error
}

fn parse_cli(binary_name: &'static str) -> Cli {
    let mut command = cli_command(binary_name);
    let args: Vec<_> = std::env::args_os().collect();
    command
        .try_get_matches_from_mut(&args)
        .map_err(|error| with_command_tip(error, &args))
        .and_then(|matches| Cli::from_arg_matches(&matches))
        .and_then(|cli| {
            if cli.tls.tls_cert.is_some() != cli.tls.tls_key.is_some() {
                return Err(command.error(
                    clap::error::ErrorKind::MissingRequiredArgument,
                    "--tls-cert and --tls-key must be supplied together",
                ));
            }
            if cli.json && cli.json_lines {
                return Err(command.error(
                    clap::error::ErrorKind::ArgumentConflict,
                    "--json cannot be used with --json-lines",
                ));
            }
            if let Command::Neighbor {
                wide,
                state,
                peer_group,
                action: Some(_),
                ..
            } = &cli.command
            {
                let list_only = [
                    ("--wide", *wide),
                    ("--state", state.is_some()),
                    ("--peer-group", peer_group.is_some()),
                ];
                if let Some((option, _)) = list_only.iter().find(|(_, given)| *given) {
                    return Err(command.error(
                        clap::error::ErrorKind::ArgumentConflict,
                        format!("{option} applies only to the neighbor list"),
                    ));
                }
            }
            if let Command::Rib {
                action:
                    Some(
                        RibAction::Vpn {
                            longer: true,
                            prefix: None,
                            ..
                        }
                        | RibAction::Labeled {
                            longer: true,
                            prefix: None,
                            ..
                        },
                    ),
                ..
            } = &cli.command
            {
                return Err(command.error(
                    clap::error::ErrorKind::MissingRequiredArgument,
                    "--longer requires --prefix",
                ));
            }
            // The address precedes the action, so clap cannot require it for
            // some actions only.
            if let Command::Neighbor {
                address: None,
                action: Some(action),
                ..
            } = &cli.command
                && !matches!(action, NeighborAction::PrefixLimits { .. })
            {
                let neighbor = command.find_subcommand_mut("neighbor");
                return Err(neighbor.expect("parsed as `neighbor`").error(
                    clap::error::ErrorKind::MissingRequiredArgument,
                    format!(
                        "this action needs an address, as in `rbgp neighbor 192.0.2.1 {}`",
                        neighbor_action_name(action)
                    ),
                ));
            }
            Ok(cli)
        })
        .unwrap_or_else(|error| {
            // `--help` and `--version` arrive here too and still exit 0.
            let code = if error.use_stderr() {
                USAGE_EXIT_CODE
            } else {
                0
            };
            let _ = error.print();
            use std::io::Write as _;
            let _ = std::io::stdout().flush();
            std::process::exit(code)
        })
}

#[derive(Debug)]
struct BashFilePositional {
    path: Vec<String>,
    index: usize,
    repeatable: bool,
    value_options: Vec<String>,
    conflicting_options: Vec<String>,
    /// Long options whose value must be attached with `=`, with their
    /// possible values (comma-separated lists).
    equals_options: Vec<(String, Vec<String>)>,
}

fn bash_file_positionals(command: &clap::Command) -> Vec<BashFilePositional> {
    fn option_names(option: &clap::Arg) -> Vec<String> {
        let mut names = Vec::new();
        if let Some(longs) = option.get_long_and_visible_aliases() {
            names.extend(longs.into_iter().map(|name| format!("--{name}")));
        }
        if let Some(shorts) = option.get_short_and_visible_aliases() {
            names.extend(shorts.into_iter().map(|name| format!("-{name}")));
        }
        names
    }

    fn visit(command: &clap::Command, path: &mut Vec<String>, found: &mut Vec<BashFilePositional>) {
        for positional in command
            .get_positionals()
            .filter(|arg| arg.get_value_hint() == clap::ValueHint::FilePath)
        {
            // A require-equals option never consumes the next word.
            let mut value_options: Vec<_> = command
                .get_opts()
                .filter(|arg| arg.get_action().takes_values() && !arg.is_require_equals_set())
                .flat_map(option_names)
                .collect();
            let equals_options = command
                .get_opts()
                .filter(|arg| arg.is_require_equals_set())
                .filter_map(|arg| {
                    Some((
                        format!("--{}", arg.get_long()?),
                        arg.get_possible_values()
                            .iter()
                            .map(|value| value.get_name().to_owned())
                            .collect(),
                    ))
                })
                .collect();
            let mut conflicting_options: Vec<_> = command
                .get_arg_conflicts_with(positional)
                .into_iter()
                .flat_map(option_names)
                .collect();
            for options in [&mut value_options, &mut conflicting_options] {
                options.sort();
                options.dedup();
            }
            found.push(BashFilePositional {
                path: path.clone(),
                index: positional.get_index().unwrap_or(0),
                repeatable: matches!(positional.get_action(), &clap::ArgAction::Append),
                value_options,
                conflicting_options,
                equals_options,
            });
        }
        for subcommand in command.get_subcommands() {
            path.push(subcommand.get_name().to_owned());
            visit(subcommand, path, found);
            path.pop();
        }
    }

    let mut found = Vec::new();
    visit(command, &mut Vec::new(), &mut found);
    found
}

fn patch_bash_file_positionals(
    command: &clap::Command,
    binary_name: &str,
    raw: Vec<u8>,
) -> std::io::Result<Vec<u8>> {
    fn invalid(message: impl Into<String>) -> std::io::Error {
        std::io::Error::new(std::io::ErrorKind::InvalidData, message.into())
    }
    fn unique_offset(haystack: &str, needle: &str, context: &str) -> std::io::Result<usize> {
        let offsets: Vec<_> = haystack.match_indices(needle).map(|(at, _)| at).collect();
        match offsets.as_slice() {
            [at] => Ok(*at),
            _ => Err(invalid(format!(
                "expected one raw Bash {context}, found {}",
                offsets.len()
            ))),
        }
    }

    let mut completion = String::from_utf8(raw)
        .map_err(|error| invalid(format!("Bash completion was not UTF-8: {error}")))?;
    let positionals = bash_file_positionals(command);
    for group in positionals.chunk_by(|left, right| left.path == right.path) {
        let positional = &group[0];
        let selector = positional
            .path
            .iter()
            .fold(binary_name.replace('-', "__"), |name, part| {
                format!("{name}__subcmd__{}", part.replace('-', "__subcmd__"))
            });
        let branch_marker = format!("\n        {selector})\n");
        let context = positional.path.join(" ");
        let branch_start =
            unique_offset(&completion, &branch_marker, &format!("{context} branch"))? + 1;
        let file_cword = positional.path.len() + positional.index;
        let raw_fast_path = format!(
            r#"            if [[ ${{cur}} == -* || ${{COMP_CWORD}} -eq {file_cword} ]] ; then
                COMPREPLY=( $(compgen -W "${{opts}}" -- "${{cur}}") )
                return 0
            fi"#
        );
        let positions = group
            .iter()
            .map(|positional| {
                let file_cword = positional.path.len() + positional.index;
                let comparison = if positional.repeatable { "-ge" } else { "-eq" };
                format!("${{rbgp_positional}} {comparison} {file_cword}")
            })
            .collect::<Vec<_>>()
            .join(" || ");
        let value_options = positional
            .value_options
            .iter()
            .map(|option| format!(r#""{option}""#))
            .collect::<Vec<_>>()
            .join("|");
        let short_value_options = positional
            .value_options
            .iter()
            .filter_map(|option| option.strip_prefix('-').filter(|short| short.len() == 1))
            .map(|short| format!(r#""{short}""#))
            .collect::<Vec<_>>()
            .join("|");
        let conflicts = positional
            .conflicting_options
            .iter()
            .map(|option| format!(r#""{option}""#))
            .collect::<Vec<_>>()
            .join("|");
        let conflict_guard = if conflicts.is_empty() {
            String::new()
        } else {
            format!(
                r#"                    case "${{rbgp_word%%=*}}" in
                        {conflicts}) rbgp_file_allowed=0 ;;
                    esac
"#
            )
        };
        let (equals_values, equals_nospace) =
            patch_bash_equals_options(&mut completion, branch_start, positional)?;
        let branch_end = completion[branch_start..]
            .find("\n            ;;\n")
            .map(|offset| branch_start + offset)
            .ok_or_else(|| invalid(format!("raw Bash branch for {selector} had no terminator")))?;
        let relative_start = unique_offset(
            &completion[branch_start..branch_end],
            &raw_fast_path,
            &format!("{context} positional fast path"),
        )?;
        // Count command and positional words, excluding options and their
        // values, so options anywhere in argv cannot shift a file's index.
        // With `=` in COMP_WORDBREAKS, `--opt=value` arrives as three
        // words; the `=` word means the next word is that option's value.
        let patched_fast_path = format!(
            r#"{equals_values}            local rbgp_positional=1 rbgp_value=0 rbgp_options=1 rbgp_file_allowed=1 rbgp_word rbgp_short
            for rbgp_word in "${{COMP_WORDS[@]:1:COMP_CWORD-1}}"; do
                if [[ ${{rbgp_value}} == 1 ]]; then rbgp_value=0; [[ ${{rbgp_word}} == "=" ]] && rbgp_value=1; continue; fi
                if [[ ${{rbgp_options}} == 1 ]]; then
{conflict_guard}                    case "${{rbgp_word}}" in
                        --) rbgp_options=0; continue ;;
                        "=") rbgp_value=1; continue ;;
                        --*=*) continue ;;
                        {value_options}) rbgp_value=1; continue ;;
                        --*) continue ;;
                        -?*)
                            rbgp_short="${{rbgp_word:1}}"
                            while [[ -n ${{rbgp_short}} ]]; do
                                case "${{rbgp_short:0:1}}" in
                                    {short_value_options})
                                        [[ ${{#rbgp_short}} -eq 1 ]] && rbgp_value=1
                                        break ;;
                                esac
                                rbgp_short="${{rbgp_short:1}}"
                            done
                            continue ;;
                    esac
                fi
                rbgp_positional=$((rbgp_positional + 1))
            done
            if [[ ${{cur}} == -* && ${{rbgp_options}} == 1 && ${{rbgp_value}} == 0 ]] ; then
                COMPREPLY=( $(compgen -W "${{opts}}" -- "${{cur}}") )
{equals_nospace}                return 0
            elif [[ ${{rbgp_value}} == 0 && ${{rbgp_file_allowed}} == 1 && ( {positions} ) ]] ; then
                local rbgp_old_ifs rbgp_ifs_was_set
                [ -n "${{IFS+x}}" ] && {{ rbgp_old_ifs="$IFS"; rbgp_ifs_was_set=1; }}
                IFS=$'\n'
                COMPREPLY=($(compgen -f -- "${{cur}}"))
                [ -n "${{rbgp_ifs_was_set+x}}" ] && IFS="$rbgp_old_ifs" || unset IFS
                if [[ "${{BASH_VERSINFO[0]}}" -ge 4 ]]; then compopt -o filenames; fi
                return 0
            fi"#
        );
        let start = branch_start + relative_start;
        completion.replace_range(start..start + raw_fast_path.len(), &patched_fast_path);
    }
    Ok(completion.into_bytes())
}

/// Bash completion for require-equals options (`--deny-lints[=LINT,...]`)
/// in one file-positional branch: offer `--opt=` without a trailing space,
/// complete values only after the `=` (attached or split off by
/// COMP_WORDBREAKS, last comma-separated item), and drop the raw `prev`
/// case that would offer a value as a separate word, which the parser
/// reads as the positional file. Returns the value-completion prelude and
/// the nospace line for the option branch, both empty without such
/// options.
fn patch_bash_equals_options(
    completion: &mut String,
    branch_start: usize,
    positional: &BashFilePositional,
) -> std::io::Result<(String, String)> {
    let invalid = |message: String| std::io::Error::new(std::io::ErrorKind::InvalidData, message);
    let branch_end = |completion: &str| {
        completion[branch_start..]
            .find("\n            ;;\n")
            .map(|offset| branch_start + offset)
            .ok_or_else(|| invalid("raw Bash branch had no terminator".into()))
    };
    if positional.equals_options.is_empty() {
        return Ok((String::new(), String::new()));
    }
    let mut attached = String::new();
    let mut split = String::new();
    for (option, values) in &positional.equals_options {
        if values.is_empty() {
            return Err(invalid(format!(
                "{option} requires `=` but has no possible values to complete"
            )));
        }
        let words = values.join(" ");
        let branch = &completion[branch_start..branch_end(completion)?];
        let opts_line = branch
            .find("opts=\"")
            .ok_or_else(|| invalid(format!("no opts line in the Bash branch of {option}")))?;
        let needle = format!(" {option} ");
        let at = branch[opts_line..]
            .find(&needle)
            .ok_or_else(|| invalid(format!("{option} missing from its Bash opts line")))?;
        let at = branch_start + opts_line + at;
        completion.replace_range(at..at + needle.len(), &format!(" {option}= "));
        let raw_value_case = format!(
            "                {option})\n                    COMPREPLY=($(compgen -W \"{words}\" -- \"${{cur}}\"))\n                    return 0\n                    ;;\n"
        );
        let found: Vec<_> = completion[branch_start..branch_end(completion)?]
            .match_indices(&raw_value_case)
            .map(|(offset, _)| branch_start + offset)
            .collect();
        let [case_at] = found.as_slice() else {
            return Err(invalid(format!(
                "expected one raw Bash value case for {option}, found {}",
                found.len()
            )));
        };
        completion.replace_range(*case_at..*case_at + raw_value_case.len(), "");
        attached.push_str(&format!(
            "                {option}=*) rbgp_eq_words=\"{words}\"; rbgp_eq_done=\"{option}=\"; rbgp_eq_cur=\"${{cur#*=}}\" ;;\n"
        ));
        split.push_str(&format!(
            "                    {option}) rbgp_eq_words=\"{words}\" ;;\n"
        ));
    }
    let prelude = format!(
        r#"            local rbgp_eq_words="" rbgp_eq_done="" rbgp_eq_cur="${{cur}}"
            case "${{cur}}" in
{attached}            esac
            if [[ -z ${{rbgp_eq_words}} ]]; then
                # Split by COMP_WORDBREAKS: the cursor sits on the `=` word
                # itself right after typing it, or on the value after it.
                local rbgp_eq_option=""
                if [[ ${{COMP_CWORD}} -ge 1 && ${{COMP_WORDS[COMP_CWORD]}} == "=" ]]; then
                    rbgp_eq_option="${{COMP_WORDS[COMP_CWORD-1]}}"
                    rbgp_eq_cur=""
                elif [[ ${{COMP_CWORD}} -ge 2 && ${{COMP_WORDS[COMP_CWORD-1]}} == "=" ]]; then
                    rbgp_eq_option="${{COMP_WORDS[COMP_CWORD-2]}}"
                fi
                case "${{rbgp_eq_option}}" in
{split}                esac
            fi
            if [[ -n ${{rbgp_eq_words}} ]]; then
                if [[ ${{rbgp_eq_cur}} == *,* ]]; then
                    rbgp_eq_done="${{rbgp_eq_done}}${{rbgp_eq_cur%,*}},"
                    rbgp_eq_cur="${{rbgp_eq_cur##*,}}"
                fi
                COMPREPLY=( $(compgen -P "${{rbgp_eq_done}}" -W "${{rbgp_eq_words}}" -- "${{rbgp_eq_cur}}") )
                return 0
            fi
"#
    );
    let nospace = r#"                if [[ ${#COMPREPLY[@]} == 1 && ${COMPREPLY[0]} == *= && "${BASH_VERSINFO[0]}" -ge 4 ]]; then compopt -o nospace; fi
"#
    .to_owned();
    Ok((prelude, nospace))
}

/// Long options whose value must be attached with `=`. The zsh and fish
/// text patches cannot tell commands apart, so a long name must require
/// `=` everywhere it is used.
fn require_equals_longs(command: &clap::Command) -> std::io::Result<Vec<String>> {
    fn visit(command: &clap::Command, found: &mut Vec<(String, bool)>) {
        found.extend(
            command
                .get_opts()
                .filter_map(|arg| Some((arg.get_long()?.to_owned(), arg.is_require_equals_set()))),
        );
        for subcommand in command.get_subcommands() {
            visit(subcommand, found);
        }
    }
    let mut options = Vec::new();
    visit(command, &mut options);
    let mut longs: Vec<String> = options
        .iter()
        .filter(|(_, require_equals)| *require_equals)
        .map(|(long, _)| long.clone())
        .collect();
    longs.sort_unstable();
    longs.dedup();
    for long in &longs {
        if options
            .iter()
            .any(|(other, require_equals)| other == long && !require_equals)
        {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("--{long} requires `=` on one command but not another"),
            ));
        }
    }
    Ok(longs)
}

/// Keep require-equals values in the option's own word. clap_complete
/// writes zsh `--opt=` and fish `-r`, both of which also complete the
/// value as the next word, where the parser would read it as a
/// positional. zsh gets `--opt=-`; fish drops `-r`, which still
/// completes `--opt=` and the values after it.
fn patch_equals_options(
    shell: Shell,
    command: &clap::Command,
    raw: Vec<u8>,
) -> std::io::Result<Vec<u8>> {
    let invalid = |message: String| std::io::Error::new(std::io::ErrorKind::InvalidData, message);
    let mut completion = String::from_utf8(raw)
        .map_err(|error| invalid(format!("{shell} completion was not UTF-8: {error}")))?;
    for long in require_equals_longs(command)? {
        let patched = if shell == Shell::Zsh {
            let needle = format!("--{long}=[");
            let patched = completion.replace(&needle, &format!("--{long}=-["));
            (patched != completion).then_some(patched)
        } else {
            let flag = format!(" -l {long} ");
            let mut changed = false;
            let patched = completion
                .split_inclusive('\n')
                .map(|line| {
                    if line.contains(&flag) && line.contains("' -r ") {
                        changed = true;
                        line.replacen("' -r ", "' ", 1)
                    } else {
                        line.to_owned()
                    }
                })
                .collect::<String>();
            changed.then_some(patched)
        };
        completion =
            patched.ok_or_else(|| invalid(format!("no {shell} completion spec for --{long}")))?;
    }
    Ok(completion.into_bytes())
}

/// clap_complete's fish output stops at two command levels: `rib vpn received`
/// gets no options of its own and shows those of `rib received`. Generate each
/// group such as `rib vpn` as if it were a top-level command, then put its
/// parent back into the conditions.
fn add_fish_third_level(
    command: &clap::Command,
    binary_name: &'static str,
    raw: Vec<u8>,
) -> std::io::Result<Vec<u8>> {
    let using = format!("__fish_{binary_name}_using_subcommand");
    let mut script = String::from_utf8(raw).map_err(std::io::Error::other)?;
    let not_help = |command: &&clap::Command| command.get_name() != "help";
    for parent in command.get_subcommands().filter(not_help) {
        let groups: Vec<_> = parent
            .get_subcommands()
            .filter(not_help)
            .filter(|group| group.has_subcommands())
            .collect();
        for child in parent.get_subcommands() {
            let name = child.get_name();
            let plain = format!(
                "{using} {}; and __fish_seen_subcommand_from {name}",
                parent.get_name()
            );
            // `received` is also the last word of `rib vpn received`.
            let mut path = plain.clone();
            for group in &groups {
                if group.find_subcommand(name).is_some() {
                    path += "; and not __fish_seen_subcommand_from ";
                    path += group.get_name();
                }
            }
            if !(child.has_subcommands() && not_help(&child)) {
                script = script.replace(&format!("{plain}\""), &format!("{path}\""));
                continue;
            }
            script = fish_entries(&script, |entry| !entry.contains(&format!("{plain}\"")));
            let mut nested = Vec::new();
            Shell::Fish.try_generate(
                &clap::Command::new(binary_name)
                    .bin_name(binary_name)
                    .subcommand(child.clone()),
                &mut nested,
            )?;
            let nested = String::from_utf8(nested).map_err(std::io::Error::other)?;
            let top_level = format!("{using} {name}");
            script += &fish_entries(&nested, |entry| entry.contains(&top_level))
                .replace(&top_level, &path);
        }
    }
    Ok(script.into_bytes())
}

/// The lines of a fish script without the `complete` entries that `keep`
/// refuses. A list of values continues an entry over several lines.
fn fish_entries(script: &str, keep: impl Fn(&str) -> bool) -> String {
    let mut kept = keep("");
    script
        .split_inclusive('\n')
        .filter(|line| {
            if line.starts_with("complete ") {
                kept = keep(line);
            }
            kept
        })
        .collect()
}

fn generate_completions(
    shell: Shell,
    binary_name: &'static str,
    output: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    let mut command = completion_command(binary_name);
    command.build();
    if shell == Shell::Bash {
        let mut raw = Vec::new();
        shell.try_generate(&command, &mut raw)?;
        output.write_all(&patch_bash_file_positionals(&command, binary_name, raw)?)?;
    } else if matches!(shell, Shell::Zsh | Shell::Fish) {
        let mut raw = Vec::new();
        shell.try_generate(&command, &mut raw)?;
        if shell == Shell::Fish {
            raw = add_fish_third_level(&command, binary_name, raw)?;
        }
        output.write_all(&patch_equals_options(shell, &command, raw)?)?;
    } else {
        shell.try_generate(&command, output)?;
    }
    output.flush()
}

fn validate_neighbor_compare_action(command: &Command) -> Result<(), CliError> {
    if matches!(
        command,
        Command::Neighbor {
            compare: Some(_),
            action: Some(_),
            ..
        }
    ) {
        Err(CliError::Argument(
            "--compare cannot be combined with a neighbor action".into(),
        ))
    } else {
        Ok(())
    }
}

fn evpn_action_name(action: &EvpnAction) -> &'static str {
    match action {
        EvpnAction::Best(_) => "best",
        EvpnAction::Received(_) => "received",
        EvpnAction::Advertised(_) => "advertised",
        EvpnAction::Explain { .. } => "explain",
        EvpnAction::AddMacIp { .. } => "add-mac-ip",
        EvpnAction::AddImet { .. } => "add-imet",
        EvpnAction::AddIpPrefix { .. } => "add-ip-prefix",
        EvpnAction::DeleteMacIp { .. } => "delete-mac-ip",
        EvpnAction::DeleteImet { .. } => "delete-imet",
        EvpnAction::DeleteIpPrefix { .. } => "delete-ip-prefix",
        EvpnAction::ClearDuplicateMac { .. } => "clear-duplicate-mac",
        EvpnAction::DuplicateMacQuarantines => "duplicate-mac-quarantines",
        EvpnAction::Es { .. } => "es",
        EvpnAction::Runtime => "runtime",
        EvpnAction::Instances => "instances",
        EvpnAction::Nexthops => "nexthops",
        EvpnAction::ManagedNetdevs => "managed-netdevs",
        EvpnAction::Vrfs { .. } => "vrfs",
        EvpnAction::Diagnose => "diagnose",
    }
}

fn validate_local_command(command: &Command) -> Result<(), CliError> {
    match command {
        Command::Evpn {
            action: Some(EvpnAction::Best(args)),
            route_type,
            peer,
            rd,
        } => {
            if route_type.is_some() || peer.is_some() || rd.is_some() {
                return Err(CliError::Argument(
                    "put best-view filters after evpn best".into(),
                ));
            }
            if let Some(peer) = &args.peer {
                commands::evpn::validate_peer_view(peer, None)?;
            }
            Ok(())
        }

        Command::Evpn {
            action: Some(EvpnAction::Received(args) | EvpnAction::Advertised(args)),
            route_type,
            peer,
            rd,
        } => {
            if route_type.is_some() || peer.is_some() || rd.is_some() {
                return Err(CliError::Argument(
                    "EVPN peer views take a positional peer; put --route-type and --rd after received or advertised".into(),
                ));
            }
            commands::evpn::validate_peer_view(&args.peer, None)?;
            if let Some(rd) = &args.rd {
                commands::evpn::parse_page_rd(rd).map_err(CliError::Argument)?;
            }
            Ok(())
        }
        Command::Evpn {
            action: Some(action),
            route_type,
            peer,
            rd,
        } if !matches!(action, EvpnAction::Explain { .. }) => {
            if route_type.is_some() || peer.is_some() || rd.is_some() {
                return Err(CliError::Argument(format!(
                    "EVPN list filters do not apply to `evpn {}`; put its own options after the subcommand",
                    evpn_action_name(action)
                )));
            }
            Ok(())
        }
        Command::Top { interval } if !(1..=60).contains(interval) => Err(CliError::Argument(
            "interval must be between 1 and 60 seconds".into(),
        )),
        Command::Policy {
            action:
                PolicyAction::Chain {
                    action: PolicyChainAction::SetImport { policies, .. },
                },
        } if policies.is_empty() => Err(CliError::Argument(
            "set-import requires at least one policy name; use clear-import to drop the chain"
                .into(),
        )),
        Command::Policy {
            action:
                PolicyAction::Chain {
                    action: PolicyChainAction::SetExport { policies, .. },
                },
        } if policies.is_empty() => Err(CliError::Argument(
            "set-export requires at least one policy name; use clear-export to drop the chain"
                .into(),
        )),
        Command::Policy {
            action:
                PolicyAction::Explain {
                    direction,
                    path_id: Some(_),
                    ..
                },
        } if direction == "export" => Err(CliError::Argument(
            commands::policy::EXPLAIN_EXPORT_PATH_ID_ERROR.into(),
        )),
        Command::Flowspec {
            action: Some(FlowspecAction::Add { .. } | FlowspecAction::Delete { .. }),
            family: Some(_),
            ..
        } => Err(CliError::Argument(
            "put --family after flowspec add or delete; the parent --family applies only to listings"
                .into(),
        )),
        Command::Flowspec {
            action: Some(
                FlowspecAction::Received {
                    family: view_family,
                    ..
                }
                | FlowspecAction::Advertised {
                    family: view_family,
                    ..
                },
            ),
            family: parent_family @ Some(_),
            ..
        } if view_family.is_some() => {
            reject_duplicate_route_view_option("--family", parent_family, view_family)
        }
        _ => validate_family_arguments(command),
    }
}

/// Validate every `--family` value before the transport is dialed, with the
/// command's accepted families listed in the error.
fn validate_family_arguments(command: &Command) -> Result<(), CliError> {
    use output::{
        BGPLS_FAMILIES, FLOWSPEC_FAMILIES, LABELED_FAMILIES, UNICAST_FAMILIES, VPN_FAMILIES,
    };
    fn check(family: Option<&String>, accepted: &[&str]) -> Result<(), CliError> {
        match family {
            Some(family) => output::parse_family_in(family, accepted).map(|_| ()),
            None => Ok(()),
        }
    }
    match command {
        Command::Watch { family, .. } => check(family.as_ref(), UNICAST_FAMILIES),
        Command::Events { action, family, .. } => match action {
            None => check(family.as_ref(), UNICAST_FAMILIES),
            Some(EventsAction::Watch { family, .. }) => check(family.as_ref(), UNICAST_FAMILIES),
            Some(_) => Ok(()),
        },
        Command::Flowspec { action, family } => {
            check(family.as_ref(), FLOWSPEC_FAMILIES)?;
            match action {
                Some(
                    FlowspecAction::Received { family, .. }
                    | FlowspecAction::Advertised { family, .. },
                ) => check(family.as_ref(), FLOWSPEC_FAMILIES),
                Some(
                    FlowspecAction::Add { family, .. } | FlowspecAction::Delete { family, .. },
                ) => check(Some(family), FLOWSPEC_FAMILIES),
                None => Ok(()),
            }
        }
        Command::Rib { action, family, .. } => match action {
            Some(RibAction::Vpn {
                family: view_family,
                ..
            }) => {
                check(family.as_ref(), VPN_FAMILIES)?;
                check(view_family.as_ref(), VPN_FAMILIES)
            }
            Some(RibAction::Labeled {
                family: view_family,
                ..
            }) => {
                check(family.as_ref(), LABELED_FAMILIES)?;
                check(view_family.as_ref(), LABELED_FAMILIES)
            }
            Some(RibAction::BgpLs {
                family: view_family,
                ..
            }) => {
                check(family.as_ref(), BGPLS_FAMILIES)?;
                check(view_family.as_ref(), BGPLS_FAMILIES)
            }
            Some(
                RibAction::Received {
                    family: view_family,
                    ..
                }
                | RibAction::Advertised {
                    family: view_family,
                    ..
                },
            ) => {
                check(family.as_ref(), UNICAST_FAMILIES)?;
                check(view_family.as_ref(), UNICAST_FAMILIES)
            }
            None => check(family.as_ref(), UNICAST_FAMILIES),
            // The handlers refuse list filters for the other actions.
            Some(_) => check(family.as_ref(), &[]),
        },
        Command::Policy {
            action: PolicyAction::Test { family, .. } | PolicyAction::Compare { family, .. },
        } => check(family.as_ref(), UNICAST_FAMILIES),
        Command::Neighbor {
            action: Some(NeighborAction::RefreshIn { family }),
            ..
        } => check(family.as_ref(), &[]),
        Command::Diff {
            action: DiffAction::Advertised { family, .. },
            ..
        } => {
            for family in family {
                check(Some(family), UNICAST_FAMILIES)?;
            }
            Ok(())
        }
        Command::FibTable {
            action: FibTableAction::Set { families, .. },
        } => {
            for family in families {
                check(Some(family), UNICAST_FAMILIES)?;
            }
            Ok(())
        }
        _ => Ok(()),
    }
}

/// Render the whole CLI as one comprehensive `rbgp.1`: the top-level
/// page, a short SUBCOMMANDS index, then a SYNOPSIS/DESCRIPTION/OPTIONS
/// block for every subcommand recursively ("RBGP NEIGHBOR DRAIN" style
/// section headers). One page — not clap_mangen's one-file-per-command
/// mode — keeps `rbgp man | man -l -` and
/// `rbgp man > .../man1/rbgp.1` trivially usable, ripgrep-style.
fn generate_man(binary_name: &'static str, output: &mut dyn std::io::Write) -> std::io::Result<()> {
    let mut cmd = cli_command(binary_name);
    cmd.build();

    // The global connection/output flags propagate into every
    // subcommand; documenting them once (in the top-level OPTIONS)
    // instead of ~100 times keeps the page readable.
    let global_args: Vec<clap::Id> = cmd
        .get_arguments()
        .filter(|a| a.is_global_set())
        .map(|a| a.get_id().clone())
        .collect();

    let man = clap_mangen::Man::new(cmd.clone());
    man.render_title(output)?;
    man.render_name_section(output)?;
    man.render_synopsis_section(output)?;
    man.render_description_section(output)?;
    man.render_options_section(output)?;
    // The top-level EXIT CODES list (after_long_help) renders as the
    // EXTRA section.
    man.render_extra_section(output)?;

    // Hand-rolled index instead of Man::render_subcommands_section:
    // that section cross-references `rbgp-<sub>(1)` pages that do not
    // exist in this single-page layout.
    writeln!(output, ".SH SUBCOMMANDS")?;
    for (heading, names) in ROOT_HELP_GROUPS {
        writeln!(output, ".SS {heading}")?;
        for sub in cmd
            .get_subcommands()
            .filter(|sub| !sub.is_hide_set() && names.contains(&sub.get_name()))
        {
            writeln!(output, ".TP\n\\fB{} {}\\fR", binary_name, sub.get_name())?;
            let aliases: Vec<_> = sub.get_visible_aliases().collect();
            if !aliases.is_empty() {
                writeln!(output, "(aliases: {})", aliases.join(", "))?;
            }
            if let Some(about) = sub.get_about() {
                writeln!(output, "{about}")?;
            }
        }
    }

    render_subcommand_sections(&cmd, binary_name, &global_args, output)?;
    man.render_version_section(output)
}

fn render_subcommand_sections(
    cmd: &clap::Command,
    prefix: &str,
    global_args: &[clap::Id],
    output: &mut dyn std::io::Write,
) -> std::io::Result<()> {
    for sub in cmd.get_subcommands() {
        if sub.is_hide_set() || sub.get_name() == "help" {
            continue;
        }
        let path = format!("{prefix} {}", sub.get_name());
        let mut sub = sub.clone();
        for id in global_args {
            sub = sub.mut_arg(id.clone(), |a| a.hide(true));
        }
        sub = sub.mut_arg("help", |a| a.hide(true));
        let man = clap_mangen::Man::new(sub.clone());
        writeln!(output, ".SH \"{}\"", path.to_uppercase())?;
        man.render_synopsis_section(output)?;
        man.render_description_section(output)?;
        man.render_options_section(output)?;
        man.render_extra_section(output)?;
        render_subcommand_sections(&sub, &path, global_args, output)?;
    }
    Ok(())
}

fn flush_stdout_result<W: std::io::Write + ?Sized>(
    writer: &mut W,
    result: Result<i32, CliError>,
) -> Result<i32, CliError> {
    writer.flush().map_err(CliError::Io)?;
    result
}

fn pager_supported(command: &Command) -> bool {
    let Command::Rib {
        action,
        explain,
        count,
        ..
    } = command
    else {
        return false;
    };
    match action {
        None => !explain && !count,
        Some(RibAction::Received {
            count: view_count,
            rejected,
            pre_policy,
            ..
        }) => !explain && !count && !view_count && !rejected && !pre_policy,
        Some(RibAction::Advertised {
            count: view_count,
            explain: view_explain,
            ..
        }) => !explain && !count && !view_count && !view_explain,
        _ => false,
    }
}

fn validate_json_lines(cli: &Cli) -> Result<(), CliError> {
    if !cli.json_lines {
        return Ok(());
    }
    let unsupported = || {
        CliError::Argument(
        "--json-lines supports only accepted unicast rib, rib received, and rib advertised listings; it cannot be combined with --count, --explain, or --age".into(),
    )
    };
    let Command::Rib {
        action,
        family,
        count,
        explain,
        age,
        ..
    } = &cli.command
    else {
        return Err(unsupported());
    };
    if *count || *explain || *age {
        return Err(unsupported());
    }
    let view_family = match action {
        None => None,
        Some(RibAction::Received {
            family,
            count: false,
            age: false,
            rejected: false,
            pre_policy: false,
            ..
        })
        | Some(RibAction::Advertised {
            family,
            count: false,
            age: false,
            explain: false,
            ..
        }) => family.as_deref(),
        _ => return Err(unsupported()),
    };
    for family in [family.as_deref(), view_family].into_iter().flatten() {
        match parse_family(family) {
            Some(value)
                if value == proto::AddressFamily::Ipv4Unicast as i32
                    || value == proto::AddressFamily::Ipv6Unicast as i32 => {}
            _ => return Err(unsupported()),
        }
    }
    Ok(())
}

/// A mutation that changes every session at once.
struct DaemonWideChange {
    question: String,
    yes: bool,
}

fn daemon_wide_change(command: &Command, addr: &str) -> Option<DaemonWideChange> {
    match command {
        Command::Shutdown { yes, .. } => Some(DaemonWideChange {
            question: format!(
                "Shut down the rustbgpd daemon at {addr}? This drops every BGP session."
            ),
            yes: *yes,
        }),
        Command::Gshut {
            neighbor: None,
            clear,
            yes,
            ..
        } => Some(DaemonWideChange {
            question: format!(
                "{} GRACEFUL_SHUTDOWN for ALL peers on {addr}?",
                if *clear { "Clear" } else { "Enable" }
            ),
            yes: *yes,
        }),
        Command::Policy {
            action: PolicyAction::Chain { action },
        } => {
            let (verb, direction, scope) = match action {
                PolicyChainAction::Show { .. } => return None,
                PolicyChainAction::SetImport { scope, .. } => ("Replace", "import", scope),
                PolicyChainAction::SetExport { scope, .. } => ("Replace", "export", scope),
                PolicyChainAction::ClearImport { scope } => ("Clear", "import", scope),
                PolicyChainAction::ClearExport { scope } => ("Clear", "export", scope),
            };
            scope.neighbor.is_none().then(|| DaemonWideChange {
                question: format!(
                    "{verb} the GLOBAL {direction} chain on {addr}? \
                     This affects every neighbor without its own chain."
                ),
                yes: scope.yes,
            })
        }
        _ => None,
    }
}

/// When stdin and stdout are both terminals and `--yes` is absent, ask
/// before a daemon-wide change.
/// Non-interactive runs never prompt.
fn confirm_daemon_wide(command: &Command, addr: &str) -> Result<(), CliError> {
    use std::io::IsTerminal;
    let Some(change) = daemon_wide_change(command, addr) else {
        return Ok(());
    };
    let interactive =
        !change.yes && std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    confirm(
        interactive,
        &change.question,
        &mut std::io::stdin().lock(),
        &mut std::io::stderr(),
    )
}

fn confirm(
    interactive: bool,
    question: &str,
    input: &mut impl std::io::BufRead,
    prompt: &mut impl std::io::Write,
) -> Result<(), CliError> {
    if !interactive {
        return Ok(());
    }
    write!(prompt, "{question} [y/N] ")?;
    prompt.flush()?;
    let mut answer = String::new();
    input.read_line(&mut answer)?;
    if !answer.ends_with('\n') {
        writeln!(prompt)?;
    }
    if matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        Ok(())
    } else {
        Err(CliError::Argument("aborted; nothing was changed".into()))
    }
}

const JSON_VERSION_DEFAULT: &str = "1";
const JSON_VERSION_2: &str = "2";
const JSON_FORMAT_VERSION_DEFAULT: &str = "1.9";
const JSON_FORMAT_VERSION_2: &str = "2.1";

fn is_neighbor_command_path(path: &str) -> bool {
    matches!(path, "neighbor" | "summary")
        || path.starts_with("neighbor ")
        || path.starts_with("summary ")
}

fn is_flowspec_command_path(path: &str) -> bool {
    matches!(path, "flowspec") || path.starts_with("flowspec ")
}

fn json_format_version(command: &Command, version: Option<&str>) -> &'static str {
    match command {
        Command::Neighbor { .. } => JSON_FORMAT_VERSION_2,
        Command::Flowspec { .. } if version == Some(JSON_VERSION_2) => JSON_FORMAT_VERSION_2,
        _ => JSON_FORMAT_VERSION_DEFAULT,
    }
}

fn validate_json_version(cli: &Cli) -> Result<(), CliError> {
    let Some(version) = cli.json_version.as_deref() else {
        return Ok(());
    };
    // Validate after global values propagate across subcommands: Clap's
    // `requires` rejects flags placed on opposite sides of a subcommand.
    if !cli.json {
        return Err(CliError::Argument("--json-version requires --json".into()));
    }
    let supported = match &cli.command {
        Command::Global
        | Command::Neighbor { .. }
        | Command::Bfd { .. }
        | Command::Rpki { .. }
        | Command::Rib { .. }
        | Command::Topology { .. }
        | Command::Orr
        | Command::Flowspec { .. }
        | Command::Evpn { .. }
        | Command::Vrf
        | Command::Health { .. }
        | Command::Reload { .. }
        | Command::Shutdown { .. }
        | Command::Gshut { .. }
        | Command::NeighborSet { .. }
        | Command::PeerGroup { .. }
        | Command::DynamicNeighbor { .. }
        | Command::FibTable { .. } => true,
        Command::Config { action } => match action {
            ConfigAction::Check { .. }
            | ConfigAction::Diff { .. }
            | ConfigAction::Import { .. } => false,
            ConfigAction::Plan { .. }
            | ConfigAction::Apply { .. }
            | ConfigAction::Confirm { .. }
            | ConfigAction::Abort { .. }
            | ConfigAction::Status
            | ConfigAction::LastReload
            | ConfigAction::History
            | ConfigAction::Rollback { .. }
            | ConfigAction::Effective => true,
        },
        Command::Policy { action } => match action {
            PolicyAction::Check { .. } | PolicyAction::Fmt { .. } => false,
            PolicyAction::List
            | PolicyAction::Test { .. }
            | PolicyAction::Compare { .. }
            | PolicyAction::Get { .. }
            | PolicyAction::Set { .. }
            | PolicyAction::Delete { .. }
            | PolicyAction::Chain { .. }
            | PolicyAction::Stats { .. }
            | PolicyAction::Explain { .. }
            | PolicyAction::ConditionalAdvertisements => true,
        },
        Command::Diff { .. }
        | Command::Watch { .. }
        | Command::Events { .. }
        | Command::Doctor { .. }
        | Command::PrepareRestart { .. }
        | Command::MrtDump
        | Command::Bmp
        | Command::Nexthop { .. }
        | Command::Metrics
        | Command::Top { .. }
        | Command::Completions { .. }
        | Command::Man => false,
    };
    if !supported {
        return Err(CliError::Argument(json_no_effect(&cli.command).map_or_else(
            || {
                "--json-version is not supported for this command; use its existing output format"
                    .into()
            },
            |fixed| format!("--json-version is not supported for this command: {fixed}. Nothing was run"),
        )));
    }
    if matches!(cli.command, Command::Neighbor { .. }) {
        if version == JSON_VERSION_2 {
            Ok(())
        } else {
            Err(CliError::Argument(format!(
                "--json-version {version} is not supported for `neighbor` or `summary`; use \
                 --json-version {JSON_VERSION_2} for versioned neighbor JSON, or omit \
                 --json-version for unversioned JSON"
            )))
        }
    } else if matches!(cli.command, Command::Flowspec { .. }) {
        if version == JSON_VERSION_DEFAULT || version == JSON_VERSION_2 {
            Ok(())
        } else {
            Err(CliError::Argument(format!(
                "--json-version {version} is not supported for `flowspec`; use 1 or 2"
            )))
        }
    } else if version == JSON_VERSION_DEFAULT {
        Ok(())
    } else {
        Err(CliError::Argument(format!(
            "--json-version {version} is only supported for `neighbor`, `summary`, and \
             `flowspec`; use --json-version {JSON_VERSION_DEFAULT} for this command"
        )))
    }
}

/// The commands `-j` provably does not change, with what they print instead;
/// `run` warns once on stderr for these rather than ignoring the flag.
fn json_no_effect(command: &Command) -> Option<&'static str> {
    match command {
        Command::Config {
            action: ConfigAction::Check { .. },
        } => Some("`config check`; output is validator text"),
        Command::Metrics => Some("`metrics`; output is always Prometheus text"),
        Command::Top { .. } => Some("`top`; it is an interactive TUI"),
        Command::Completions { .. } => Some("`completions`; output is a shell script"),
        Command::Man => Some("`man`; output is a roff man page"),
        Command::Policy {
            action: PolicyAction::Fmt { .. },
        } => Some("`policy fmt`; output is formatted policy source"),
        Command::Diff {
            action:
                DiffAction::Snapshot {
                    action: SnapshotAction::FromMrt { .. },
                },
        } => Some("`diff snapshot from-mrt`; output is always an NDJSON snapshot"),
        Command::Diff {
            action:
                DiffAction::Snapshot {
                    action: SnapshotAction::FromBmp { .. },
                },
        } => Some("`diff snapshot from-bmp`; output is always an NDJSON snapshot"),
        Command::Diff {
            action:
                DiffAction::Snapshot {
                    action: SnapshotAction::Session { .. },
                },
        } => Some("`diff snapshot from-bgp`; output is always an NDJSON snapshot"),
        _ => None,
    }
}

// Each group of commands has a function of its own, which `run` boxes. In a
// debug build the stack frame of an async function has room for the values of
// all its arms at once, so one `match` over all commands nearly filled the
// stack of a test thread.

/// The commands that act on the daemon process.
async fn run_control(
    command: Command,
    connection: connection::Connection,
    json: bool,
    connection_options: &str,
) -> Result<(), CliError> {
    match command {
        Command::Shutdown { reason, .. } => {
            commands::control::shutdown(connection, reason, json).await
        }
        Command::PrepareRestart { cancel } => {
            commands::control::prepare_restart(connection, cancel, json, connection_options).await
        }
        Command::MrtDump => commands::control::mrt_dump(connection, json).await,
        _ => unreachable!("run sends only the three commands above"),
    }
}

/// The connection options that a command printed for the operator repeats.
fn printed_connection_options(cli: &Cli) -> String {
    // An explicit default can stand against `RUSTBGPD_ADDR`.
    let addr = (cli.addr != DEFAULT_ADDR || std::env::var_os("RUSTBGPD_ADDR").is_some())
        .then_some(cli.addr.as_str());
    commands::config::connection_options(addr, cli.token_file.as_deref(), &cli.tls)
}

async fn run_config(
    cli: Cli,
    connection: connection::Connection,
    first_rewrite: Option<commands::config::FirstRewrite>,
) -> Result<(), CliError> {
    let json = cli.json;
    let connection_options = printed_connection_options(&cli);
    match cli.command {
        Command::Config { action } => match action {
            ConfigAction::Diff { candidate, history } => {
                let code = if let Some(index) = history {
                    commands::config::preview_rollback(connection, index, json, &connection_options)
                        .await?
                } else {
                    let candidate = candidate.ok_or_else(|| {
                        CliError::Argument("config diff requires a candidate or --history".into())
                    })?;
                    let has_changes = commands::config::diff(connection, &candidate, json).await?;
                    commands::config::diff_exit_code(has_changes)
                };
                std::process::exit(flush_stdout_result(&mut std::io::stdout(), Ok(code))?);
            }
            ConfigAction::Plan {
                candidate,
                expected_runtime_snapshot_token,
            } => {
                let result = commands::config::plan(
                    connection,
                    &connection_options,
                    &candidate,
                    expected_runtime_snapshot_token.as_deref(),
                    json,
                )
                .await;
                std::process::exit(flush_stdout_result(&mut std::io::stdout(), result)?);
            }
            ConfigAction::Apply {
                candidate,
                expected_runtime_snapshot_token,
                plan_token,
                client_request_id,
                comment,
                confirm_id,
                confirm_timeout_seconds,
            } => {
                let result = commands::config::apply(
                    connection,
                    &connection_options,
                    commands::config::ApplyOptions {
                        from_file: &candidate,
                        expected_runtime_snapshot_token: &expected_runtime_snapshot_token,
                        plan_token: plan_token.as_deref(),
                        client_request_id: client_request_id.as_deref(),
                        comment: comment.as_deref(),
                        confirm_id: confirm_id.as_deref(),
                        confirm_timeout_seconds,
                    },
                    json,
                )
                .await;
                if let Some(first_rewrite) = first_rewrite {
                    first_rewrite.report();
                }
                std::process::exit(flush_stdout_result(&mut std::io::stdout(), result)?);
            }
            ConfigAction::Confirm { confirm_id } => {
                commands::config::confirm(connection, &confirm_id, json).await
            }
            ConfigAction::Abort { confirm_id } => {
                commands::config::abort(connection, &confirm_id, json).await
            }
            ConfigAction::Status => {
                commands::config::status(connection, json, &connection_options).await
            }
            ConfigAction::LastReload => commands::config::last_reload(connection, json).await,
            ConfigAction::History => {
                commands::config::history(connection, json, &connection_options).await
            }
            ConfigAction::Rollback {
                index,
                expected_runtime_snapshot_token,
                client_request_id,
                comment,
                confirm_id,
                confirm_timeout_seconds,
            } => {
                let result = commands::config::rollback(
                    connection,
                    &connection_options,
                    commands::config::RollbackOptions {
                        index,
                        expected_runtime_snapshot_token: expected_runtime_snapshot_token.as_deref(),
                        client_request_id: client_request_id.as_deref(),
                        comment: comment.as_deref(),
                        confirm_id: confirm_id.as_deref(),
                        confirm_timeout_seconds,
                    },
                    json,
                )
                .await;
                if let Some(first_rewrite) = first_rewrite {
                    first_rewrite.report();
                }
                std::process::exit(flush_stdout_result(&mut std::io::stdout(), result)?);
            }
            ConfigAction::Effective => commands::config::effective(connection, json).await,
            ConfigAction::Check { .. } | ConfigAction::Import { .. } => {
                unreachable!("handled before connect")
            }
        },
        _ => unreachable!("run sends only `config` commands"),
    }
}

async fn run_neighbor(cli: Cli, connection: connection::Connection) -> Result<(), CliError> {
    let json = cli.json;
    let connection_options = printed_connection_options(&cli);
    match cli.command {
        Command::Neighbor {
            address,
            action,
            vrf,
            wide,
            compare,
            state,
            peer_group,
        } => match (address, action) {
            (None, None) => {
                commands::neighbor::list(
                    connection,
                    vrf.as_deref(),
                    json,
                    wide,
                    state,
                    peer_group.as_deref(),
                )
                .await
            }
            (Some(addr), None) => {
                commands::neighbor::show(
                    connection,
                    &addr,
                    vrf.as_deref(),
                    compare.as_deref(),
                    json,
                )
                .await
            }
            (
                Some(addr),
                Some(NeighborAction::Add {
                    asn,
                    description,
                    hold_time,
                    min_hold_time,
                    send_hold_time,
                    max_prefixes,
                    peer_group,
                    local_address,
                    local_asn,
                    local_asn_mode,
                    allow_own_as,
                    as_override,
                    no_as_override,
                    remote_port,
                    passive,
                    no_passive,
                    connect_retry_time,
                    max_prefix_restart_seconds,
                    families,
                    required_families,
                    route_server_client,
                    no_route_server_client,
                    per_client_best,
                    no_per_client_best,
                    role,
                    strict_role,
                    no_strict_role,
                    add_path_receive,
                    add_path_send,
                    add_path_send_max,
                    paths_limit_receive_max,
                    no_add_path,
                }),
            ) => {
                let add_path = (no_add_path
                    || add_path_receive
                    || add_path_send
                    || add_path_send_max.is_some()
                    || paths_limit_receive_max.is_some())
                .then_some(commands::neighbor::AddPathOpts {
                    receive: add_path_receive,
                    send: add_path_send,
                    send_max: add_path_send_max.unwrap_or(0),
                    paths_limit_receive_max: paths_limit_receive_max.unwrap_or(0),
                });
                commands::neighbor::add(
                    connection,
                    &addr,
                    commands::neighbor::AddNeighborOpts {
                        asn,
                        description,
                        hold_time,
                        min_hold_time,
                        send_hold_time,
                        max_prefixes,
                        peer_group,
                        local_address,
                        local_asn,
                        local_asn_mode,
                        allow_own_as,
                        as_override: as_override
                            .then_some(true)
                            .or_else(|| no_as_override.then_some(false)),
                        remote_port,
                        passive: passive
                            .then_some(true)
                            .or_else(|| no_passive.then_some(false)),
                        connect_retry_time,
                        max_prefix_restart_seconds,
                        families,
                        required_families,
                        route_server_client: route_server_client
                            .then_some(true)
                            .or_else(|| no_route_server_client.then_some(false)),
                        per_client_best: per_client_best
                            .then_some(true)
                            .or_else(|| no_per_client_best.then_some(false)),
                        role,
                        strict_role: strict_role
                            .then_some(true)
                            .or_else(|| no_strict_role.then_some(false)),
                        add_path,
                    },
                    json,
                    &connection_options,
                )
                .await
            }
            (Some(addr), Some(NeighborAction::Delete)) => {
                commands::neighbor::delete(connection, &addr, json).await
            }
            (Some(addr), Some(NeighborAction::Enable)) => {
                commands::neighbor::enable(connection, &addr, vrf.as_deref(), json).await
            }
            (Some(addr), Some(NeighborAction::Disable { reason })) => {
                commands::neighbor::disable(
                    connection,
                    &addr,
                    vrf.as_deref(),
                    reason,
                    json,
                    &connection_options,
                )
                .await
            }
            (Some(addr), Some(NeighborAction::Reset { reason })) => {
                commands::neighbor::reset(connection, &addr, vrf.as_deref(), reason, json).await
            }
            (Some(addr), Some(NeighborAction::RefreshIn { family })) => {
                commands::neighbor::softreset(connection, &addr, vrf.as_deref(), family, json).await
            }
            (Some(addr), Some(NeighborAction::RefreshOut)) => {
                commands::neighbor::refresh_outbound(connection, &addr, vrf.as_deref(), json).await
            }
            (Some(addr), Some(NeighborAction::ReplayOut)) => {
                commands::neighbor::replay_outbound(connection, &addr, json).await
            }
            (addr, Some(NeighborAction::PrefixLimits { clients_yml })) => {
                commands::prefix_limits::run(connection, addr.as_deref(), clients_yml, json).await
            }
            (None, Some(_)) => unreachable!("refused while parsing"),
        },
        _ => unreachable!("run sends only `neighbor` commands"),
    }
}

async fn run_rib(
    cli: Cli,
    connection: connection::Connection,
    binary_name: &'static str,
) -> Result<(), CliError> {
    let json = cli.json;
    match cli.command {
        Command::Rib {
            action,
            family,
            prefix,
            longer,
            explain,
            rd,
            count,
            age,
            explain_peer,
            origin_asn,
            community,
            large_community,
            rpki_state,
            aspa_state,
            as_path_contains,
            limit,
            page_token,
            vrf,
        } => {
            match action {
                Some(RibAction::Lookup { target }) => {
                    reject_rib_status_filters(
                        binary_name,
                        "lookup",
                        RibStatusFilterArgs {
                            family: &family,
                            prefix: &prefix,
                            longer,
                            explain,
                            explain_peer: &explain_peer,
                            origin_asn,
                            community: &community,
                            large_community: &large_community,
                            rpki_state: &rpki_state,
                            aspa_state: &aspa_state,
                            as_path_contains,
                        },
                    )?;
                    return commands::rib::lookup_best_path(connection, vrf, &target, json).await;
                }
                Some(RibAction::Fib {
                    table,
                    state,
                    reason,
                    prefix: fib_prefix,
                    peer,
                    page_size,
                    page_token,
                }) => {
                    reject_rib_status_filters(
                        binary_name,
                        "fib",
                        RibStatusFilterArgs {
                            family: &family,
                            prefix: &prefix,
                            longer,
                            explain,
                            explain_peer: &explain_peer,
                            origin_asn,
                            community: &community,
                            large_community: &large_community,
                            rpki_state: &rpki_state,
                            aspa_state: &aspa_state,
                            as_path_contains,
                        },
                    )?;
                    return commands::rib::fib(
                        connection,
                        commands::rib::FibRouteFilterOpts {
                            vrf,
                            table,
                            state,
                            reason,
                            prefix: fib_prefix,
                            peer,
                            page_size,
                            page_token,
                        },
                        json,
                    )
                    .await;
                }
                Some(RibAction::Blackholes) => {
                    reject_rib_status_filters(
                        binary_name,
                        "blackholes",
                        RibStatusFilterArgs {
                            family: &family,
                            prefix: &prefix,
                            longer,
                            explain,
                            explain_peer: &explain_peer,
                            origin_asn,
                            community: &community,
                            large_community: &large_community,
                            rpki_state: &rpki_state,
                            aspa_state: &aspa_state,
                            as_path_contains,
                        },
                    )?;
                    return commands::rib::blackholes(connection, json).await;
                }
                Some(RibAction::BgpLs {
                    family: bgpls_family,
                    peer,
                    nlri_type,
                }) => {
                    reject_rib_status_filters(
                        binary_name,
                        "bgpls",
                        RibStatusFilterArgs {
                            family: &None,
                            prefix: &prefix,
                            longer,
                            explain,
                            explain_peer: &explain_peer,
                            origin_asn,
                            community: &community,
                            large_community: &large_community,
                            rpki_state: &rpki_state,
                            aspa_state: &aspa_state,
                            as_path_contains,
                        },
                    )?;
                    let family = bgpls_family.or(family);
                    return commands::rib::bgpls(
                        connection,
                        family.as_deref(),
                        peer,
                        nlri_type,
                        json,
                    )
                    .await;
                }
                Some(RibAction::Vpn {
                    family: vpn_family,
                    peer,
                    view,
                    page,
                    prefix: vpn_prefix,
                    longer: vpn_longer,
                    rd,
                }) => {
                    reject_rib_status_filters(
                        binary_name,
                        "vpn",
                        RibStatusFilterArgs {
                            family: &None,
                            prefix: &prefix,
                            longer,
                            explain,
                            explain_peer: &explain_peer,
                            origin_asn,
                            community: &community,
                            large_community: &large_community,
                            rpki_state: &rpki_state,
                            aspa_state: &aspa_state,
                            as_path_contains,
                        },
                    )?;
                    let family = vpn_family.or(family);
                    let (view, neighbor_address, source_peer_filter) =
                        family_cli_scope(view, peer)?;
                    if view != proto::FamilyRouteView::Best as i32
                        || page.page_size.is_some()
                        || page.page_token.is_some()
                        || vpn_prefix.is_some()
                        || rd.is_some()
                    {
                        let (prefix_filter, prefix_filter_length) = vpn_prefix
                            .as_deref()
                            .map(output::parse_prefix)
                            .transpose()
                            .map_err(CliError::Argument)?
                            .unwrap_or_default();
                        return commands::rib::vpn_page(
                            connection,
                            proto::ListVpnRibRoutesRequest {
                                view,
                                neighbor_address,
                                source_peer_filter,
                                afi_safi: commands::rib::parse_vpn_rib_family(family.as_deref())?,
                                prefix_filter,
                                prefix_filter_length,
                                longer_prefixes: vpn_longer,
                                rd_filter: rd.unwrap_or_default(),
                                page_size: page.page_size.unwrap_or(100),
                                page_token: page.page_token.unwrap_or_default(),
                            },
                            json,
                        )
                        .await;
                    }
                    return commands::rib::vpn(
                        connection,
                        family.as_deref(),
                        (!source_peer_filter.is_empty()).then_some(source_peer_filter),
                        json,
                    )
                    .await;
                }
                Some(RibAction::Labeled {
                    family: labeled_family,
                    peer,
                    view,
                    page,
                    prefix: labeled_prefix,
                    longer: labeled_longer,
                }) => {
                    reject_rib_status_filters(
                        binary_name,
                        "labeled",
                        RibStatusFilterArgs {
                            family: &None,
                            prefix: &prefix,
                            longer,
                            explain,
                            explain_peer: &explain_peer,
                            origin_asn,
                            community: &community,
                            large_community: &large_community,
                            rpki_state: &rpki_state,
                            aspa_state: &aspa_state,
                            as_path_contains,
                        },
                    )?;
                    let family = labeled_family.or(family);
                    let (view, neighbor_address, source_peer_filter) =
                        family_cli_scope(view, peer)?;
                    if view != proto::FamilyRouteView::Best as i32
                        || page.page_size.is_some()
                        || page.page_token.is_some()
                        || labeled_prefix.is_some()
                    {
                        let (prefix_filter, prefix_filter_length) = labeled_prefix
                            .as_deref()
                            .map(output::parse_prefix)
                            .transpose()
                            .map_err(CliError::Argument)?
                            .unwrap_or_default();
                        return commands::rib::labeled_page(
                            connection,
                            proto::ListLabeledRibRoutesRequest {
                                view,
                                neighbor_address,
                                source_peer_filter,
                                afi_safi: commands::rib::parse_labeled_rib_family(
                                    family.as_deref(),
                                )?,
                                prefix_filter,
                                prefix_filter_length,
                                longer_prefixes: labeled_longer,
                                page_size: page.page_size.unwrap_or(100),
                                page_token: page.page_token.unwrap_or_default(),
                            },
                            json,
                        )
                        .await;
                    }
                    return commands::rib::labeled(
                        connection,
                        family.as_deref(),
                        (!source_peer_filter.is_empty()).then_some(source_peer_filter),
                        json,
                    )
                    .await;
                }
                Some(RibAction::Rtc {
                    peer,
                    view,
                    page,
                    route_target,
                    origin_as,
                }) => {
                    reject_rib_status_filters(
                        binary_name,
                        "rtc",
                        RibStatusFilterArgs {
                            family: &family,
                            prefix: &prefix,
                            longer,
                            explain,
                            explain_peer: &explain_peer,
                            origin_asn,
                            community: &community,
                            large_community: &large_community,
                            rpki_state: &rpki_state,
                            aspa_state: &aspa_state,
                            as_path_contains,
                        },
                    )?;
                    let (view, neighbor_address, source_peer_filter) =
                        family_cli_scope(view, peer)?;
                    if view != proto::FamilyRouteView::Best as i32
                        || page.page_size.is_some()
                        || page.page_token.is_some()
                        || route_target.is_some()
                        || origin_as.is_some()
                    {
                        return commands::rib::rtc_page(
                            connection,
                            proto::ListRtcRibRoutesRequest {
                                view,
                                neighbor_address,
                                source_peer_filter,
                                afi_safi: proto::AddressFamily::Unspecified as i32,
                                origin_as_filter: origin_as,
                                route_target_filter: route_target.unwrap_or_default(),
                                page_size: page.page_size.unwrap_or(100),
                                page_token: page.page_token.unwrap_or_default(),
                            },
                            json,
                        )
                        .await;
                    }
                    return commands::rib::rtc(
                        connection,
                        (!source_peer_filter.is_empty()).then_some(source_peer_filter),
                        json,
                    )
                    .await;
                }
                _ => {}
            }

            let family_val = resolve_family(&family, &[])?;
            let parsed_filter_communities: Vec<u32> = community
                .iter()
                .map(|s| parse_community_str(s))
                .collect::<Result<_, _>>()
                .map_err(CliError::Argument)?;
            let filters = commands::rib::RouteFilterOpts {
                vrf,
                prefix,
                longer,
                origin_asn,
                community: parsed_filter_communities,
                large_community,
                rpki_state,
                aspa_state,
                as_path_contains,
                limit,
                page_token,
            };
            match action {
                None => {
                    if explain {
                        if filters.limit.is_some() {
                            return Err(CliError::Argument(
                                "--explain cannot be combined with --limit".into(),
                            ));
                        }
                        if filters.longer {
                            return Err(CliError::Argument(
                                "--explain does not support --longer".into(),
                            ));
                        }
                        if filters.origin_asn.is_some()
                            || !filters.community.is_empty()
                            || !filters.large_community.is_empty()
                            || filters.rpki_state.is_some()
                            || filters.aspa_state.is_some()
                            || filters.as_path_contains.is_some()
                        {
                            return Err(CliError::Argument(
                                "--explain does not support route filters other than --prefix"
                                    .into(),
                            ));
                        }
                        let Some(prefix) = filters.prefix.as_deref() else {
                            return Err(CliError::Argument(
                                "--explain requires --prefix with an exact CIDR".into(),
                            ));
                        };
                        commands::rib::explain_best_path(
                            connection,
                            filters.vrf.clone(),
                            prefix,
                            explain_peer.as_deref(),
                            rd.as_deref(),
                            json,
                        )
                        .await
                    } else if count {
                        commands::rib::count_best(connection, family_val, &filters, json).await
                    } else if cli.json_lines {
                        commands::rib::json_lines(
                            connection,
                            commands::rib::RouteListRpc::Best,
                            None,
                            family_val,
                            &filters,
                        )
                        .await
                    } else {
                        commands::rib::best(connection, family_val, &filters, age, json, cli.pager)
                            .await
                    }
                }
                Some(RibAction::Received {
                    address,
                    family: fam,
                    count: count_received,
                    age: age_received,
                    rejected,
                    pre_policy,
                    limit: view_limit,
                    filters: view_filters,
                }) => {
                    let filters = merge_route_view_filters(filters, view_filters, view_limit)?;
                    let count = route_count_requested(count, count_received);
                    let age = route_age_requested(age, age_received);
                    if explain {
                        return Err(CliError::Argument(
                            "--explain is only valid for the default best-routes view (rib --prefix X --explain)".into(),
                        ));
                    }
                    if rejected {
                        if fam.is_some()
                            || family.is_some()
                            || accepted_route_filters_requested(&filters)
                            || filters.limit.is_some()
                        {
                            return Err(CliError::Argument(
                                "--rejected does not support accepted-route family, prefix, path-attribute, or limit filters"
                                    .into(),
                            ));
                        }
                        return commands::rib::rejected(connection, &address, json).await;
                    }
                    if count && filters.limit.is_some() {
                        return Err(CliError::Argument(
                            "--count cannot be combined with --limit".into(),
                        ));
                    }
                    let f = resolve_family(&fam.or(family), &[])?;
                    if pre_policy {
                        return commands::rib::pre_policy(
                            connection,
                            &address,
                            f,
                            filters.limit,
                            json,
                        )
                        .await;
                    }
                    if count {
                        commands::rib::count_received(connection, &address, f, &filters, json).await
                    } else if cli.json_lines {
                        commands::rib::json_lines(
                            connection,
                            commands::rib::RouteListRpc::Received,
                            Some(&address),
                            f,
                            &filters,
                        )
                        .await
                    } else {
                        commands::rib::received(
                            connection, &address, f, &filters, age, json, cli.pager,
                        )
                        .await
                    }
                }
                Some(RibAction::Advertised {
                    address,
                    family: fam,
                    count: count_advertised,
                    age: age_advertised,
                    explain: explain_advertised,
                    rd,
                    labeled,
                    source_peer,
                    source_path_id,
                    limit: view_limit,
                    filters: view_filters,
                }) => {
                    let filters = merge_route_view_filters(filters, view_filters, view_limit)?;
                    let count = route_count_requested(count, count_advertised);
                    let age = route_age_requested(age, age_advertised);
                    if explain {
                        return Err(CliError::Argument(
                            "--explain is only valid for the default best-routes view (rib --prefix X --explain)".into(),
                        ));
                    }
                    let f = resolve_family(&fam.or(family), &[])?;
                    if explain_advertised {
                        if filters.limit.is_some() {
                            return Err(CliError::Argument(
                                "--explain cannot be combined with --limit".into(),
                            ));
                        }
                        if filters.longer {
                            return Err(CliError::Argument(
                                "--explain does not support --longer".into(),
                            ));
                        }
                        if filters.origin_asn.is_some()
                            || !filters.community.is_empty()
                            || !filters.large_community.is_empty()
                            || filters.rpki_state.is_some()
                            || filters.aspa_state.is_some()
                            || filters.as_path_contains.is_some()
                        {
                            return Err(CliError::Argument(
                                "--explain does not support route filters other than --prefix"
                                    .into(),
                            ));
                        }
                        let Some(prefix) = filters.prefix.as_deref() else {
                            return Err(CliError::Argument(
                                "--explain requires --prefix with an exact CIDR".into(),
                            ));
                        };
                        commands::rib::explain_advertised(
                            connection,
                            &address,
                            filters.vrf.clone(),
                            prefix,
                            rd.as_deref(),
                            labeled,
                            source_peer.as_deref(),
                            source_path_id,
                            json,
                        )
                        .await
                    } else if count {
                        if filters.limit.is_some() {
                            return Err(CliError::Argument(
                                "--count cannot be combined with --limit".into(),
                            ));
                        }
                        commands::rib::count_advertised(connection, &address, f, &filters, json)
                            .await
                    } else if cli.json_lines {
                        commands::rib::json_lines(
                            connection,
                            commands::rib::RouteListRpc::Advertised,
                            Some(&address),
                            f,
                            &filters,
                        )
                        .await
                    } else {
                        commands::rib::advertised(
                            connection, &address, f, &filters, age, json, cli.pager,
                        )
                        .await
                    }
                }
                Some(
                    RibAction::Blackholes
                    | RibAction::Lookup { .. }
                    | RibAction::Fib { .. }
                    | RibAction::BgpLs { .. }
                    | RibAction::Vpn { .. }
                    | RibAction::Labeled { .. }
                    | RibAction::Rtc { .. },
                ) => {
                    unreachable!("RIB status subcommands return before route filter handling")
                }
                Some(RibAction::Add {
                    prefix,
                    nexthop,
                    origin,
                    local_pref,
                    med,
                    as_path,
                    communities,
                    large_communities,
                    path_id,
                }) => {
                    if explain {
                        return Err(CliError::Argument(
                            "--explain is only valid for the default best-routes view (rib --prefix X --explain)".into(),
                        ));
                    }
                    let parsed_communities: Vec<u32> = communities
                        .iter()
                        .map(|s| parse_community_str(s))
                        .collect::<Result<_, _>>()
                        .map_err(CliError::Argument)?;
                    commands::rib::add_route(
                        connection,
                        &prefix,
                        commands::rib::AddRouteOpts {
                            next_hop: nexthop,
                            origin,
                            local_pref,
                            med,
                            as_path,
                            communities: parsed_communities,
                            large_communities,
                            path_id,
                        },
                        json,
                    )
                    .await
                }
                Some(RibAction::Delete {
                    prefix,
                    path_id,
                    allow_missing,
                    owner,
                    override_owner,
                }) => {
                    if explain {
                        return Err(CliError::Argument(
                            "--explain is only valid for the default best-routes view (rib --prefix X --explain)".into(),
                        ));
                    }
                    commands::rib::delete_route(
                        connection,
                        &prefix,
                        path_id,
                        allow_missing,
                        commands::InjectedOwner::new(owner, override_owner),
                        json,
                    )
                    .await
                }
            }
        }
        _ => unreachable!("run sends only `rib` commands"),
    }
}

async fn run_events(cli: Cli, connection: connection::Connection) -> Result<(), CliError> {
    let json = cli.json;
    match cli.command {
        Command::Events {
            action,
            address,
            family,
            prefix,
            limit,
            all,
        } => match action {
            Some(EventsAction::Watch {
                categories,
                address: watch_address,
                family: watch_family,
                prefix: watch_prefix,
                event_types,
                backfill,
            }) => {
                let family_val = resolve_family(&watch_family, &[])?;
                commands::watch::events_watch(
                    connection,
                    commands::watch::EventsWatchOptions {
                        categories,
                        neighbor: watch_address,
                        family: family_val,
                        prefix: watch_prefix,
                        event_types,
                        backfill,
                        json,
                    },
                )
                .await
            }
            Some(EventsAction::Sessions {
                address: session_address,
                event_types,
                limit: session_limit,
                all: session_all,
            }) => {
                let limit = events_limit(session_limit, session_all);
                commands::watch::session_history(
                    connection,
                    session_address,
                    event_types,
                    limit,
                    json,
                )
                .await
            }
            Some(EventsAction::Policy {
                address: policy_address,
                event_types,
                limit: policy_limit,
                all: policy_all,
            }) => {
                let limit = events_limit(policy_limit, policy_all);
                commands::watch::policy_history(
                    connection,
                    policy_address,
                    event_types,
                    limit,
                    json,
                )
                .await
            }
            Some(EventsAction::Evpn {
                address: evpn_address,
                route_type,
                rd,
                event_types,
                limit: evpn_limit,
                all: evpn_all,
            }) => {
                let limit = events_limit(evpn_limit, evpn_all);
                commands::watch::evpn_history(
                    connection,
                    evpn_address,
                    route_type,
                    rd,
                    event_types,
                    limit,
                    json,
                )
                .await
            }
            None => {
                let family_val = resolve_family(&family, &[])?;
                let limit = events_limit(limit, all);
                commands::watch::history(connection, address, family_val, prefix, limit, json).await
            }
        },
        _ => unreachable!("run sends only `events` commands"),
    }
}

async fn run_evpn(cli: Cli, connection: connection::Connection) -> Result<(), CliError> {
    let json = cli.json;
    match cli.command {
        Command::Evpn {
            action,
            route_type,
            peer,
            rd,
        } => match action {
            None => commands::evpn::list(connection, route_type, peer, rd, json).await,
            Some(EvpnAction::Best(args)) => {
                if route_type.is_some() || peer.is_some() || rd.is_some() {
                    return Err(CliError::Argument(
                        "put best-view filters after evpn best".into(),
                    ));
                }
                commands::evpn::list_best_page(
                    connection,
                    proto::ListBestEvpnRoutesRequest {
                        route_type_filter: args.route_type.unwrap_or(0),
                        source_peer_filter: args.peer.unwrap_or_default(),
                        rd_filter: args.rd.unwrap_or_default(),
                        mac_filter: args.mac.unwrap_or_default(),
                        esi_filter: args.esi.unwrap_or_default(),
                        vni_filter: args.vni,
                        page_size: args.page.page_size.unwrap_or(100),
                        page_token: args.page.page_token.unwrap_or_default(),
                    },
                    json,
                )
                .await
            }
            Some(EvpnAction::Received(args)) => {
                commands::evpn::list_peer(connection, true, args.into_request(), json).await
            }
            Some(EvpnAction::Advertised(args)) => {
                commands::evpn::list_peer(connection, false, args.into_request(), json).await
            }
            Some(EvpnAction::Explain { route }) => {
                commands::evpn::explain(connection, route.into_request(), json).await
            }
            Some(EvpnAction::AddMacIp {
                rd,
                ethernet_tag,
                mac,
                ip,
                label,
                label2,
                next_hop,
                rt,
                no_vxlan_encap,
            }) => {
                commands::evpn::add_mac_ip(
                    connection,
                    rd,
                    ethernet_tag,
                    mac,
                    ip.unwrap_or_default(),
                    label,
                    label2.unwrap_or(0),
                    next_hop,
                    rt,
                    no_vxlan_encap,
                    json,
                )
                .await
            }
            Some(EvpnAction::AddImet {
                rd,
                ethernet_tag,
                ip,
                next_hop,
                rt,
                no_vxlan_encap,
            }) => {
                commands::evpn::add_imet(
                    connection,
                    rd,
                    ethernet_tag,
                    ip,
                    next_hop,
                    rt,
                    no_vxlan_encap,
                    json,
                )
                .await
            }
            Some(EvpnAction::AddIpPrefix {
                rd,
                ethernet_tag,
                prefix,
                label,
                next_hop,
                gateway,
                router_mac,
                rt,
                no_vxlan_encap,
            }) => {
                commands::evpn::add_ip_prefix(
                    connection,
                    rd,
                    ethernet_tag,
                    prefix,
                    label,
                    next_hop,
                    gateway,
                    router_mac,
                    rt,
                    no_vxlan_encap,
                    json,
                )
                .await
            }
            Some(EvpnAction::DeleteMacIp {
                rd,
                ethernet_tag,
                mac,
                ip,
            }) => {
                commands::evpn::delete_mac_ip(
                    connection,
                    rd,
                    ethernet_tag,
                    mac,
                    ip.unwrap_or_default(),
                    json,
                )
                .await
            }
            Some(EvpnAction::DeleteImet {
                rd,
                ethernet_tag,
                ip,
            }) => commands::evpn::delete_imet(connection, rd, ethernet_tag, ip, json).await,
            Some(EvpnAction::DeleteIpPrefix {
                rd,
                ethernet_tag,
                prefix,
            }) => {
                commands::evpn::delete_ip_prefix(connection, rd, ethernet_tag, prefix, json).await
            }
            Some(EvpnAction::ClearDuplicateMac { vni, mac }) => {
                commands::evpn::clear_duplicate_mac(connection, vni, mac, json).await
            }
            Some(EvpnAction::DuplicateMacQuarantines) => {
                commands::evpn::list_duplicate_mac_quarantines(connection, json).await
            }
            Some(EvpnAction::Es { action }) => match action {
                EsAction::List { esi } => {
                    commands::evpn::list_ethernet_segments(connection, esi, json).await
                }
                EsAction::Drain { esi } => {
                    commands::evpn::set_es_drain(connection, esi, true, json).await
                }
                EsAction::Undrain { esi } => {
                    commands::evpn::set_es_drain(connection, esi, false, json).await
                }
            },
            Some(EvpnAction::Runtime) => commands::evpn::runtime(connection, json).await,
            Some(EvpnAction::Instances) => commands::evpn::list_instances(connection, json).await,
            Some(EvpnAction::Nexthops) => commands::evpn::list_nexthops(connection, json).await,
            Some(EvpnAction::ManagedNetdevs) => {
                commands::evpn::list_managed_netdevs(connection, json).await
            }
            Some(EvpnAction::Vrfs { name }) => match name {
                Some(name) => commands::evpn::get_ip_vrf(connection, name, json).await,
                None => commands::evpn::list_ip_vrfs(connection, json).await,
            },
            Some(EvpnAction::Diagnose) => commands::evpn::diagnose(connection, json).await,
        },
        _ => unreachable!("run sends only `evpn` commands"),
    }
}

async fn run_flowspec(
    cli: Cli,
    connection: connection::Connection,
    flowspec_v2: bool,
) -> Result<(), CliError> {
    let json = cli.json;
    match cli.command {
        Command::Flowspec { action, family } => {
            let family_val = resolve_family(&family, &[])?;
            match action {
                None => {
                    commands::flowspec::list(connection, family_val, None, None, json, !flowspec_v2)
                        .await
                }
                Some(FlowspecAction::Received { peer, family }) => {
                    let family = resolve_family(&family, &[])?.or(family_val);
                    commands::flowspec::list(
                        connection,
                        family,
                        Some(peer),
                        None,
                        json,
                        !flowspec_v2,
                    )
                    .await
                }
                Some(FlowspecAction::Advertised { peer, family }) => {
                    let family = resolve_family(&family, &[])?.or(family_val);
                    commands::flowspec::list(
                        connection,
                        family,
                        None,
                        Some(peer),
                        json,
                        !flowspec_v2,
                    )
                    .await
                }
                Some(FlowspecAction::Add {
                    family: fam,
                    rd,
                    route_targets,
                    components,
                    action: actions,
                }) => {
                    let f = output::parse_family_in(&fam, &[])?;
                    commands::flowspec::add(
                        connection,
                        f,
                        rd.unwrap_or_default(),
                        route_targets,
                        &components,
                        &actions,
                        json,
                    )
                    .await
                }
                Some(FlowspecAction::Delete {
                    family: fam,
                    rd,
                    components,
                    allow_missing,
                    owner,
                    override_owner,
                }) => {
                    let f = output::parse_family_in(&fam, &[])?;
                    commands::flowspec::delete(
                        connection,
                        f,
                        rd.unwrap_or_default(),
                        &components,
                        allow_missing,
                        commands::InjectedOwner::new(owner, override_owner),
                        json,
                    )
                    .await
                }
            }
        }
        _ => unreachable!("run sends only `flowspec` commands"),
    }
}

async fn run_policy(cli: Cli, connection: connection::Connection) -> Result<(), CliError> {
    let json = cli.json;
    let connection_options = printed_connection_options(&cli);
    match cli.command {
        Command::Policy { action } => match action {
            PolicyAction::Check { .. } | PolicyAction::Fmt { .. } => {
                unreachable!("handled before connect")
            }
            PolicyAction::Test {
                file,
                policy,
                direction,
                neighbor,
                family,
                limit,
                all: _,
                show_changes,
                datasets,
                show_rejected,
            } => {
                commands::policy::test(
                    connection,
                    commands::policy::TestOptions {
                        file: &file,
                        policy: &policy,
                        direction: &direction,
                        peer: neighbor.as_deref(),
                        family: family.as_deref(),
                        // Omitted and `--all` both evaluate the whole snapshot (RPC limit 0).
                        limit: limit.unwrap_or(0),
                        show_changes,
                        datasets: &datasets,
                        show_rejected,
                    },
                    json,
                )
                .await
            }
            PolicyAction::Compare {
                file,
                policies,
                replace,
                neighbor,
                direction,
                family,
                limit,
                all: _,
                max_samples,
                datasets,
            } => {
                commands::policy::compare(
                    connection,
                    commands::policy::CompareOptions {
                        file: &file,
                        policies: &policies,
                        replace: replace.as_deref(),
                        peer: &neighbor,
                        direction: &direction,
                        family: family.as_deref(),
                        // Omitted and `--all` both evaluate the whole snapshot (RPC limit 0).
                        limit: limit.unwrap_or(0),
                        max_samples,
                        datasets: &datasets,
                    },
                    json,
                )
                .await
            }
            PolicyAction::List => commands::policy::list(connection, json).await,
            PolicyAction::ConditionalAdvertisements => {
                commands::conditional_advertisement::status(connection, json).await
            }
            PolicyAction::Get { name } => commands::policy::get(connection, &name, json).await,
            PolicyAction::Set { name, from_file } => {
                commands::policy::set(connection, &name, &from_file, json).await
            }
            PolicyAction::Delete { name } => {
                commands::policy::delete(connection, &name, json).await
            }
            PolicyAction::Stats {
                neighbor,
                direction,
                allow_partial,
                all,
            } => {
                commands::policy::stats(
                    connection,
                    neighbor.as_deref(),
                    &direction,
                    allow_partial,
                    all,
                    json,
                )
                .await
            }
            PolicyAction::Explain {
                neighbor,
                prefix,
                path_id,
                direction,
            } => {
                commands::policy::explain(
                    connection,
                    &neighbor,
                    &prefix,
                    path_id,
                    &direction,
                    json,
                    &connection_options,
                )
                .await
            }
            PolicyAction::Chain { action } => match action {
                PolicyChainAction::Show { neighbor } => {
                    commands::policy::chain_show(connection, neighbor.as_deref(), json).await
                }
                PolicyChainAction::SetImport { scope, policies } => {
                    commands::policy::chain_set(
                        connection,
                        commands::policy::ChainDirection::Import,
                        scope.neighbor.as_deref(),
                        policies,
                        json,
                    )
                    .await
                }
                PolicyChainAction::SetExport { scope, policies } => {
                    commands::policy::chain_set(
                        connection,
                        commands::policy::ChainDirection::Export,
                        scope.neighbor.as_deref(),
                        policies,
                        json,
                    )
                    .await
                }
                PolicyChainAction::ClearImport { scope } => {
                    commands::policy::chain_clear(
                        connection,
                        commands::policy::ChainDirection::Import,
                        scope.neighbor.as_deref(),
                        json,
                    )
                    .await
                }
                PolicyChainAction::ClearExport { scope } => {
                    commands::policy::chain_clear(
                        connection,
                        commands::policy::ChainDirection::Export,
                        scope.neighbor.as_deref(),
                        json,
                    )
                    .await
                }
            },
        },
        _ => unreachable!("run sends only `policy` commands"),
    }
}

async fn run_neighbor_set(cli: Cli, connection: connection::Connection) -> Result<(), CliError> {
    let json = cli.json;
    match cli.command {
        Command::NeighborSet { action } => match action {
            NeighborSetAction::List => commands::neighbor_set::list(connection, json).await,
            NeighborSetAction::Get { name } => {
                commands::neighbor_set::get(connection, &name, json).await
            }
            NeighborSetAction::Set { name, from_file } => {
                commands::neighbor_set::set(connection, &name, &from_file, json).await
            }
            NeighborSetAction::Delete { name } => {
                commands::neighbor_set::delete(connection, &name, json).await
            }
        },
        _ => unreachable!("run sends only `neighbor-set` commands"),
    }
}

async fn run_peer_group(cli: Cli, connection: connection::Connection) -> Result<(), CliError> {
    let json = cli.json;
    match cli.command {
        Command::PeerGroup { action } => match action {
            PeerGroupAction::List => commands::peer_group::list(connection, json).await,
            PeerGroupAction::Get { name } => {
                commands::peer_group::get(connection, &name, json).await
            }
            PeerGroupAction::Set { name, from_file } => {
                commands::peer_group::set(connection, &name, &from_file, json).await
            }
            PeerGroupAction::Delete { name } => {
                commands::peer_group::delete(connection, &name, json).await
            }
            PeerGroupAction::Attach { address, group } => {
                commands::peer_group::attach(connection, &address, &group, json).await
            }
            PeerGroupAction::Detach { address } => {
                commands::peer_group::detach(connection, &address, json).await
            }
        },
        _ => unreachable!("run sends only `peer-group` commands"),
    }
}

async fn run_dynamic_neighbor(
    cli: Cli,
    connection: connection::Connection,
) -> Result<(), CliError> {
    let json = cli.json;
    match cli.command {
        Command::DynamicNeighbor { action } => match action {
            DynamicNeighborAction::List => commands::dynamic_neighbor::list(connection, json).await,
            DynamicNeighborAction::Add {
                prefix,
                peer_group,
                asn,
                description,
            } => {
                commands::dynamic_neighbor::add(
                    connection,
                    &prefix,
                    &peer_group,
                    asn,
                    description,
                    json,
                )
                .await
            }
            DynamicNeighborAction::Delete { prefix } => {
                commands::dynamic_neighbor::delete(connection, &prefix, json).await
            }
        },
        _ => unreachable!("run sends only `dynamic-neighbor` commands"),
    }
}

async fn run_fib_table(cli: Cli, connection: connection::Connection) -> Result<(), CliError> {
    let json = cli.json;
    match cli.command {
        Command::FibTable { action } => match action {
            FibTableAction::List => commands::fib_table::list(connection, json).await,
            FibTableAction::Set {
                name,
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
                preferred_sources,
            } => {
                commands::fib_table::set(
                    connection,
                    &name,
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
                    preferred_sources,
                    json,
                )
                .await
            }
            FibTableAction::Delete { name } => {
                commands::fib_table::delete(connection, &name, json).await
            }
        },
        _ => unreachable!("run sends only `fib-table` commands"),
    }
}

async fn run(cli: Cli, binary_name: &'static str) -> Result<(), CliError> {
    validate_json_version(&cli)?;
    validate_json_lines(&cli)?;
    pager::validate_request(
        cli.pager,
        cli.json || cli.json_lines,
        pager_supported(&cli.command),
    )?;
    let flowspec_v2 = cli.json_version.as_deref() == Some(JSON_VERSION_2);
    if cli.json_version.is_some() {
        output::enable_versioned_json(json_format_version(
            &cli.command,
            cli.json_version.as_deref(),
        ));
    }
    if cli.json
        && let Some(target) = json_no_effect(&cli.command)
    {
        rustbgpctl::report_err!("warning: --json has no effect on {target}");
    }

    // Shell completions don't need a gRPC connection.
    if let Command::Completions { shell } = cli.command {
        generate_completions(shell, binary_name, &mut std::io::stdout()).map_err(CliError::Io)?;
        return Ok(());
    }

    // Neither does the man page.
    if let Command::Man = cli.command {
        generate_man(binary_name, &mut std::io::stdout()).map_err(CliError::Io)?;
        return Ok(());
    }

    // Run the installed validator rather than loading daemon dependencies
    // into the CLI or sending local files to a remote server.
    if let Command::Config {
        action: ConfigAction::Check { candidate, strict },
    } = &cli.command
    {
        use std::os::unix::process::CommandExt as _;
        let daemon = std::env::current_exe()?.with_file_name("rustbgpd");
        let mut check = std::process::Command::new(&daemon);
        check.arg("--check");
        if *strict {
            check.arg("--strict");
        }
        // A filename starting with '-' must not turn into a daemon flag.
        let error = check.arg(std::path::absolute(candidate)?).exec();
        return Err(CliError::Io(std::io::Error::new(
            error.kind(),
            format!("cannot run {} --check: {error}", daemon.display()),
        )));
    }

    // `policy check` runs the .rpol frontend in-process — no daemon.
    if let Command::Policy {
        action:
            PolicyAction::Check {
                file,
                roots,
                list_deps,
                coverage,
                coverage_min,
                coverage_matched_min,
                max_graph_bytes,
                deny_lints,
                fail_on_empty,
            },
    } = &cli.command
    {
        use rustbgpd_policy::rpol::LintKind;

        // Bare `--deny-lints` denies every lint; the parser already
        // rejected unknown names.
        let deny_lints: Vec<LintKind> = match deny_lints.as_deref() {
            None => Vec::new(),
            Some([]) => LintKind::ALL.to_vec(),
            Some(names) => names
                .iter()
                .filter_map(|name| LintKind::from_label(name))
                .collect(),
        };
        std::process::exit(commands::policy::check_local(
            file,
            &commands::policy::CheckOptions {
                roots,
                list_deps: *list_deps,
                coverage: *coverage,
                coverage_min: *coverage_min,
                coverage_matched_min: *coverage_matched_min,
                max_graph_bytes: *max_graph_bytes,
                deny_lints: &deny_lints,
                fail_on_empty: *fail_on_empty,
                json: cli.json,
            },
        ));
    }

    // `config import` translates a foreign config in-process — no daemon.
    if let Command::Config {
        action:
            ConfigAction::Import {
                source,
                format,
                out,
            },
    } = &cli.command
    {
        std::process::exit(rustbgpctl::importer::run_import(
            source,
            format.as_deref(),
            out.as_deref(),
            cli.json,
        ));
    }

    // `policy fmt` is also purely local — no daemon.
    if let Command::Policy {
        action: PolicyAction::Fmt { files, check },
    } = &cli.command
    {
        std::process::exit(commands::policy::fmt_local(files, *check));
    }

    // `diff` owns its 0/1/2 exit-code contract (2 = any operational
    // error, including an unreachable daemon), so it bypasses the generic
    // connect-then-exit-1 path.
    if let Command::Diff {
        action:
            DiffAction::Advertised {
                peer,
                against,
                family,
                max_routes,
                max_input_bytes,
                ignore_attribute,
                detail,
                deadline,
            },
    } = &cli.command
    {
        let opts = commands::diff::AdvertisedDiffOpts {
            peers: peer.clone(),
            against: PathBuf::from(against),
            families: family.clone(),
            max_routes: *max_routes,
            max_input_bytes: *max_input_bytes,
            ignore_attributes: ignore_attribute.clone(),
            detail: *detail,
            deadline_seconds: *deadline,
            json: cli.json,
        };
        let code = match connect_with_tls(&cli.addr, cli.token_file.as_deref(), &cli.tls).await {
            Ok(connection) => commands::diff::advertised(connection, &opts).await,
            Err(e) => {
                rustbgpctl::report_err!("Error: {e}");
                commands::diff::EXIT_INCOMPARABLE
            }
        };
        std::process::exit(code);
    }

    if let Command::Diff {
        action:
            DiffAction::Snapshots {
                incumbent,
                rustbgpd,
                family,
                max_routes,
                max_input_bytes,
                detail,
            },
    } = &cli.command
    {
        std::process::exit(commands::diff::snapshots(
            &commands::diff::SnapshotDiffOpts {
                incumbent,
                rustbgpd,
                family: *family,
                max_routes: *max_routes,
                max_input_bytes: *max_input_bytes,
                detail: *detail,
                json: cli.json,
            },
        ));
    }

    // `diff snapshot from-mrt` is a pure offline adapter (no daemon
    // connection); it owns its 0/2 exit-code contract.
    if let Command::Diff {
        action:
            DiffAction::Snapshot {
                action:
                    SnapshotAction::FromMrt {
                        file,
                        view,
                        peer,
                        peer_asn,
                        source,
                        generation,
                    },
            },
    } = &cli.command
    {
        let opts = rustbgpctl::ribsnap::FromMrtOpts {
            file,
            view,
            peer,
            peer_asn: *peer_asn,
            source: source.as_deref(),
            generation: *generation,
        };
        std::process::exit(rustbgpctl::ribsnap::from_mrt(&opts));
    }

    if let Command::Diff {
        action:
            DiffAction::Snapshot {
                action:
                    SnapshotAction::Session {
                        file,
                        peer,
                        family,
                        generation,
                    },
            },
    } = &cli.command
    {
        std::process::exit(rustbgpctl::ribsnap_bmp::from_bgp(
            file,
            *peer,
            *family,
            *generation,
        ));
    }

    // `diff snapshot from-bmp` is likewise a pure offline adapter.
    if let Command::Diff {
        action:
            DiffAction::Snapshot {
                action:
                    SnapshotAction::FromBmp {
                        file,
                        peer,
                        source,
                        generation,
                    },
            },
    } = &cli.command
    {
        let opts = rustbgpctl::ribsnap_bmp::FromBmpOpts {
            file,
            peers: peer,
            source: source.as_deref(),
            generation: *generation,
        };
        std::process::exit(rustbgpctl::ribsnap_bmp::from_bmp(&opts));
    }

    // `doctor` must produce a bundle even when the daemon is down, so it
    // handles the connect result itself instead of failing here; it also
    // owns a detailed 0/1/2 exit-code contract.
    if let Command::Doctor {
        output,
        log_file,
        pre_upgrade,
    } = &cli.command
    {
        let connection = connect_with_tls(&cli.addr, cli.token_file.as_deref(), &cli.tls).await;
        let result = commands::doctor::run(
            connection,
            &commands::doctor::DoctorOptions {
                output: output.as_deref(),
                log_file: log_file.as_deref(),
                daemon_address: &cli.addr,
                token_file_configured: cli.token_file.is_some(),
                json: cli.json,
                pre_upgrade: pre_upgrade.as_deref(),
            },
        )
        .await;
        let code = flush_stdout_result(&mut std::io::stdout(), result)?;
        std::process::exit(code);
    }

    validate_neighbor_compare_action(&cli.command)?;
    validate_vrf_action(&cli.command)?;
    validate_rib_count_action(&cli.command)?;
    validate_rib_age_action(&cli.command)?;
    validate_rib_route_view_action(&cli.command)?;
    validate_rib_add_delete_route_filters(&cli.command, binary_name)?;
    validate_local_command(&cli.command)?;
    // Checked before connecting, outside the pure validator above: a
    // redirected stdout would receive the TUI's escape codes, and keys are
    // read from stdin.
    if matches!(cli.command, Command::Top { .. }) {
        use std::io::IsTerminal as _;
        if !(std::io::stdin().is_terminal() && std::io::stdout().is_terminal()) {
            return Err(CliError::Argument(
                "rbgp top needs an interactive terminal on stdin and stdout".into(),
            ));
        }
    }
    if let Command::Evpn {
        action: Some(EvpnAction::Explain { .. }),
        route_type,
        peer,
        rd,
    } = &cli.command
        && (route_type.is_some() || peer.is_some() || rd.is_some())
    {
        return Err(CliError::Argument(
            "EVPN list filters do not apply to explain; put exact key fields after the selector"
                .into(),
        ));
    }
    if let Command::Evpn {
        action:
            Some(EvpnAction::Explain {
                route:
                    EvpnExplainSelector::Imet {
                        common,
                        argument_rd: Some(_),
                        ..
                    },
            }),
        ..
    } = &cli.command
        && common.received_from.is_some()
        && common.advertised_to.is_some()
    {
        return Err(CliError::Argument(
            "SRv6 Argument inspection accepts only one of --received-from or --advertised-to"
                .into(),
        ));
    }
    if let Command::Events {
        action: Some(action),
        address,
        family,
        prefix,
        limit,
        all,
    } = &cli.command
    {
        reject_events_parent_filters_for_subcommand(
            match action {
                EventsAction::Watch { .. } => "events watch",
                EventsAction::Sessions { .. } => "events sessions",
                EventsAction::Policy { .. } => "events policy",
                EventsAction::Evpn { .. } => "events evpn",
            },
            address,
            family,
            prefix,
            limit.or(all.then_some(0)),
        )?;
        if let EventsAction::Watch {
            categories,
            family,
            prefix,
            event_types,
            backfill,
            ..
        } = action
        {
            commands::watch::events_watch_filter(
                categories,
                event_types,
                resolve_family(family, &[])?,
                prefix.clone(),
                *backfill,
            )?;
        }
    }
    confirm_daemon_wide(&cli.command, &cli.addr)?;
    // `reload --timeout` bounds the whole command, so its deadline starts
    // before the connection is made and also bounds the connect.
    let reload_deadline = match &cli.command {
        Command::Reload { timeout } => {
            let timeout = std::time::Duration::from_secs(*timeout);
            Some((tokio::time::Instant::now() + timeout, timeout))
        }
        _ => None,
    };
    let connect = connect_with_tls(&cli.addr, cli.token_file.as_deref(), &cli.tls);
    let connection = match reload_deadline {
        Some((deadline, timeout)) => tokio::time::timeout_at(deadline, connect)
            .await
            .map_err(|_| commands::config::reload_timeout_error(timeout, false))??,
        None => connect.await?,
    };
    if requests_vrf(&cli.command) {
        commands::neighbor::require_vrf_support(&connection).await?;
    }
    let json = cli.json;
    let first_rewrite = (!json && may_rewrite_config(&cli.command))
        .then(|| commands::config::FirstRewrite::before(&connection))
        .flatten();

    let connection_options = printed_connection_options(&cli);
    let result = match cli.command {
        Command::Global => commands::global::run(connection, json).await,

        Command::Bfd { action } => match action {
            Some(BfdAction::Show { address }) => {
                commands::bfd::show(connection, &address, json).await
            }
            None => commands::bfd::list(connection, json).await,
        },

        Command::Bmp => commands::bmp::list(connection, json).await,

        Command::Rpki { action } => match action {
            RpkiAction::Caches => commands::rpki::caches(connection, json).await,
            RpkiAction::List {
                prefix,
                below,
                origin_asn,
            } => commands::rpki::list(connection, prefix.as_deref(), below, origin_asn, json).await,
            RpkiAction::Aspa { customer_asn } => {
                commands::rpki::aspa(connection, customer_asn, json).await
            }
            RpkiAction::VerifyPath {
                as_path,
                neighbor_asn,
                role,
            } => commands::rpki::verify_path(connection, &as_path, neighbor_asn, role, json).await,
            RpkiAction::Validate { prefix, origin_asn } => {
                commands::rpki::validate(connection, &prefix, origin_asn, json).await
            }
        },

        Command::Config { .. } => {
            return Box::pin(run_config(cli, connection, first_rewrite)).await;
        }

        Command::Neighbor { .. } => Box::pin(run_neighbor(cli, connection)).await,

        Command::Rib { .. } => Box::pin(run_rib(cli, connection, binary_name)).await,

        Command::Topology { action } => match action {
            TopologyAction::Nodes => commands::topology::nodes(connection, json).await,
            TopologyAction::Links => commands::topology::links(connection, json).await,
        },
        Command::Orr => commands::orr::status(connection, json).await,
        Command::Nexthop {
            address,
            unreachable,
        } => commands::nexthop::list(connection, address.as_deref(), unreachable, json).await,
        Command::Watch { address, family } => {
            let family_val = resolve_family(&family, &[])?;
            commands::watch::run(connection, address, family_val, json).await
        }

        Command::Events { .. } => Box::pin(run_events(cli, connection)).await,

        Command::Evpn { .. } => Box::pin(run_evpn(cli, connection)).await,

        Command::Vrf => commands::vrf::list(connection, json).await,

        Command::Flowspec { .. } => Box::pin(run_flowspec(cli, connection, flowspec_v2)).await,

        Command::Health { liveness } => commands::control::health(connection, json, liveness).await,
        Command::Doctor { .. } => unreachable!("handled before connect"),
        Command::Metrics => commands::control::metrics(connection).await,
        command
        @ (Command::Shutdown { .. } | Command::PrepareRestart { .. } | Command::MrtDump) => {
            Box::pin(run_control(command, connection, json, &connection_options)).await
        }
        Command::Reload { .. } => {
            let (deadline, timeout) = reload_deadline.expect("set for reload above");
            let result = commands::config::reload(connection, deadline, timeout, json).await;
            std::process::exit(flush_stdout_result(&mut std::io::stdout(), result)?);
        }
        Command::Gshut {
            neighbor,
            vrf,
            clear,
            ..
        } => {
            commands::neighbor::set_graceful_shutdown(
                connection,
                neighbor,
                vrf,
                !clear,
                json,
                &connection_options,
            )
            .await
        }
        Command::Top { interval } => tui::run(connection, interval, cli.no_color).await,
        Command::Policy { .. } => Box::pin(run_policy(cli, connection)).await,
        Command::NeighborSet { .. } => Box::pin(run_neighbor_set(cli, connection)).await,
        Command::PeerGroup { .. } => Box::pin(run_peer_group(cli, connection)).await,
        Command::DynamicNeighbor { .. } => Box::pin(run_dynamic_neighbor(cli, connection)).await,
        Command::FibTable { .. } => Box::pin(run_fib_table(cli, connection)).await,
        Command::Completions { .. } => unreachable!("handled before connect"),

        Command::Man => unreachable!("handled before connect"),

        Command::Diff { .. } => unreachable!("handled before connect"),
    };
    if let Some(first_rewrite) = first_rewrite {
        first_rewrite.report();
    }
    result
}

/// The command groups with a change that the daemon also writes to its config
/// file.
fn may_rewrite_config(command: &Command) -> bool {
    matches!(
        command,
        Command::Config {
            action: ConfigAction::Apply { .. } | ConfigAction::Rollback { .. }
        } | Command::Neighbor {
            action: Some(_),
            ..
        } | Command::Policy { .. }
            | Command::NeighborSet { .. }
            | Command::PeerGroup { .. }
            | Command::DynamicNeighbor { .. }
            | Command::FibTable { .. }
    )
}

#[cfg(test)]
mod tests {
    #[test]
    fn cli_runtime_does_not_start_a_worker_per_core() {
        let runtime = cli_runtime().unwrap();
        assert_eq!(
            runtime.handle().runtime_flavor(),
            tokio::runtime::RuntimeFlavor::CurrentThread
        );
        assert_eq!(runtime.metrics().num_workers(), 1);
    }

    #[test]
    fn json_lines_mode_parses_and_rejects_incompatible_views() {
        for args in [
            vec!["rbgp", "--json-lines", "rib"],
            vec![
                "rbgp",
                "rib",
                "received",
                "fe80::1%eth0",
                "--json-lines",
                "--limit",
                "1",
            ],
            vec![
                "rbgp",
                "rib",
                "advertised",
                "192.0.2.1",
                "--family",
                "ipv6",
                "--json-lines",
            ],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert!(cli.json_lines);
            validate_json_lines(&cli).unwrap();
        }
        for args in [
            vec!["rbgp", "--json-lines", "rib", "lookup", "192.0.2.1"],
            vec![
                "rbgp",
                "--json-lines",
                "rib",
                "--prefix",
                "192.0.2.0/24",
                "--explain",
            ],
            vec![
                "rbgp",
                "--json-lines",
                "rib",
                "--prefix",
                "192.0.2.0/24",
                "advertised",
                "192.0.2.1",
                "--explain",
            ],
            vec![
                "rbgp",
                "--json-lines",
                "rib",
                "received",
                "192.0.2.1",
                "--count",
            ],
            vec![
                "rbgp",
                "--json-lines",
                "rib",
                "received",
                "192.0.2.1",
                "--family",
                "bgpls",
            ],
            vec!["rbgp", "--json-lines", "rib", "delete", "192.0.2.0/24"],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert!(validate_json_lines(&cli).is_err());
        }
        assert!(Cli::try_parse_from(["rbgp", "--json", "--json-lines", "rib"]).is_err());
        // The new mode must not tighten the existing JSON age behavior.
        validate_json_lines(&Cli::try_parse_from(["rbgp", "--json", "rib", "--age"]).unwrap())
            .unwrap();
    }

    #[test]
    fn json_version_selects_major_2_for_neighbor_and_flowspec() {
        for (args, format_version) in [
            (
                &["rbgp", "--json", "--json-version", "1", "global"][..],
                "1.9",
            ),
            (&["rbgp", "--json", "--json-version", "1", "health"], "1.9"),
            (&["rbgp", "--json", "--json-version", "1", "rib"], "1.9"),
            (
                &["rbgp", "--json", "--json-version", "1", "flowspec"],
                "1.9",
            ),
            (
                &["rbgp", "--json", "--json-version", "2", "flowspec"],
                "2.1",
            ),
            (
                &[
                    "rbgp",
                    "--json",
                    "--json-version",
                    "1",
                    "flowspec",
                    "received",
                    "192.0.2.1",
                ],
                "1.9",
            ),
            (
                &[
                    "rbgp",
                    "--json",
                    "--json-version",
                    "2",
                    "flowspec",
                    "advertised",
                    "192.0.2.1",
                ],
                "2.1",
            ),
            (
                &["rbgp", "--json", "--json-version", "2", "neighbor"],
                "2.1",
            ),
            (&["rbgp", "--json", "--json-version", "2", "summary"], "2.1"),
            (
                &[
                    "rbgp",
                    "--json",
                    "--json-version",
                    "2",
                    "neighbor",
                    "192.0.2.1",
                ],
                "2.1",
            ),
            (
                &[
                    "rbgp",
                    "--json",
                    "--json-version",
                    "2",
                    "neighbor",
                    "192.0.2.1",
                    "enable",
                ],
                "2.1",
            ),
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            validate_json_version(&cli).unwrap_or_else(|error| panic!("{args:?}: {error}"));
            assert_eq!(
                json_format_version(&cli.command, cli.json_version.as_deref()),
                format_version,
                "{args:?}"
            );
        }

        for (args, needle) in [
            (
                &["rbgp", "--json", "--json-version", "1", "neighbor"][..],
                "use --json-version 2",
            ),
            (
                &["rbgp", "--json", "--json-version", "1", "summary"],
                "use --json-version 2",
            ),
            (
                &["rbgp", "--json", "--json-version", "2", "global"],
                "only supported for `neighbor`, `summary`, and `flowspec`",
            ),
            (
                &["rbgp", "--json", "--json-version", "2", "health"],
                "use --json-version 1",
            ),
            (
                &["rbgp", "--json", "--json-version", "2", "rib"],
                "use --json-version 1",
            ),
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            let error = validate_json_version(&cli)
                .expect_err("unsupported major version")
                .to_string();
            assert!(error.contains(needle), "{args:?}: {error}");
        }

        // Values outside the parser's accepted set are usage errors.
        assert!(Cli::try_parse_from(["rbgp", "--json", "--json-version", "3", "health"]).is_err());
        // Versioned JSON still requires --json.
        let error = validate_json_version(
            &Cli::try_parse_from(["rbgp", "--json-version", "2", "neighbor"]).unwrap(),
        )
        .expect_err("missing --json")
        .to_string();
        assert!(error.contains("--json-version requires --json"), "{error}");
        // Unsupported commands reject every major version with the format hint.
        let error = validate_json_version(
            &Cli::try_parse_from(["rbgp", "--json", "--json-version", "2", "doctor"]).unwrap(),
        )
        .expect_err("unsupported command")
        .to_string();
        assert!(
            error.contains("--json-version is not supported for this command"),
            "{error}"
        );
        // Exit status 1 is also that of an invalid file, so say what happened.
        let args = [
            "rbgp",
            "--json",
            "--json-version",
            "1",
            "config",
            "check",
            "a",
        ];
        let error = validate_json_version(&Cli::try_parse_from(args).unwrap())
            .expect_err("a command without JSON output")
            .to_string();
        assert!(
            error.contains("`config check`; output is validator text. Nothing was run"),
            "{error}"
        );
    }
    use super::*;
    use crate::test_support::spawn_mock_server;
    use clap::Parser;

    struct FlushWriter(Option<std::io::ErrorKind>);

    impl std::io::Write for FlushWriter {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            self.0
                .map_or(Ok(()), |kind| Err(std::io::Error::from(kind)))
        }
    }

    #[test]
    fn completions_propagate_flush_failure() {
        assert!(
            generate_completions(
                Shell::Bash,
                BINARY_NAME,
                &mut FlushWriter(Some(std::io::ErrorKind::PermissionDenied))
            )
            .is_err()
        );
    }

    #[test]
    fn flush_preserves_config_and_doctor_outcomes() {
        for code in [0, 2] {
            assert_eq!(
                flush_stdout_result(&mut FlushWriter(None), Ok(code)).unwrap(),
                code
            );
        }
        for outcome in [
            Ok(0),
            Ok(2),
            Err(CliError::Argument("doctor failed".into())),
        ] {
            let result = flush_stdout_result(&mut FlushWriter(None), outcome);
            match result {
                Ok(code) => assert!(matches!(code, 0 | 2)),
                Err(error) => assert_eq!(error.to_string(), "doctor failed"),
            }
        }
    }

    #[test]
    fn flush_error_overrides_success_and_original_error() {
        for kind in [
            std::io::ErrorKind::BrokenPipe,
            std::io::ErrorKind::PermissionDenied,
        ] {
            for outcome in [
                Ok(0),
                Ok(2),
                Err(CliError::Argument("doctor failed".into())),
            ] {
                let error = flush_stdout_result(&mut FlushWriter(Some(kind)), outcome).unwrap_err();
                assert!(matches!(error, CliError::Io(ref error) if error.kind() == kind));
            }
        }
    }

    #[test]
    fn generic_broken_pipe_error_has_no_rendered_diagnostic() {
        let error = CliError::Io(std::io::Error::from(std::io::ErrorKind::BrokenPipe));
        assert_eq!(main_error_diagnostic(&error), None);
    }

    #[test]
    fn generic_non_broken_pipe_error_remains_actionable() {
        let error = CliError::Io(std::io::Error::other("stdout flush failed"));
        assert_eq!(
            main_error_diagnostic(&error).as_deref(),
            Some("Error: stdout flush failed")
        );
    }

    #[test]
    fn curated_documentation_commands_parse_with_the_real_cli() {
        const MARKER: &str = "<!-- rbgp-cli-conformance -->";
        const DOCUMENTS: &[(&str, usize)] = &[
            ("README.md", 4),
            ("docs/tutorials/quickstart.md", 5),
            ("docs/cookbook/route-server.md", 4),
            ("docs/how-to/explain.md", 7),
            ("docs/how-to/migrate-gobgp-grpc-clients.md", 9),
            ("docs/reference/operations.md", 5),
        ];

        let repository = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (relative_path, expected_commands) in DOCUMENTS {
            let contents = std::fs::read_to_string(repository.join(relative_path))
                .unwrap_or_else(|error| panic!("failed to read {relative_path}: {error}"));
            let lines: Vec<_> = contents.lines().collect();
            let markers: Vec<_> = lines
                .iter()
                .enumerate()
                .filter(|(_, line)| line.trim() == MARKER)
                .map(|(index, _)| index)
                .collect();
            let mut parsed = 0;
            for marker in markers {
                assert!(
                    lines
                        .get(marker + 1)
                        .is_some_and(|line| line.trim().starts_with("```")),
                    "{relative_path} conformance marker must immediately precede its code fence"
                );
                let mut in_fence = false;
                for (offset, line) in lines[(marker + 1)..].iter().enumerate() {
                    let trimmed = line.trim();
                    if trimmed.starts_with("```") {
                        if in_fence {
                            break;
                        }
                        in_fence = true;
                        continue;
                    }
                    if !in_fence {
                        continue;
                    }

                    let command = trimmed.strip_prefix("$ ").unwrap_or(trimmed);
                    if !command.starts_with("rbgp ") {
                        continue;
                    }
                    assert!(
                        !command.ends_with('\\'),
                        "{relative_path}:{} curated rbgp command must stay on one line",
                        marker + offset + 2
                    );
                    let command = command
                        .split_once(" #")
                        .map_or(command, |(command, _)| command);
                    let piped_to_jq = command.contains(" | jq ");
                    // Shell comments and pipelines remain documentation; this gate
                    // parses only the rbgp argv and never executes either suffix.
                    let command = command
                        .split_once(" |")
                        .map_or(command, |(command, _)| command);
                    if piped_to_jq {
                        assert!(
                            command
                                .split_whitespace()
                                .any(|arg| arg == "--json" || arg == "-j"),
                            "{relative_path}:{} pipes rbgp output to jq without selecting JSON",
                            marker + offset + 2
                        );
                    }
                    let arguments: Vec<_> = command
                        .split_whitespace()
                        .map(|argument| match argument {
                            "<draining-peer>" | "<receiving-peer>" => "192.0.2.1",
                            _ if argument.starts_with('<') && argument.ends_with('>') => {
                                panic!(
                                    "{relative_path}: add an explicit normalization for {argument}"
                                )
                            }
                            _ => argument,
                        })
                        .collect();
                    Cli::try_parse_from(arguments).unwrap_or_else(|error| {
                        panic!(
                            "{relative_path}:{} does not parse as documented:\n{command}\n{error}",
                            marker + offset + 2
                        )
                    });
                    parsed += 1;
                }
            }
            assert_eq!(
                parsed, *expected_commands,
                "{relative_path} curated command set changed; review the block and update its count"
            );
        }
    }

    #[test]
    fn v1_stable_cli_command_inventory_matches_clap_tree() {
        let inventory_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/reference/v1-stable-surface.json"
        );
        let inventory: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(inventory_path).unwrap()).unwrap();
        let command = Cli::command();
        for class in ["stable_command_paths", "scoped_rr_only_command_paths"] {
            for path in inventory["cli"][class]
                .as_array()
                .unwrap_or_else(|| panic!("{class} are an array"))
            {
                let path = path.as_str().expect("inventoried command path is a string");
                let mut current = &command;
                for segment in path.split_whitespace() {
                    current = current
                        .get_subcommands()
                        .find(|subcommand| subcommand.get_name() == segment)
                        .unwrap_or_else(|| {
                            panic!("inventoried v1 CLI command path disappeared: {path}")
                        });
                }
            }
        }
    }

    /// Visits every command in the built tree except Clap's generated
    /// `help` subcommands, with its space-separated path.
    fn for_each_command(f: &mut dyn FnMut(&str, &clap::Command)) {
        fn visit(command: &clap::Command, path: &str, f: &mut dyn FnMut(&str, &clap::Command)) {
            f(path, command);
            for sub in command
                .get_subcommands()
                .filter(|sub| sub.get_name() != "help")
            {
                let sub_path = format!("{path} {}", sub.get_name());
                visit(sub, sub_path.trim_start(), f);
            }
        }
        let mut command = cli_command(BINARY_NAME);
        command.build();
        visit(&command, "", f);
    }

    #[test]
    fn every_visible_argument_has_help() {
        let mut missing = Vec::new();
        for_each_command(&mut |path, command| {
            for arg in command.get_arguments().filter(|arg| !arg.is_hide_set()) {
                let help = arg
                    .get_help()
                    .or_else(|| arg.get_long_help())
                    .map(ToString::to_string)
                    .unwrap_or_default();
                if help.trim().is_empty() {
                    missing.push(format!("rbgp {path} {}", arg.get_id()));
                }
            }
        });
        assert!(
            missing.is_empty(),
            "arguments without help text:\n{}",
            missing.join("\n")
        );
    }

    #[test]
    fn help_text_uses_operator_terms() {
        const GRPC_STATUS_CODES: &[&str] = &[
            "CANCELLED",
            "UNKNOWN",
            "INVALID_ARGUMENT",
            "DEADLINE_EXCEEDED",
            "NOT_FOUND",
            "ALREADY_EXISTS",
            "PERMISSION_DENIED",
            "RESOURCE_EXHAUSTED",
            "FAILED_PRECONDITION",
            "ABORTED",
            "OUT_OF_RANGE",
            "UNIMPLEMENTED",
            "INTERNAL",
            "UNAVAILABLE",
            "DATA_LOSS",
            "UNAUTHENTICATED",
        ];
        let mut findings = Vec::new();
        for_each_command(&mut |path, command| {
            let mut command = command.clone();
            for help in [command.render_help(), command.render_long_help()] {
                let help = help.to_string();
                for word in
                    help.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-'))
                {
                    let service = word.len() > "Service".len()
                        && word.ends_with("Service")
                        && word.starts_with(|c: char| c.is_ascii_uppercase());
                    if word.starts_with("ADR-") || service || GRPC_STATUS_CODES.contains(&word) {
                        findings.push(format!("rbgp {path}: {word}"));
                    }
                }
            }
        });
        findings.sort();
        findings.dedup();
        assert!(
            findings.is_empty(),
            "help names internal records, services, or status codes:\n{}",
            findings.join("\n")
        );
    }

    #[test]
    fn subcommand_help_lists_global_options_last() {
        let globals: Vec<String> = Cli::command()
            .get_arguments()
            .filter(|arg| arg.is_global_set())
            .filter_map(|arg| arg.get_long().map(|long| format!("--{long}")))
            .collect();
        let mut checked = 0;
        for_each_command(&mut |path, command| {
            if path.is_empty() {
                return;
            }
            let help = command.clone().render_long_help().to_string();
            let (own, global) = help
                .split_once("\nGlobal options:\n")
                .unwrap_or_else(|| panic!("rbgp {path} --help has no Global options block"));
            assert!(!global.contains("\nGlobal options:\n"), "rbgp {path}");
            let option_lines = |text: &str| -> Vec<String> {
                text.lines()
                    .filter_map(|line| line.trim_start().strip_prefix('-'))
                    .filter_map(|line| {
                        line.split([',', ' ', '='])
                            .map(|part| part.trim_start_matches('-'))
                            .find(|part| part.len() > 1)
                            .map(|long| format!("--{long}"))
                    })
                    .collect()
            };
            for flag in option_lines(own) {
                assert!(
                    !globals.contains(&flag),
                    "rbgp {path}: {flag} before Global options"
                );
            }
            for flag in option_lines(global.split("\n\nExamples:").next().unwrap()) {
                assert!(
                    globals.contains(&flag),
                    "rbgp {path}: {flag} under Global options"
                );
            }
            checked += 1;
        });
        assert!(checked > 100, "only {checked} subcommands checked");
    }

    #[test]
    fn scoped_globals_are_shown_where_run_accepts_them() {
        // Every path that parses without arguments, plus the ones below
        // that need an argument to reach their command.
        let mut invocations = Vec::new();
        for_each_command(&mut |path, _| {
            if !path.is_empty() {
                invocations.push(path.to_owned());
            }
        });
        invocations.extend(
            [
                "config diff c.toml",
                "config import c.conf",
                "config plan c.toml",
                "diff advertised --against s.ndjson",
                "policy check p.rpol",
                "policy fmt p.rpol",
                "policy get p",
                "rib received 192.0.2.1",
                "rib advertised 192.0.2.1",
                "completions bash",
            ]
            .map(str::to_owned),
        );
        let command = cli_command(BINARY_NAME);
        let mut built = command.clone();
        built.build();
        let shown = |path: &str, id: &str| {
            path.split(' ')
                .fold(&built, |command, name| {
                    command.find_subcommand(name).unwrap()
                })
                .get_arguments()
                .any(|arg| arg.get_id() == id && !arg.is_hide_set())
        };
        let mut checked = 0;
        for invocation in &invocations {
            let parse = |globals: &[&str]| {
                let args = ["rbgp"]
                    .into_iter()
                    .chain(globals.iter().copied())
                    .chain(invocation.split(' '));
                let matches = command.clone().try_get_matches_from(args).ok()?;
                let mut path = Vec::new();
                let mut current = &matches;
                while let Some((name, sub)) = current.subcommand() {
                    path.push(name.to_owned());
                    current = sub;
                }
                Some((Cli::from_arg_matches(&matches).ok()?, path.join(" ")))
            };
            let Some((cli, path)) = parse(&["--json", "--json-version", "1"]) else {
                continue;
            };
            checked += 1;
            let neighbor = is_neighbor_command_path(&path);
            let flowspec = is_flowspec_command_path(&path);
            let json_version_shown = shown(&path, "json_version");
            assert_eq!(
                validate_json_version(&cli).is_ok(),
                json_version_shown && !neighbor,
                "--json-version 1 on rbgp {invocation}"
            );
            let (cli, _) = parse(&["--json", "--json-version", "2"]).unwrap();
            assert_eq!(
                validate_json_version(&cli).is_ok(),
                json_version_shown && (neighbor || flowspec),
                "--json-version 2 on rbgp {invocation}"
            );
            let (cli, _) = parse(&[]).unwrap();
            assert_eq!(
                pager_supported(&cli.command),
                shown(&path, "pager"),
                "--pager on rbgp {invocation}"
            );
            let (cli, _) = parse(&["--json-lines"]).unwrap();
            assert_eq!(
                validate_json_lines(&cli).is_ok(),
                shown(&path, "json_lines"),
                "--json-lines on rbgp {invocation}"
            );
        }
        assert!(checked >= 60, "only {checked} invocations parsed");
    }

    #[test]
    fn event_type_filters_list_every_accepted_type() {
        use commands::watch::EventTypeScope;
        let mut command = cli_command(BINARY_NAME);
        command.build();
        for (path, scope) in [
            ("events watch", EventTypeScope::All),
            ("events sessions", EventTypeScope::Session),
            ("events policy", EventTypeScope::Policy),
            ("events evpn", EventTypeScope::Evpn),
        ] {
            let sub = path.split(' ').fold(&command, |command, name| {
                command.find_subcommand(name).unwrap()
            });
            let help = sub.clone().render_long_help().to_string();
            let values = help
                .split_once("--type <EVENT_TYPES>")
                .and_then(|(_, rest)| rest.split_once("[possible values: "))
                .and_then(|(_, rest)| rest.split_once(']'))
                .unwrap_or_else(|| panic!("rbgp {path} --help lists no --type values"))
                .0;
            let listed: Vec<_> = values.split(", ").collect();
            assert_eq!(listed, scope.names().collect::<Vec<_>>(), "rbgp {path}");
        }
        let watch_names: Vec<_> = EventTypeScope::All.names().collect();
        assert!(watch_names.contains(&"policy_filtered"));
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
            let mut generated = Vec::new();
            generate_completions(shell, BINARY_NAME, &mut generated).unwrap();
            let generated = String::from_utf8(generated).unwrap();
            for name in &watch_names {
                assert!(generated.contains(name), "{shell} completion lacks {name}");
            }
        }
    }

    #[test]
    fn test_rbgp_command_renders_rbgp_usage() {
        let mut command = cli_command(BINARY_NAME);
        let help = command.render_long_help().to_string();

        assert!(help.contains("Usage: rbgp"));
        assert!(!help.contains("Usage: rustbgpctl"));
    }

    #[test]
    fn root_help_groups_cover_visible_commands_once() {
        let mut command = Cli::command();
        command.build();
        assert!(command.get_before_help().is_none());
        assert!(command.get_before_long_help().is_none());
        let mut grouped: Vec<_> = ROOT_HELP_GROUPS
            .iter()
            .flat_map(|(_, names)| names.iter().copied())
            .collect();
        grouped.sort_unstable();
        assert!(grouped.windows(2).all(|pair| pair[0] != pair[1]));
        let mut visible: Vec<_> = command
            .get_subcommands()
            .filter(|sub| !sub.is_hide_set())
            .map(clap::Command::get_name)
            .collect();
        visible.sort_unstable();
        assert_eq!(grouped, visible, "new commands need a root help group");
    }

    #[test]
    fn root_help_groups_preserve_native_options_and_exit_details() {
        for (long, width) in [(false, 48), (true, 48), (false, 100), (true, 100)] {
            let mut native = Cli::command().term_width(width);
            let mut grouped = group_root_help(Cli::command().term_width(width));
            let native = if long {
                native.render_long_help()
            } else {
                native.render_help()
            };
            let grouped = if long {
                grouped.render_long_help()
            } else {
                grouped.render_help()
            };
            let native = native.to_string();
            let grouped = grouped.to_string();
            assert_eq!(
                native.split_once("Options:").unwrap().1,
                grouped.split_once("Options:").unwrap().1,
            );
            for (heading, names) in ROOT_HELP_GROUPS {
                assert_eq!(grouped.matches(&format!("{heading}:\n")).count(), 1);
                let section = grouped
                    .split_once(&format!("{heading}:\n"))
                    .unwrap()
                    .1
                    .split("\n\n")
                    .next()
                    .unwrap();
                for name in *names {
                    assert_eq!(
                        section
                            .lines()
                            .filter(|line| { line.split_whitespace().next() == Some(name) })
                            .count(),
                        1,
                        "{name}: {section}"
                    );
                }
            }
            let normalized = grouped.split_whitespace().collect::<Vec<_>>().join(" ");
            assert_eq!(normalized.matches("[alias: summary]").count(), 1);
            assert!(!grouped.contains("Commands:\n"));
            assert!(!grouped.contains('\u{1b}'));
        }
    }

    #[test]
    fn root_help_groups_preserve_subcommands_and_completions() {
        let mut native = scope_global_help(Cli::command());
        native.build();
        let mut grouped = cli_command(BINARY_NAME);
        grouped.build();
        for sub in native
            .get_subcommands()
            .filter(|sub| sub.get_name() != "help")
        {
            let mut original = sub.clone();
            let mut current = grouped.find_subcommand(sub.get_name()).unwrap().clone();
            assert_eq!(
                original.render_help(),
                current.render_help(),
                "{}",
                sub.get_name()
            );
            assert_eq!(
                original.render_long_help(),
                current.render_long_help(),
                "{}",
                sub.get_name()
            );
            assert_eq!(
                original.get_all_aliases().collect::<Vec<_>>(),
                current.get_all_aliases().collect::<Vec<_>>()
            );
        }
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
            let mut original = Vec::new();
            let mut current = Vec::new();
            clap_complete::generate(shell, &mut native.clone(), BINARY_NAME, &mut original);
            clap_complete::generate(shell, &mut grouped.clone(), BINARY_NAME, &mut current);
            assert_eq!(original, current, "{shell}");
        }
    }

    #[test]
    fn root_help_groups_keep_native_styles_and_literal_descriptions() {
        let mut command = group_root_help(Cli::command().mut_subcommand("health", |sub| {
            sub.about("Show {usage} and {options} literally")
                .long_about("Only shown in the health command's long help")
        }));
        let help = command.render_help();
        assert!(
            help.to_string()
                .contains("Show {usage} and {options} literally")
        );
        let styled = help.ansi().to_string();
        let header = command.get_styles().get_header();
        assert!(styled.contains(&format!("{header}Inspect:{header:#}")));
        assert!(styled.contains(&format!("{header}Options:{header:#}")));
        let long_help = command.render_long_help().to_string();
        assert!(long_help.contains("Show {usage} and {options} literally"));
        assert!(!long_help.contains("Only shown in the health command"));
    }

    #[test]
    fn root_help_groups_apply_to_help_dispatch() {
        for flag in ["-h", "--help", "help"] {
            let error = cli_command(BINARY_NAME)
                .try_get_matches_from([BINARY_NAME, flag])
                .unwrap_err();
            assert_eq!(error.kind(), clap::error::ErrorKind::DisplayHelp);
            assert!(error.to_string().contains("Inspect:"), "{flag}: {error}");
        }
    }

    #[test]
    fn root_help_groups_match_man_index() {
        let mut output = Vec::new();
        generate_man(BINARY_NAME, &mut output).unwrap();
        let man = String::from_utf8(output).unwrap();
        let index = man
            .split_once(".SH SUBCOMMANDS\n")
            .unwrap()
            .1
            .split(".SH ")
            .next()
            .unwrap();
        for (heading, names) in ROOT_HELP_GROUPS {
            let section = index
                .split_once(&format!(".SS {heading}\n"))
                .unwrap()
                .1
                .split(".SS ")
                .next()
                .unwrap();
            for name in *names {
                assert_eq!(section.matches(&format!("\\fBrbgp {name}\\fR")).count(), 1);
            }
        }
        assert_eq!(index.matches("(aliases: summary)").count(), 1);
        assert!(man.contains(".SH \"RBGP NEIGHBOR RESET\""));
    }

    #[test]
    fn test_rbgp_command_parses_same_surface() {
        let matches = cli_command(BINARY_NAME)
            .try_get_matches_from(["rbgp", "global"])
            .unwrap();
        let cli = Cli::from_arg_matches(&matches).unwrap();

        assert!(matches!(cli.command, Command::Global));
    }

    #[test]
    fn config_diff_and_plan_help_document_detailed_exit_codes() {
        let mut command = cli_command(BINARY_NAME);
        let config = command
            .find_subcommand_mut("config")
            .expect("config subcommand exists");
        // `config diff` follows diff(1); `config plan` keeps terraform's
        // detailed codes.
        for (name, changes, error) in [
            ("diff", "1  changes present", "2  error"),
            ("plan", "2  changes present", "1  error"),
        ] {
            let help = config
                .find_subcommand_mut(name)
                .unwrap_or_else(|| panic!("config {name} subcommand exists"))
                .render_long_help()
                .to_string();
            assert!(
                help.contains("Exit codes:"),
                "config {name} --help must document exit codes: {help}"
            );
            assert!(
                help.contains(changes),
                "config {name} --help must document {changes:?}: {help}"
            );
            assert!(
                help.contains(error),
                "config {name} --help must document {error:?}: {help}"
            );
        }
    }

    #[test]
    fn every_command_with_detailed_exit_codes_documents_them_in_its_help() {
        for line in EXIT_CODES_HELP.split_once("--help):\n").unwrap().1.lines() {
            let path = line.trim_start().split_once("  ").unwrap().0;
            let mut command = &mut cli_command(BINARY_NAME);
            for name in path.split(' ').filter(|name| *name != "...") {
                command = command.find_subcommand_mut(name).unwrap();
            }
            if path.ends_with("...") {
                for converter in command.get_subcommands_mut() {
                    let help = converter.render_long_help().to_string();
                    assert!(help.contains("Exit codes"), "{path}: {help}");
                }
            } else {
                let help = command.render_long_help().to_string();
                assert!(help.contains("Exit codes"), "{path}: {help}");
            }
        }
    }

    #[test]
    fn config_plan_apply_and_rollback_help_document_rejected_exit_code() {
        let mut command = cli_command(BINARY_NAME);
        let config = command
            .find_subcommand_mut("config")
            .expect("config subcommand exists");
        for name in ["plan", "apply", "rollback"] {
            let help = config
                .find_subcommand_mut(name)
                .unwrap_or_else(|| panic!("config {name} subcommand exists"))
                .render_long_help()
                .to_string();
            assert!(
                help.contains("3  rejected by the daemon"),
                "config {name} --help must document exit code 3: {help}"
            );
        }
    }

    #[test]
    fn prepare_restart_help_distinguishes_eligibility_and_older_daemons() {
        let help = cli_command(BINARY_NAME)
            .find_subcommand_mut("prepare-restart")
            .unwrap()
            .render_long_help()
            .to_string();
        let text = help.split_whitespace().collect::<Vec<_>>().join(" ");
        for warning in [
            "excludes dynamic and interface-only neighbors",
            "own EVPN instances",
            "SRv6 VRFs",
            "kernel routes",
            "through v0.90.4 skip the disk check",
        ] {
            assert!(text.contains(warning), "{help}");
        }
    }

    #[test]
    fn shutdown_help_says_it_does_not_use_prepare_restart() {
        let help = cli_command(BINARY_NAME)
            .find_subcommand_mut("shutdown")
            .unwrap()
            .render_long_help()
            .to_string();
        let text = help.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            text.contains("does not use a prepared restart (`rbgp prepare-restart`)"),
            "{help}"
        );
        assert!(text.contains("ends every session with a Cease"), "{help}");
    }

    #[test]
    fn config_history_help_calls_zero_the_newest_row() {
        let mut command = cli_command(BINARY_NAME);
        let help = command
            .find_subcommand_mut("config")
            .expect("config subcommand exists")
            .find_subcommand_mut("history")
            .expect("config history subcommand exists")
            .render_long_help()
            .to_string();
        let normalized = help.split_whitespace().collect::<Vec<_>>().join(" ");

        assert!(
            normalized.contains("0 = newest config-history row"),
            "config history help was: {help}"
        );
        assert!(
            !normalized.contains("0 = currently running"),
            "config history help was: {help}"
        );
    }

    #[test]
    fn diff_advertised_help_describes_aggregate_live_deadline_without_retired_med_caveat() {
        let mut command = cli_command(BINARY_NAME);
        let advertised = command
            .find_subcommand_mut("diff")
            .expect("diff subcommand exists")
            .find_subcommand_mut("advertised")
            .expect("diff advertised subcommand exists");
        let help = advertised.render_long_help().to_string();
        let normalized = help.split_whitespace().collect::<Vec<_>>().join(" ");

        assert!(
            normalized.contains(
                "Aggregate wall-clock budget for the live query phase, starting after bounded \
                 local snapshot parsing and shared by ListNeighbors, GetGlobal and every \
                 ListAdvertisedRoutes page"
            ),
            "deadline help was: {help}"
        );
        assert!(
            !normalized.contains("daemon proto carries MED as a bare integer"),
            "stale unconditional MED limitation returned: {help}"
        );
        // Red proof: restoring the retired compatibility paragraph makes
        // generated help (and checked-in completions) fail this assertion.
        assert!(
            !normalized.contains(
                "when a daemon response carries no optional MED-presence markers, MED-absent \
                 and MED 0 cannot be distinguished"
            ),
            "retired MED caveat returned: {help}"
        );
    }

    #[test]
    fn test_rbgp_completion_uses_short_name() {
        let mut output = Vec::new();
        generate_completions(Shell::Bash, BINARY_NAME, &mut output).unwrap();
        let completion = String::from_utf8(output).unwrap();

        assert!(completion.contains("_rbgp()"));
        assert!(completion.contains("cmd=\"rbgp\""));
        assert!(!completion.contains("rustbgpctl"));
    }

    fn bash_replies(
        script: &std::path::Path,
        cwd: &std::path::Path,
        words: &[&str],
        unset_ifs: bool,
    ) -> (bool, Vec<String>) {
        bash_replies_at(script, cwd, words, unset_ifs, None)
    }

    /// [`bash_replies`] with explicit `cur`/`prev` arguments, for states
    /// where Bash passes values that differ from the last two words.
    fn bash_replies_at(
        script: &std::path::Path,
        cwd: &std::path::Path,
        words: &[&str],
        unset_ifs: bool,
        cur_prev: Option<(&str, &str)>,
    ) -> (bool, Vec<String>) {
        const HARNESS: &str = r#"
source "$RBGP_COMPLETION"
COMP_WORDS=("$@")
COMP_CWORD=$((${#COMP_WORDS[@]} - 1))
compopt() { [[ "$1" == "-o" && "$2" == "filenames" ]] && RBGP_FILENAMES=1; [[ "$1" == "-o" && "$2" == "nospace" ]] && RBGP_NOSPACE=1; builtin compopt "$@" 2>/dev/null || :; }
if [[ "$RBGP_UNSET_IFS" == 1 ]]; then unset IFS; else rbgp_before_ifs="$IFS"; fi
_rbgp rbgp "${RBGP_CUR-${COMP_WORDS[COMP_CWORD]}}" "${RBGP_PREV-${COMP_WORDS[COMP_CWORD-1]}}"
if [[ "$RBGP_UNSET_IFS" == 1 ]]; then [[ -z "${IFS+x}" ]] || exit 90; else [[ "$IFS" == "$rbgp_before_ifs" ]] || exit 91; fi
printf '__FILENAMES__%s\n' "${RBGP_FILENAMES:-0}"
[[ -n "${RBGP_NOSPACE}" ]] && printf '__NOSPACE__\n'
printf '%s\n' "${COMPREPLY[@]}"
"#;
        let mut command = std::process::Command::new("bash");
        command
            .args(["--noprofile", "--norc", "-c", HARNESS, "--"])
            .args(words)
            .current_dir(cwd)
            .env("RBGP_COMPLETION", script)
            .env("RBGP_UNSET_IFS", if unset_ifs { "1" } else { "0" });
        if let Some((cur, prev)) = cur_prev {
            command.env("RBGP_CUR", cur).env("RBGP_PREV", prev);
        }
        let output = command
            .output()
            .expect("bash is available for the Linux completion contract");
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8(output.stdout).unwrap();
        let mut lines = stdout.lines().map(str::to_owned);
        let filenames = lines.next().unwrap().ends_with('1');
        (filenames, lines.filter(|line| !line.is_empty()).collect())
    }

    #[test]
    fn file_path_positional_inventory_matches_the_clap_graph() {
        let mut command = cli_command(BINARY_NAME);
        command.build();
        let found = bash_file_positionals(&command);
        let mut paths: Vec<_> = found.iter().map(|item| item.path.join(" ")).collect();
        paths.sort();
        assert_eq!(
            paths.join("|"),
            "config apply|config check|config diff|config import|config plan|diff snapshot from-bgp|diff snapshot from-bmp|diff snapshot from-mrt|diff snapshots|diff snapshots|policy check|policy compare|policy fmt|policy test"
        );
        assert!(
            found
                .iter()
                .all(|item| item.index == 1
                    || (item.path == ["diff", "snapshots"] && item.index == 2))
        );
        assert_eq!(found.iter().filter(|item| item.repeatable).count(), 1);
        // The only current positional conflict is a single-file command with
        // a long option. Revisit the guard if another conflict shape is added.
        let conflicts: Vec<_> = found
            .iter()
            .filter(|item| !item.conflicting_options.is_empty())
            .map(|item| {
                (
                    item.path.join(" "),
                    item.index,
                    item.conflicting_options.clone(),
                )
            })
            .collect();
        assert_eq!(
            conflicts,
            [("config diff".into(), 1, vec!["--history".into()])]
        );
    }

    #[test]
    fn bash_file_positionals_complete_real_paths_without_losing_flags_or_ifs() {
        let scripts = tempfile::tempdir().unwrap();
        let files = tempfile::tempdir().unwrap();
        for name in ["lan938 plain", "lan938-prefix", "other"] {
            std::fs::write(files.path().join(name), []).unwrap();
        }
        let mut command = cli_command(BINARY_NAME);
        command.build();
        let mut raw = Vec::new();
        Shell::Bash.try_generate(&command, &mut raw).unwrap();
        let raw_path = scripts.path().join("raw.bash");
        std::fs::write(&raw_path, raw).unwrap();
        let (_, raw_replies) = bash_replies(
            &raw_path,
            files.path(),
            &["rbgp", "config", "diff", "lan938"],
            false,
        );
        assert!(!raw_replies.iter().any(|reply| reply == "lan938 plain"));

        let mut generated = Vec::new();
        generate_completions(Shell::Bash, BINARY_NAME, &mut generated).unwrap();
        let generated_path = scripts.path().join("generated.bash");
        std::fs::write(&generated_path, generated).unwrap();
        for positional in bash_file_positionals(&command) {
            for prefix in ["", "lan938"] {
                let mut words = vec![BINARY_NAME];
                words.extend(positional.path.iter().map(String::as_str));
                words.extend(std::iter::repeat_n("prior-file", positional.index - 1));
                words.push(prefix);
                let (filenames, replies) =
                    bash_replies(&generated_path, files.path(), &words, false);
                assert!(filenames);
                assert!(replies.iter().any(|reply| reply == "lan938 plain"));
            }
            let mut words = vec![BINARY_NAME];
            words.extend(positional.path.iter().map(String::as_str));
            words.push("--h");
            let (_, replies) = bash_replies(&generated_path, files.path(), &words, false);
            assert!(replies.iter().any(|reply| reply == "--help"));
        }
        let (filenames, replies) = bash_replies(
            &generated_path,
            files.path(),
            &["rbgp", "policy", "fmt", "lan938-prefix", "lan938"],
            true,
        );
        assert!(filenames && replies.iter().any(|reply| reply == "lan938 plain"));
        // A value option at the first file offset must not turn its value
        // into the second file positional.
        let (filenames, replies) = bash_replies(
            &generated_path,
            files.path(),
            &["rbgp", "diff", "snapshots", "--detail", "lan938"],
            false,
        );
        assert!(!filenames);
        assert!(!replies.iter().any(|reply| reply == "lan938 plain"));
        let words = [
            "rbgp",
            "policy",
            "fmt",
            "lan938-prefix",
            "--token-file",
            "lan938",
        ];
        let (filenames, replies) = bash_replies(&generated_path, files.path(), &words, false);
        assert!(!filenames);
        assert!(replies.iter().any(|reply| reply == "lan938-prefix"));
    }

    #[test]
    fn policy_check_list_deps_refuses_analysis_flags() {
        for flag in [
            vec!["--deny-lints"],
            vec!["--coverage-min", "50"],
            vec!["--coverage-matched-min", "50"],
            vec!["--fail-on-empty"],
        ] {
            let mut args = vec!["rbgp", "policy", "check", "p.rpol", "--list-deps"];
            args.extend(flag.iter().copied());
            assert!(Cli::try_parse_from(&args).is_err(), "{args:?}");
        }
        assert!(Cli::try_parse_from(["rbgp", "policy", "check", "p.rpol", "--list-deps"]).is_ok());
    }

    /// `--deny-lints` takes its value only after `=`: Bash offers
    /// `--deny-lints=` without a trailing space, completes lint names
    /// only after the `=` (attached, or split off by COMP_WORDBREAKS),
    /// and never offers a lint as the separate word the parser would
    /// read as the policy file.
    #[test]
    fn bash_require_equals_values_complete_only_after_equals() {
        let scripts = tempfile::tempdir().unwrap();
        let files = tempfile::tempdir().unwrap();
        std::fs::write(files.path().join("edge.rpol"), []).unwrap();
        let mut generated = Vec::new();
        generate_completions(Shell::Bash, BINARY_NAME, &mut generated).unwrap();
        let script = scripts.path().join("generated.bash");
        std::fs::write(&script, generated).unwrap();
        let replies = |tail: &[&str]| {
            let mut words = vec!["rbgp", "policy", "check"];
            words.extend_from_slice(tail);
            bash_replies(&script, files.path(), &words, false)
        };
        let all = [
            "unused-set",
            "unused-dataset",
            "unused-fn",
            "unreachable-term",
            "unreachable-branch",
            "unreferenced-policy",
            "optional-field-negation",
        ];

        assert_eq!(replies(&["--deny"]).1, ["__NOSPACE__", "--deny-lints="]);
        assert_eq!(
            replies(&["--deny-lints=unr"]).1,
            [
                "--deny-lints=unreachable-term",
                "--deny-lints=unreachable-branch",
                "--deny-lints=unreferenced-policy"
            ]
        );
        assert_eq!(replies(&["--deny-lints", "=", ""]).1, all);
        // Tab straight after typing `=`: Bash's current word is the `=`
        // itself, with an empty `cur` and the option as `prev`.
        let mut words = vec!["rbgp", "policy", "check", "--deny-lints", "="];
        let (filenames, at_equals) = bash_replies_at(
            &script,
            files.path(),
            &words,
            false,
            Some(("", "--deny-lints")),
        );
        assert!(!filenames);
        assert_eq!(at_equals, all);
        words.push("unr");
        let (_, after_equals) =
            bash_replies_at(&script, files.path(), &words, false, Some(("unr", "=")));
        assert_eq!(
            after_equals,
            [
                "unreachable-term",
                "unreachable-branch",
                "unreferenced-policy"
            ]
        );
        assert_eq!(
            replies(&["--deny-lints", "=", "unused-set,unreachable-t"]).1,
            ["unused-set,unreachable-term"]
        );
        assert_eq!(
            replies(&["--deny-lints=unused-fn,unused-d"]).1,
            ["--deny-lints=unused-fn,unused-dataset"]
        );
        // A bare flag or a finished value leaves the file position free.
        for tail in [
            &["--deny-lints", "ed"][..],
            &["--deny-lints=unused-set", "ed"][..],
            &["--deny-lints", "=", "unused-set", "ed"][..],
            &["--root", "=", "lib", "ed"][..],
        ] {
            let (filenames, replies) = replies(tail);
            assert!(filenames, "{tail:?}");
            assert_eq!(replies, ["edge.rpol"], "{tail:?}");
        }
        // After the file, a bare flag still never offers lint names.
        let (_, after_file) = replies(&["edge.rpol", "--deny-lints", ""]);
        assert!(
            !after_file.iter().any(|reply| all.contains(&reply.as_str())),
            "{after_file:?}"
        );
    }

    /// zsh (`--opt=-`) and fish (no `-r`) keep a require-equals value in
    /// the option's own word instead of completing it as the next word.
    #[test]
    fn zsh_and_fish_require_equals_values_stay_in_the_option_word() {
        let generate = |shell| {
            let mut generated = Vec::new();
            generate_completions(shell, BINARY_NAME, &mut generated).unwrap();
            String::from_utf8(generated).unwrap()
        };
        let zsh = generate(Shell::Zsh);
        assert_eq!(zsh.matches("*--deny-lints=-[").count(), 1);
        assert!(!zsh.contains("--deny-lints=["));
        let fish = generate(Shell::Fish);
        let lines: Vec<_> = fish
            .lines()
            .filter(|line| line.contains(" -l deny-lints "))
            .collect();
        assert_eq!(lines.len(), 1);
        assert!(!lines[0].contains("' -r "), "{}", lines[0]);
        assert!(lines[0].contains("' -f -a \"unused-set"), "{}", lines[0]);
    }

    /// Every three-level command completes its own options and nothing from
    /// a two-level command of the same name (`rib received --age`).
    #[test]
    fn fish_completes_three_level_commands() {
        let mut generated = Vec::new();
        generate_completions(Shell::Fish, BINARY_NAME, &mut generated).unwrap();
        let fish = String::from_utf8(generated).unwrap();
        let mut command = completion_command(BINARY_NAME);
        command.build();
        let not_help = |command: &&clap::Command| command.get_name() != "help";
        let mut paths = 0;
        for parent in command.get_subcommands().filter(not_help) {
            for group in parent.get_subcommands().filter(not_help) {
                for leaf in group.get_subcommands().filter(not_help) {
                    assert!(!leaf.has_subcommands(), "four levels: {}", leaf.get_name());
                    paths += 1;
                    let group = format!(
                        "using_subcommand {}; and __fish_seen_subcommand_from {}",
                        parent.get_name(),
                        group.get_name(),
                    );
                    let leaf_condition =
                        format!("; and __fish_seen_subcommand_from {}\"", leaf.get_name());
                    for long in leaf.get_opts().filter_map(clap::Arg::get_long) {
                        assert!(
                            fish.lines().any(|line| line.contains(&group)
                                && line.contains(&leaf_condition)
                                && line.contains(&format!(" -l {long} "))),
                            "{group}{leaf_condition} --{long}"
                        );
                    }
                }
            }
        }
        assert!(paths > 0);
        let age: Vec<_> = fish
            .lines()
            .filter(|line| line.contains("rib; and __fish_seen_subcommand_from received"))
            .filter(|line| line.contains(" -l age "))
            .collect();
        assert_eq!(age.len(), 1);
        assert!(age[0].contains("; and not __fish_seen_subcommand_from vpn;"));
    }

    #[test]
    fn bash_snapshot_positionals_ignore_options_and_their_values() {
        let scripts = tempfile::tempdir().unwrap();
        let files = tempfile::tempdir().unwrap();
        for name in [
            "target plain.ndjson",
            "target-prefix.ndjson",
            "-target plain.ndjson",
        ] {
            std::fs::write(files.path().join(name), []).unwrap();
        }
        let mut generated = Vec::new();
        generate_completions(Shell::Bash, BINARY_NAME, &mut generated).unwrap();
        let script = scripts.path().join("generated.bash");
        std::fs::write(&script, generated).unwrap();
        let cases: &[&[&str]] = &[
            &[
                "rbgp",
                "diff",
                "snapshots",
                "--json",
                "incumbent.ndjson",
                "target",
            ],
            &[
                "rbgp",
                "diff",
                "snapshots",
                "incumbent path.ndjson",
                "--json",
                "target",
            ],
            &[
                "rbgp",
                "diff",
                "snapshots",
                "--detail",
                "2",
                "incumbent.ndjson",
                "target",
            ],
            &[
                "rbgp",
                "diff",
                "snapshots",
                "incumbent.ndjson",
                "--detail",
                "2",
                "target",
            ],
            &[
                "rbgp",
                "diff",
                "snapshots",
                "--detail=2",
                "incumbent.ndjson",
                "target",
            ],
            &[
                "rbgp",
                "--addr",
                "unix:///unused.sock",
                "diff",
                "snapshots",
                "incumbent.ndjson",
                "target",
            ],
            &[
                "rbgp",
                "diff",
                "snapshots",
                "-js",
                "unix:///unused.sock",
                "incumbent.ndjson",
                "target",
            ],
            &[
                "rbgp",
                "diff",
                "snapshots",
                "-sunix:///unused.sock",
                "incumbent.ndjson",
                "target",
            ],
            &[
                "rbgp",
                "diff",
                "snapshots",
                "--",
                "-incumbent.ndjson",
                "target",
            ],
            &["rbgp", "diff", "snapshots", "--json", "target"],
        ];
        for words in cases {
            let (filenames, replies) = bash_replies(&script, files.path(), words, false);
            assert!(
                filenames && replies.iter().any(|reply| reply == "target plain.ndjson"),
                "{words:?}: filenames={filenames}, replies={replies:?}"
            );
        }
        let (filenames, replies) = bash_replies(
            &script,
            files.path(),
            &[
                "rbgp",
                "diff",
                "snapshots",
                "--",
                "incumbent.ndjson",
                "-target",
            ],
            true,
        );
        assert!(filenames && replies.iter().any(|reply| reply == "-target plain.ndjson"));
        for words in [
            &[
                "rbgp",
                "diff",
                "snapshots",
                "incumbent.ndjson",
                "--detail",
                "target",
            ][..],
            &[
                "rbgp",
                "diff",
                "snapshots",
                "--json",
                "--token-file",
                "target",
            ],
            &[
                "rbgp",
                "diff",
                "snapshots",
                "incumbent.ndjson",
                "rustbgpd.ndjson",
                "target",
            ],
        ] {
            let (filenames, _) = bash_replies(&script, files.path(), words, false);
            assert!(!filenames, "positional completion claimed {words:?}");
        }
    }

    #[test]
    fn bash_file_positionals_respect_clap_conflicts() {
        let scripts = tempfile::tempdir().unwrap();
        let files = tempfile::tempdir().unwrap();
        std::fs::write(files.path().join("target plain.toml"), []).unwrap();
        let mut generated = Vec::new();
        generate_completions(Shell::Bash, BINARY_NAME, &mut generated).unwrap();
        let script = scripts.path().join("generated.bash");
        std::fs::write(&script, generated).unwrap();
        for words in [
            &["rbgp", "config", "diff", "--history", "1", "target"][..],
            &["rbgp", "config", "diff", "--history=1", "target"],
            &[
                "rbgp",
                "config",
                "diff",
                "--history",
                "1",
                "--json",
                "target",
            ],
        ] {
            let error = cli_command(BINARY_NAME)
                .try_get_matches_from(words)
                .unwrap_err();
            assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
            let (filenames, replies) = bash_replies(&script, files.path(), words, false);
            assert!(
                !filenames && replies.is_empty(),
                "conflicting positional offered for {words:?}: {replies:?}"
            );
        }
        let words = ["rbgp", "config", "diff", "--addr=--history", "target"];
        cli_command(BINARY_NAME)
            .try_get_matches_from(words)
            .unwrap();
        let (filenames, replies) = bash_replies(&script, files.path(), &words, false);
        assert!(filenames && replies.iter().any(|reply| reply == "target plain.toml"));
    }

    #[test]
    fn test_completions_generate_for_all_release_shells() {
        // These three are what the release tarball ships.
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
            let mut output = Vec::new();
            generate_completions(shell, BINARY_NAME, &mut output).unwrap();
            assert!(!output.is_empty(), "{shell} completions are empty");
        }
    }

    #[test]
    fn completion_conflicts_are_reciprocal() {
        let mut command = cli_command(BINARY_NAME);
        command.build();
        let json = [("json", "json_lines"), ("json_lines", "json")];
        let chain = [("neighbor", "global"), ("global", "neighbor")];
        let gshut = [("neighbor", "all"), ("all", "neighbor")];
        let stats = [("neighbor", "allow_partial"), ("allow_partial", "neighbor")];
        for (path, pairs) in [
            (vec![], json),
            (vec!["rib"], json),
            (vec!["rib", "received"], json),
            (vec!["rib", "advertised"], json),
            (vec!["policy", "chain", "set-import"], chain),
            (vec!["policy", "chain", "set-export"], chain),
            (vec!["policy", "chain", "clear-import"], chain),
            (vec!["policy", "chain", "clear-export"], chain),
            (vec!["gshut"], gshut),
            (vec!["policy", "stats"], stats),
        ] {
            let mut view = &command;
            for name in &path {
                view = view.find_subcommand(name).unwrap();
            }
            for (flag, conflict) in pairs {
                let arg = view
                    .get_arguments()
                    .find(|arg| arg.get_id() == flag)
                    .unwrap();
                assert!(
                    view.get_arg_conflicts_with(arg)
                        .iter()
                        .any(|arg| arg.get_id() == conflict),
                    "{path:?}: {flag} must exclude {conflict} from completions"
                );
            }
        }
        let mut generated = Vec::new();
        generate_completions(Shell::Zsh, BINARY_NAME, &mut generated).unwrap();
        let generated = String::from_utf8(generated).unwrap();
        let rib_options = generated
            .split_once("(rib)\n_arguments ")
            .unwrap()
            .1
            .split_once("&& ret=0")
            .unwrap()
            .0;
        for flag in ["-j", "--json"] {
            assert!(rib_options.contains(&format!("'(--json-lines){flag}[")));
            assert!(!rib_options.contains(&format!("'{flag}[")));
        }
    }

    #[test]
    fn checked_in_completions_match_current_cli() {
        let repository = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../..");
        for (shell, relative_path) in [
            (Shell::Bash, "examples/completions/rbgp.bash"),
            (Shell::Zsh, "examples/completions/_rbgp"),
            (Shell::Fish, "examples/completions/rbgp.fish"),
        ] {
            let mut generated = Vec::new();
            generate_completions(shell, BINARY_NAME, &mut generated).unwrap();
            let checked_in = std::fs::read(repository.join(relative_path))
                .unwrap_or_else(|error| panic!("failed to read {relative_path}: {error}"));
            assert!(
                generated == checked_in,
                "{relative_path} is stale; regenerate it with `rbgp completions {shell}`"
            );
        }
    }

    #[test]
    fn generated_completions_scope_global_flags() {
        fn assert_scopes(command: &clap::Command, path: &str) {
            for (id, scope) in SCOPED_GLOBALS {
                assert_eq!(
                    command.get_arguments().any(|arg| arg.get_id() == id),
                    scope.shown_on(path),
                    "rbgp {path} {id}"
                );
            }
            for sub in command.get_subcommands() {
                assert_scopes(sub, &format!("{path} {}", sub.get_name()));
            }
        }
        let command = completion_command(BINARY_NAME);
        for sub in command.get_subcommands() {
            assert_scopes(sub, sub.get_name());
        }

        let mut scripts = Vec::new();
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
            let mut output = Vec::new();
            generate_completions(shell, BINARY_NAME, &mut output).unwrap();
            scripts.push(String::from_utf8(output).unwrap());
        }

        // Each row names the Bash selector, Zsh case, Fish condition, and
        // whether json-lines, pager, and json-version belong to that path.
        for (bash, zsh, fish, expected) in [
            ("doctor", "doctor", "doctor", [false, false, false]),
            ("rib", "rib", "rib; and not", [true, true, true]),
            (
                "rib__subcmd__received",
                "received",
                "rib; and __fish_seen_subcommand_from received",
                [true, true, true],
            ),
            (
                "rib__subcmd__blackholes",
                "blackholes",
                "rib; and __fish_seen_subcommand_from blackholes",
                [false, false, true],
            ),
            (
                "config__subcmd__diff",
                "diff",
                "config; and __fish_seen_subcommand_from diff",
                [false, false, false],
            ),
        ] {
            let bash_marker = format!("\n        rbgp__subcmd__{bash})\n");
            let bash_options = scripts[0]
                .split_once(&bash_marker)
                .unwrap_or_else(|| panic!("missing Bash branch {bash}"))
                .1
                .split_once("opts=\"")
                .unwrap()
                .1
                .split_once('"')
                .unwrap()
                .0;
            let zsh_marker = format!("({zsh})\n_arguments ");
            let zsh_options = scripts[1]
                .split_once(&zsh_marker)
                .unwrap_or_else(|| panic!("missing Zsh branch {zsh}"))
                .1
                .split_once("&& ret=0")
                .unwrap()
                .0;
            let fish_marker = format!("complete -c rbgp -n \"__fish_rbgp_using_subcommand {fish}");
            let fish_options: Vec<_> = scripts[2]
                .lines()
                .filter(|line| line.starts_with(&fish_marker))
                .collect();
            assert!(!fish_options.is_empty(), "missing Fish branch {fish}");
            for ((flag, zsh_flag), allowed) in [
                ("--json-lines", "--json-lines["),
                ("--pager", "--pager=["),
                ("--json-version", "--json-version=["),
            ]
            .into_iter()
            .zip(expected)
            {
                assert_eq!(
                    bash_options.split_whitespace().any(|option| option == flag),
                    allowed,
                    "Bash {bash} {flag}"
                );
                assert_eq!(zsh_options.contains(zsh_flag), allowed, "Zsh {zsh} {flag}");
                assert_eq!(
                    fish_options
                        .iter()
                        .any(|line| line
                            .contains(&format!(" -l {} ", flag.trim_start_matches("--")))),
                    allowed,
                    "Fish {fish} {flag}"
                );
            }
        }

        // Completion values follow the version each path accepts.
        for (bash, expected) in [("neighbor", "2"), ("flowspec", "1 2"), ("rib", "1")] {
            let bash_marker = format!("\n        rbgp__subcmd__{bash})\n");
            let branch = scripts[0]
                .split_once(&bash_marker)
                .unwrap_or_else(|| panic!("missing Bash branch {bash}"))
                .1;
            let values = branch
                .split_once("--json-version)\n")
                .unwrap_or_else(|| panic!("missing Bash --json-version case {bash}"))
                .1
                .split_once("COMPREPLY=($(compgen -W \"")
                .unwrap()
                .1
                .split_once('"')
                .unwrap()
                .0;
            assert_eq!(values, expected, "Bash {bash} --json-version values");
        }
    }

    #[test]
    fn generated_completions_include_presence_negative_flags() {
        // Load-bearing: omitting a negative flag from Clap removes it from at
        // least one generated release completion and makes this fence red.
        for shell in [Shell::Bash, Shell::Zsh, Shell::Fish] {
            let mut generated = Vec::new();
            generate_completions(shell, BINARY_NAME, &mut generated).unwrap();
            let generated = String::from_utf8(generated).unwrap();
            for flag in [
                "--no-route-server-client",
                "--no-per-client-best",
                "--no-strict-role",
                "--no-add-path",
            ] {
                assert!(
                    generated.contains(flag.trim_start_matches("--")),
                    "{shell} completion does not contain {flag}"
                );
            }
        }
    }

    #[test]
    fn zsh_advertised_limit_completion_excludes_explain() {
        let mut generated = Vec::new();
        generate_completions(Shell::Zsh, BINARY_NAME, &mut generated).unwrap();
        let generated = String::from_utf8(generated).unwrap();
        let guarded_limit = "'(--count --explain)--limit=[Return at most this many routes without walking the full table (1-1000)]:LIMIT:_default'";

        assert_eq!(
            generated.matches(guarded_limit).count(),
            3,
            "best, advertised, and sent completions must hide --limit after --explain"
        );
    }

    #[test]
    fn test_man_page_is_roff_and_covers_nested_subcommands() {
        let mut output = Vec::new();
        generate_man(BINARY_NAME, &mut output).unwrap();
        let man = String::from_utf8(output).unwrap();

        assert!(man.contains(".TH rbgp 1"), "missing roff .TH header");
        // Nested subcommands get their own flattened section.
        assert!(
            man.contains(".SH \"RBGP CONFIG DIFF\""),
            "missing nested subcommand section"
        );
        assert!(!man.contains("rustbgpctl"));
    }

    #[test]
    fn test_parse_global() {
        let cli = Cli::try_parse_from(["rbgp", "global"]).unwrap();
        assert!(matches!(cli.command, Command::Global));
    }

    #[test]
    fn empty_snapshot_guard_is_not_an_omitted_guard() {
        for (action, target) in [("plan", "candidate.toml"), ("rollback", "1")] {
            let args = ["rbgp", "config", action, target];
            assert!(Cli::try_parse_from(args).is_ok());
            let guarded = args
                .into_iter()
                .chain(["--expected-runtime-snapshot-token"]);
            assert!(Cli::try_parse_from(guarded.clone().chain(["kv1:old:1"])).is_ok());
            assert!(Cli::try_parse_from(guarded.chain([""])).is_err());
        }
    }

    #[test]
    fn test_parse_config_apply_confirmed() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "config",
            "apply",
            "candidate.toml",
            "--expected-runtime-snapshot-token",
            "kv1:old:1",
            "--confirm-id",
            "deploy-123",
            "--confirm-timeout",
            "120",
        ])
        .unwrap();
        let Command::Config {
            action:
                ConfigAction::Apply {
                    confirm_id,
                    confirm_timeout_seconds,
                    ..
                },
        } = cli.command
        else {
            panic!("expected config apply");
        };
        assert_eq!(confirm_id.as_deref(), Some("deploy-123"));
        assert_eq!(confirm_timeout_seconds, Some(120));
    }

    #[test]
    fn test_parse_config_apply_confirm_timeout_requires_confirm_id() {
        let result = Cli::try_parse_from([
            "rbgp",
            "config",
            "apply",
            "candidate.toml",
            "--expected-runtime-snapshot-token",
            "kv1:old:1",
            "--confirm-timeout",
            "120",
        ]);

        match result {
            Err(error) => {
                assert_eq!(
                    error.kind(),
                    clap::error::ErrorKind::MissingRequiredArgument
                );
            }
            Ok(_) => panic!("--confirm-timeout must require --confirm-id"),
        }
    }

    #[test]
    fn test_parse_config_confirm_abort_status() {
        let cli = Cli::try_parse_from(["rbgp", "config", "confirm", "deploy-123"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Config {
                action: ConfigAction::Confirm { .. }
            }
        ));

        let cli = Cli::try_parse_from(["rbgp", "config", "abort", "deploy-123"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Config {
                action: ConfigAction::Abort { .. }
            }
        ));

        let cli = Cli::try_parse_from(["rbgp", "config", "status"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Config {
                action: ConfigAction::Status
            }
        ));
    }

    #[test]
    fn test_parse_health() {
        let cli = Cli::try_parse_from(["rbgp", "health"]).unwrap();
        assert!(matches!(cli.command, Command::Health { liveness: false }));
        let cli = Cli::try_parse_from(["rbgp", "health", "--liveness"]).unwrap();
        assert!(matches!(cli.command, Command::Health { liveness: true }));
    }

    #[test]
    fn test_parse_doctor() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "doctor",
            "--output",
            "support.tar.gz",
            "--log-file",
            "/var/log/rustbgpd.jsonl",
        ])
        .unwrap();
        if let Command::Doctor {
            output,
            log_file,
            pre_upgrade,
        } = cli.command
        {
            assert_eq!(
                output.as_deref(),
                Some(std::path::Path::new("support.tar.gz"))
            );
            assert_eq!(
                log_file.as_deref(),
                Some(std::path::Path::new("/var/log/rustbgpd.jsonl"))
            );
            assert_eq!(pre_upgrade, None, "plain doctor has no pre-upgrade mode");
        } else {
            panic!("expected Doctor command");
        }

        let cli = Cli::try_parse_from([
            "rbgp",
            "doctor",
            "--pre-upgrade",
            "/etc/rustbgpd/config.toml",
        ])
        .unwrap();
        match cli.command {
            Command::Doctor { pre_upgrade, .. } => assert_eq!(
                pre_upgrade.as_deref(),
                Some(std::path::Path::new("/etc/rustbgpd/config.toml"))
            ),
            _ => panic!("expected Doctor command"),
        }
        assert!(
            Cli::try_parse_from(["rbgp", "doctor", "--pre-upgrade"]).is_err(),
            "--pre-upgrade names the config the upgraded daemon will boot"
        );
    }

    #[test]
    fn test_parse_neighbor_refresh_in() {
        let verb = "refresh-in";
        let cli =
            Cli::try_parse_from(["rbgp", "neighbor", "192.0.2.1", verb, "-a", "ipv4_unicast"])
                .unwrap();
        assert!(matches!(
            cli.command,
            Command::Neighbor {
                address: Some(address),
                action: Some(NeighborAction::RefreshIn { family: Some(family) }),
                ..
            } if address == "192.0.2.1" && family == "ipv4_unicast"
        ));
    }

    #[test]
    fn test_parse_neighbor_replay_out_is_single_peer_without_family_flags() {
        let cli = Cli::try_parse_from(["rbgp", "neighbor", "fe80::2%eth1", "replay-out"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Neighbor {
                address: Some(address),
                action: Some(NeighborAction::ReplayOut),
                ..
            } if address == "fe80::2%eth1"
        ));
        for arguments in [
            vec!["rbgp", "neighbor", "192.0.2.1", "replay-out", "--all"],
            vec![
                "rbgp",
                "neighbor",
                "192.0.2.1",
                "replay-out",
                "--family",
                "ipv4_unicast",
            ],
            vec!["rbgp", "neighbor", "192.0.2.1", "replay-out", "192.0.2.2"],
        ] {
            assert!(Cli::try_parse_from(arguments).is_err());
        }
    }

    #[test]
    fn test_parse_neighbor_reset() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "neighbor",
            "10.0.0.2",
            "reset",
            "--reason",
            "maintenance",
        ])
        .unwrap();
        match cli.command {
            Command::Neighbor {
                address: Some(address),
                action: Some(NeighborAction::Reset { reason }),
                ..
            } => {
                assert_eq!(address, "10.0.0.2");
                assert_eq!(reason.as_deref(), Some("maintenance"));
            }
            _ => panic!("expected neighbor reset"),
        }

        let cli = Cli::try_parse_from(["rbgp", "neighbor", "10.0.0.2", "reset"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Neighbor {
                action: Some(NeighborAction::Reset { reason: None }),
                ..
            }
        ));
    }

    #[test]
    fn test_parse_neighbor_list() {
        let cli = Cli::try_parse_from(["rbgp", "neighbor"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Neighbor {
                address: None,
                action: None,
                vrf: None,
                wide: false,
                compare: None,
                state: None,
                peer_group: None,
            }
        ));
    }

    #[test]
    fn test_parse_neighbor_address_preserves_scoped_inputs() {
        for address in [
            "192.0.2.1",
            "2001:DB8::1",
            "fe80::1",
            "fe80::1%eth0",
            "fe80::1%7",
        ] {
            for noun in ["neighbor", "summary"] {
                let cli = Cli::try_parse_from(["rbgp", noun, address, "reset"]).unwrap();
                let Command::Neighbor {
                    address: Some(parsed),
                    action: Some(NeighborAction::Reset { .. }),
                    ..
                } = cli.command
                else {
                    panic!("expected neighbor reset");
                };
                assert_eq!(parsed, address);
            }
        }
    }

    #[test]
    fn neighbor_positional_takes_an_interface_name_but_not_a_command_word() {
        let cli = Cli::try_parse_from(["rbgp", "neighbor", "swp1", "delete"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Neighbor { address: Some(ref address), action: Some(NeighborAction::Delete), .. }
                if address == "swp1"
        ));
        for token in ["lst", "list", "fe80::1%"] {
            let Err(error) = Cli::try_parse_from(["rbgp", "neighbor", token]) else {
                panic!("`rbgp neighbor {token}` must be a usage error");
            };
            assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
            assert!(
                error.to_string().contains("rbgp neighbor swp1 delete"),
                "{error}"
            );
        }
    }

    /// Every `rbgp neighbor` action name and alias is reserved, so a typo of
    /// one is a usage error rather than an interface lookup.
    #[test]
    fn neighbor_reserved_words_cover_every_action() {
        use clap::CommandFactory as _;
        let command = Cli::command();
        let neighbor = command.find_subcommand("neighbor").unwrap();
        for action in neighbor.get_subcommands() {
            for name in std::iter::once(action.get_name()).chain(action.get_all_aliases()) {
                assert!(
                    commands::neighbor::NEIGHBOR_RESERVED_WORDS.contains(&name),
                    "`{name}` is missing from NEIGHBOR_RESERVED_WORDS"
                );
            }
        }
    }

    /// Load-bearing request shape: an interface name selects the
    /// interface-only neighbor with an empty address, for every action.
    #[tokio::test]
    async fn neighbor_interface_name_actions_send_empty_address_and_interface() {
        let server = crate::test_support::spawn_mock_server(None).await;
        for action in ["delete", "reset", "disable", "enable"] {
            let cli = Cli::try_parse_from([
                "rbgp",
                "--addr",
                server.addr.as_str(),
                "neighbor",
                "swp1",
                action,
            ])
            .unwrap();
            run(cli, "rbgp").await.unwrap();
        }
        let state = &server.state;
        let delete = state.last_delete_neighbor.lock().await.clone().unwrap();
        assert_eq!(
            (delete.address.as_str(), delete.interface.as_str()),
            ("", "swp1")
        );
        let reset = state.last_reset_neighbor.lock().await.clone().unwrap();
        assert_eq!(
            (reset.address.as_str(), reset.interface.as_str()),
            ("", "swp1")
        );
        let disable = state.last_disable_neighbor.lock().await.clone().unwrap();
        assert_eq!(
            (disable.address.as_str(), disable.interface.as_str()),
            ("", "swp1")
        );
        let enable = state.last_enable_neighbor.lock().await.clone().unwrap();
        assert_eq!(
            (enable.address.as_str(), enable.interface.as_str()),
            ("", "swp1")
        );
    }

    #[test]
    fn test_parse_summary_alias() {
        let cli = Cli::try_parse_from(["rbgp", "summary"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Neighbor {
                address: None,
                action: None,
                vrf: None,
                wide: false,
                compare: None,
                state: None,
                peer_group: None,
            }
        ));
    }

    #[test]
    fn test_parse_neighbor_list_wide() {
        let cli = Cli::try_parse_from(["rbgp", "neighbor", "--wide"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Neighbor {
                address: None,
                action: None,
                vrf: None,
                wide: true,
                compare: None,
                state: None,
                peer_group: None,
            }
        ));
        // Display-only list flag: rejected on the per-neighbor detail view.
        assert!(Cli::try_parse_from(["rbgp", "neighbor", "10.0.0.1", "--wide"]).is_err());
    }

    /// `--vrf` before or after the action, and a refusal where a command has
    /// no form for a VRF.
    #[test]
    fn a_vrf_is_named_or_refused() {
        let parsed = |line: &str| Cli::try_parse_from(line.split(' ')).unwrap().command;
        for line in [
            "rbgp neighbor --vrf blue",
            "rbgp neighbor 192.0.2.2 --vrf blue",
            "rbgp neighbor 192.0.2.2 --vrf blue disable",
            "rbgp neighbor 192.0.2.2 reset --vrf blue",
            "rbgp rib --vrf blue",
            "rbgp rib --vrf blue --prefix 198.51.100.0/24 --explain",
            "rbgp rib lookup 198.51.100.1 --vrf blue",
            "rbgp rib received 192.0.2.2 --vrf blue",
            "rbgp rib --vrf blue advertised 192.0.2.2",
            "rbgp rib --vrf blue fib",
        ] {
            let command = parsed(line);
            assert!(
                matches!(
                    &command,
                    Command::Neighbor { vrf: Some(vrf), .. } | Command::Rib { vrf: Some(vrf), .. }
                        if vrf == "blue"
                ),
                "{line}"
            );
            validate_vrf_action(&command).unwrap();
            assert_eq!(requests_vrf(&command), line != "rbgp neighbor --vrf blue");
        }
        assert!(requests_vrf(&parsed(
            "rbgp gshut --neighbor 192.0.2.2 --vrf blue"
        )));
        assert!(!requests_vrf(&parsed("rbgp neighbor 192.0.2.2 disable")));
        for line in [
            "rbgp neighbor 192.0.2.2 --vrf blue delete",
            "rbgp neighbor 192.0.2.2 --vrf blue replay-out",
            "rbgp neighbor 192.0.2.2 --vrf blue --compare 192.0.2.3",
            "rbgp rib --vrf blue received 192.0.2.2 --rejected",
            "rbgp rib --vrf blue received 192.0.2.2 --pre-policy",
            "rbgp rib --vrf blue --prefix 198.51.100.0/24 --explain --rd 65000:1",
            "rbgp rib --vrf blue vpn",
        ] {
            assert!(validate_vrf_action(&parsed(line)).is_err(), "{line}");
        }
    }

    #[test]
    fn test_neighbor_help_mentions_wide() {
        use clap::CommandFactory as _;
        let mut cmd = Cli::command();
        let neighbor = cmd
            .find_subcommand_mut("neighbor")
            .expect("neighbor subcommand");
        let help = neighbor.render_long_help().to_string();
        assert!(help.contains("--wide"), "help was: {help}");
        assert!(help.contains("MsgRcvd"), "help was: {help}");
        // Load-bearing: removing the slow-peer column from the help while
        // retaining the older wide columns makes this assertion red.
        assert!(help.contains("Slow"), "help was: {help}");
        assert!(help.contains("unaffected by --wide"), "help was: {help}");
    }

    #[test]
    fn neighbor_add_help_spells_out_zero_semantics() {
        let mut command = cli_command(BINARY_NAME);
        let add = command
            .find_subcommand_mut("neighbor")
            .unwrap()
            .find_subcommand_mut("add")
            .unwrap();
        let short = add.render_help().to_string();
        let long = add.render_long_help().to_string();
        for help in [short, long] {
            let help = help.split_whitespace().collect::<Vec<_>>().join(" ");
            assert!(
                help.contains(
                    "Hold time in seconds (0 inherits the peer-group or default hold time; unlike TOML, does not disable the timer)"
                ),
                "help was: {help}"
            );
            assert!(
                help.contains(
                    "Max prefix limit (0 inherits the peer-group limit; unlike TOML, does not impose a zero bound)"
                ),
                "help was: {help}"
            );
            assert!(
                help.contains("send hold time in seconds (0 disables"),
                "help was: {help}"
            );
        }
    }

    #[test]
    fn test_parse_neighbor_show() {
        let cli = Cli::try_parse_from(["rbgp", "neighbor", "10.0.0.1"]).unwrap();
        if let Command::Neighbor {
            address,
            action,
            vrf: None,
            wide,
            compare,
            ..
        } = cli.command
        {
            assert_eq!(address.unwrap(), "10.0.0.1");
            assert!(action.is_none());
            assert!(!wide);
            assert!(compare.is_none());
        } else {
            panic!("expected Neighbor command");
        }
    }

    #[tokio::test]
    #[rustfmt::skip]
    async fn test_parse_neighbor_compare_and_reject_incompatible_modes() {
        let server = crate::test_support::spawn_mock_server(None).await;
        *server.state.neighbor_comparison.lock().await = Some(Default::default());
        let valid = Cli::try_parse_from(["rbgp", "--addr", server.addr.as_str(), "neighbor",
            "10.0.0.1", "--compare", "10.0.0.2"]).unwrap();
        run(valid, "rbgp").await.unwrap();
        assert_eq!(server.state.last_get_neighbor_state.lock().await.as_ref().unwrap().compare_address, "10.0.0.2");
        assert!(Cli::try_parse_from(["rbgp", "neighbor", "--compare", "10.0.0.2"]).is_err());
        assert!(Cli::try_parse_from(["rbgp", "neighbor", "10.0.0.1", "--compare", "10.0.0.2", "--wide"]).is_err());
        let action = Cli::try_parse_from(["rbgp", "--addr", "http://127.0.0.1:1", "neighbor",
            "10.0.0.1", "--compare", "10.0.0.2", "delete"]).unwrap();
        assert_eq!(run(action, "rbgp").await.unwrap_err().to_string(),
            "--compare cannot be combined with a neighbor action");
    }

    #[test]
    fn test_parse_neighbor_add() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "neighbor",
            "10.0.0.1",
            "add",
            "--remote-asn",
            "65001",
            "--role",
            "provider",
            "--strict-role",
            "--peer-group",
            "rs-members",
            "--max-prefix-restart-seconds",
            "30",
        ])
        .unwrap();
        if let Command::Neighbor {
            address: Some(addr),
            action:
                Some(NeighborAction::Add {
                    asn,
                    role,
                    strict_role,
                    peer_group,
                    max_prefix_restart_seconds,
                    ..
                }),
            ..
        } = cli.command
        {
            assert_eq!(addr, "10.0.0.1");
            assert_eq!(asn, commands::neighbor::RemoteAsnArg::Number(65001));
            assert_eq!(role.as_deref(), Some("provider"));
            assert!(strict_role);
            assert_eq!(peer_group.as_deref(), Some("rs-members"));
            assert_eq!(max_prefix_restart_seconds, Some(30));
        } else {
            panic!("expected Neighbor Add command");
        }

        assert!(
            Cli::try_parse_from([
                "rbgp",
                "neighbor",
                "10.0.0.1",
                "add",
                "--remote-asn",
                "65001",
                "--max-prefix-restart-seconds",
                "0",
            ])
            .is_err()
        );
    }

    #[test]
    fn test_neighbor_add_allows_inherited_prerequisites_and_explicit_disables() {
        // Load-bearing: restoring either client-side `requires` check rejects
        // an override whose prerequisite is inherited and makes this red.
        let inherited = Cli::try_parse_from([
            "rbgp",
            "neighbor",
            "10.0.0.1",
            "add",
            "--remote-asn",
            "65001",
            "--strict-role",
            "--per-client-best",
        ])
        .unwrap();
        let Command::Neighbor {
            action:
                Some(NeighborAction::Add {
                    role,
                    strict_role,
                    route_server_client,
                    per_client_best,
                    ..
                }),
            ..
        } = inherited.command
        else {
            panic!("expected Neighbor Add command");
        };
        assert!(role.is_none());
        assert!(strict_role);
        assert!(!route_server_client);
        assert!(per_client_best);

        // These cross-field combinations are intentional, not opposing pairs.
        Cli::try_parse_from([
            "rbgp",
            "neighbor",
            "10.0.0.2",
            "add",
            "--remote-asn",
            "65002",
            "--route-server-client",
            "--no-per-client-best",
            "--role",
            "rs",
            "--no-strict-role",
        ])
        .unwrap();
    }

    #[tokio::test]
    async fn test_neighbor_add_boolean_forms_reach_the_presence_wrapper() {
        // Load-bearing: dropping any positive/negative dispatch mapping leaves
        // its parsed flag at the protobuf default or outside the mask, making
        // that exact CLI-to-RPC row red.
        let server = spawn_mock_server(None).await;
        let cases = [
            ("--route-server-client", "route_server_client", true),
            ("--no-route-server-client", "route_server_client", false),
            ("--per-client-best", "per_client_best", true),
            ("--no-per-client-best", "per_client_best", false),
            ("--strict-role", "strict_role", true),
            ("--no-strict-role", "strict_role", false),
        ];
        for (flag, path, expected) in cases {
            let args = [
                "rbgp",
                "--addr",
                server.addr.as_str(),
                "neighbor",
                "10.0.0.1",
                "add",
                "--remote-asn",
                "65001",
                flag,
            ];
            run(Cli::try_parse_from(args).unwrap(), BINARY_NAME)
                .await
                .unwrap();
            let request = server.state.last_add_neighbor.lock().await.clone().unwrap();
            let intent = request.intent.unwrap();
            assert_eq!(intent.override_mask.unwrap().paths, [path], "{flag}");
            let config = intent.config.unwrap();
            let actual = match path {
                "route_server_client" => config.route_server_client,
                "per_client_best" => config.per_client_best,
                "strict_role" => config.strict_role,
                _ => unreachable!(),
            };
            assert_eq!(actual, expected, "{flag}");
        }
        assert_eq!(
            server
                .state
                .add_neighbor_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            cases.len()
        );
    }

    #[test]
    fn test_neighbor_add_rejects_opposing_and_forbidden_flags() {
        // Load-bearing: removing any conflict admits one contradictory intent.
        let cases: &[&[&str]] = &[
            &["--route-server-client", "--no-route-server-client"],
            &["--per-client-best", "--no-per-client-best"],
            &["--strict-role", "--no-strict-role"],
            &["--per-client-best", "--no-route-server-client"],
            &["--no-add-path", "--add-path-receive"],
            &["--no-add-path", "--add-path-send"],
            &["--no-add-path", "--add-path-send-max", "0"],
            &["--no-add-path", "--paths-limit-receive-max", "0"],
        ];
        for conflicting in cases {
            let mut args = vec![
                "rbgp",
                "neighbor",
                "10.0.0.1",
                "add",
                "--remote-asn",
                "65001",
            ];
            args.extend_from_slice(conflicting);
            let error = match Cli::try_parse_from(args) {
                Ok(_) => panic!("conflicting flags parsed: {conflicting:?}"),
                Err(error) => error,
            };
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "conflict was not enforced for {conflicting:?}"
            );
        }
    }

    #[tokio::test]
    async fn test_neighbor_add_every_add_path_form_emits_atomic_intent() {
        // Load-bearing: failing to lift any individual occurrence into an
        // Add-Path block, or treating --no-add-path as omission, makes its
        // complete quartet/value assertion red.
        let server = spawn_mock_server(None).await;
        type AddPathCase<'a> = (&'a [&'a str], (bool, bool, u32, u32));
        let cases: &[AddPathCase<'_>] = &[
            (&["--add-path-receive"], (true, false, 0, 0)),
            (&["--add-path-send"], (false, true, 0, 0)),
            (&["--add-path-send-max", "0"], (false, false, 0, 0)),
            (&["--paths-limit-receive-max", "0"], (false, false, 0, 0)),
            (&["--no-add-path"], (false, false, 0, 0)),
        ];
        for (flags, expected) in cases {
            let mut args = vec![
                "rbgp",
                "--addr",
                server.addr.as_str(),
                "neighbor",
                "10.0.0.1",
                "add",
                "--remote-asn",
                "65001",
            ];
            args.extend_from_slice(flags);
            run(Cli::try_parse_from(args).unwrap(), BINARY_NAME)
                .await
                .unwrap();
            let request = server.state.last_add_neighbor.lock().await.clone().unwrap();
            let intent = request.intent.unwrap();
            assert_eq!(
                intent.override_mask.unwrap().paths,
                [
                    "add_path_receive",
                    "add_path_send",
                    "add_path_send_max",
                    "paths_limit_receive_max"
                ],
                "wrong mask for {flags:?}"
            );
            let config = intent.config.unwrap();
            assert_eq!(
                (
                    config.add_path_receive,
                    config.add_path_send,
                    config.add_path_send_max,
                    config.paths_limit_receive_max,
                ),
                *expected,
                "wrong Add-Path tuple for {flags:?}"
            );
        }
        assert_eq!(
            server
                .state
                .add_neighbor_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            cases.len()
        );
    }

    #[test]
    fn test_neighbor_add_role_strict_role_without_family_flags() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "neighbor",
            "10.0.0.1",
            "add",
            "--remote-asn",
            "65001",
            "--role",
            "provider",
            "--strict-role",
        ])
        .unwrap();
        let Command::Neighbor {
            action: Some(NeighborAction::Add {
                role, strict_role, ..
            }),
            ..
        } = cli.command
        else {
            panic!("expected Neighbor Add command");
        };
        assert_eq!(role.as_deref(), Some("provider"));
        assert!(strict_role);
    }

    #[test]
    fn test_neighbor_add_required_ipv4_without_families() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "neighbor",
            "10.0.0.1",
            "add",
            "--remote-asn",
            "65001",
            "--required-families",
            "ipv4_unicast",
        ])
        .unwrap();
        let Command::Neighbor {
            action:
                Some(NeighborAction::Add {
                    families,
                    required_families,
                    ..
                }),
            ..
        } = cli.command
        else {
            panic!("expected Neighbor Add command");
        };
        assert!(families.is_empty());
        assert_eq!(required_families, ["ipv4_unicast"]);
    }

    #[test]
    fn test_parse_route_server_documented_neighbor_add() {
        let readme = include_str!("../../../examples/route-server/README.md");
        let documented = documented_continued_command(
            readme,
            "rbgp neighbor 198.51.100.4 add --remote-asn 64503",
        );
        let cli = Cli::try_parse_from(documented.split_whitespace()).unwrap();
        let Command::Neighbor {
            address: Some(address),
            action:
                Some(NeighborAction::Add {
                    asn,
                    families,
                    max_prefixes,
                    max_prefix_restart_seconds,
                    per_client_best,
                    role,
                    route_server_client,
                    ..
                }),
            ..
        } = cli.command
        else {
            panic!("expected Neighbor Add command");
        };
        assert_eq!(address, "198.51.100.4");
        assert_eq!(asn, commands::neighbor::RemoteAsnArg::Number(64503));
        assert_eq!(families, ["ipv4_unicast", "ipv6_unicast"]);
        assert_eq!(max_prefixes, Some(50_000));
        assert_eq!(max_prefix_restart_seconds, Some(30));
        assert!(route_server_client);
        assert!(per_client_best);
        assert_eq!(role.as_deref(), Some("route_server"));
    }

    fn documented_continued_command(document: &str, marker: &str) -> String {
        assert_eq!(
            document.matches(marker).count(),
            1,
            "documented command marker must occur exactly once: {marker}"
        );
        let start = document.find(marker).unwrap();
        let mut command = String::new();
        for line in document[start..].lines() {
            let line = line.trim();
            let (fragment, continued) = line
                .strip_suffix('\\')
                .map_or((line, false), |fragment| (fragment.trim_end(), true));
            if !command.is_empty() {
                command.push(' ');
            }
            command.push_str(fragment);
            if !continued {
                return command;
            }
        }
        panic!("documented command never terminated: {marker}");
    }

    #[test]
    fn test_parse_rr_pair_day2_documented_neighbor_add() {
        // Load-bearing: this documented inheritance command must keep parsing
        // without materializing any route-reflector settings in the CLI.
        let runbook = include_str!("../../../docs/cookbook/rr-pair-day2.md");
        let documented =
            documented_continued_command(runbook, "rbgp neighbor 10.0.0.42 add --remote-asn 65000");
        let cli = Cli::try_parse_from(documented.split_whitespace()).unwrap();
        let Command::Neighbor {
            address: Some(address),
            action:
                Some(NeighborAction::Add {
                    asn,
                    description,
                    peer_group,
                    families,
                    ..
                }),
            ..
        } = cli.command
        else {
            panic!("expected Neighbor Add command");
        };
        assert_eq!(address, "10.0.0.42");
        assert_eq!(asn, commands::neighbor::RemoteAsnArg::Number(65000));
        assert_eq!(description.as_deref(), Some("new-client"));
        assert_eq!(peer_group.as_deref(), Some("rr-clients"));
        assert!(families.is_empty());
    }

    #[test]
    fn test_parse_use_cases_route_server_documented_neighbor_add() {
        let use_cases = include_str!("../../../docs/explanation/use-cases.md");
        let documented = documented_continued_command(
            use_cases,
            "rbgp neighbor 198.51.100.10 add --remote-asn 64510",
        );
        let cli = Cli::try_parse_from(documented.split_whitespace()).unwrap();
        let Command::Neighbor {
            address: Some(address),
            action:
                Some(NeighborAction::Add {
                    asn,
                    description,
                    families,
                    max_prefixes,
                    peer_group,
                    max_prefix_restart_seconds,
                    per_client_best,
                    role,
                    route_server_client,
                    ..
                }),
            ..
        } = cli.command
        else {
            panic!("expected Neighbor Add command");
        };
        assert_eq!(address, "198.51.100.10");
        assert_eq!(asn, commands::neighbor::RemoteAsnArg::Number(64510));
        assert_eq!(description.as_deref(), Some("new-member"));
        assert_eq!(families, ["ipv4_unicast", "ipv6_unicast"]);
        assert_eq!(max_prefixes, Some(10_000));
        assert!(peer_group.is_none());
        assert_eq!(max_prefix_restart_seconds, Some(30));
        assert!(route_server_client);
        assert!(per_client_best);
        assert_eq!(role.as_deref(), Some("rs"));
    }

    #[test]
    fn test_parse_cookbook_route_server_documented_neighbor_add() {
        let cookbook = include_str!("../../../docs/cookbook/route-server.md");
        let documented = documented_continued_command(
            cookbook,
            "rbgp neighbor 198.51.100.4 add --remote-asn 64503",
        );
        let cli = Cli::try_parse_from(documented.split_whitespace()).unwrap();
        let Command::Neighbor {
            address: Some(address),
            action:
                Some(NeighborAction::Add {
                    asn,
                    description,
                    families,
                    max_prefixes,
                    peer_group,
                    max_prefix_restart_seconds,
                    per_client_best,
                    role,
                    route_server_client,
                    ..
                }),
            ..
        } = cli.command
        else {
            panic!("expected Neighbor Add command");
        };
        assert_eq!(address, "198.51.100.4");
        assert_eq!(asn, commands::neighbor::RemoteAsnArg::Number(64503));
        assert!(description.is_none());
        assert_eq!(families, ["ipv4_unicast", "ipv6_unicast"]);
        assert_eq!(max_prefixes, Some(50_000));
        assert!(peer_group.is_none());
        assert_eq!(max_prefix_restart_seconds, Some(30));
        assert!(route_server_client);
        assert!(per_client_best);
        assert_eq!(role.as_deref(), Some("route_server"));
    }

    #[test]
    fn test_parse_rib_best() {
        let cli = Cli::try_parse_from(["rbgp", "rib"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Rib {
                action: None,
                family: None,
                ..
            }
        ));
    }

    #[test]
    fn rib_lookup_parses_v4_v6_host_and_cidr_targets() {
        for target in [
            "203.0.113.99",
            "203.0.113.64/26",
            "2001:db8::7",
            "2001:db8:abcd::/48",
        ] {
            let cli = Cli::try_parse_from(["rbgp", "rib", "lookup", target]).unwrap();
            assert!(matches!(
                cli.command,
                Command::Rib {
                    action: Some(RibAction::Lookup { target: parsed }),
                    ..
                } if parsed == target
            ));
        }
    }

    #[test]
    fn rib_lookup_rejects_malformed_target_during_argument_parsing() {
        let error = match Cli::try_parse_from(["rbgp", "rib", "lookup", "not-an-ip"]) {
            Ok(_) => panic!("malformed lookup target parsed"),
            Err(error) => error,
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
        assert!(
            error
                .to_string()
                .contains("invalid IP address in prefix: not-an-ip")
        );
    }

    #[tokio::test]
    async fn rib_lookup_rejects_inherited_listing_and_explain_options() {
        let server = spawn_mock_server(None).await;
        let cases: &[&[&str]] = &[
            &["--family", "ipv4_unicast"],
            &["--prefix", "203.0.113.0/24"],
            &["--prefix", "203.0.113.0/24", "--longer"],
            &["--prefix", "203.0.113.0/24", "--explain"],
            &[
                "--prefix",
                "203.0.113.0/24",
                "--explain",
                "--explain-peer",
                "192.0.2.1",
            ],
            &["--count"],
            &["--age"],
            &["--origin-asn", "64496"],
            &["--community", "64496:100"],
            &["--large-community", "64496:1:100"],
            &["--rpki-state", "valid"],
            &["--aspa-state", "valid"],
            &["--as-path-contains", "64496"],
            &["--limit", "1"],
        ];

        for inherited in cases {
            let mut args = vec![
                "rbgp".to_string(),
                "--addr".to_string(),
                server.addr.clone(),
                "rib".to_string(),
            ];
            args.extend(inherited.iter().map(|arg| (*arg).to_string()));
            args.extend(["lookup".to_string(), "203.0.113.99".to_string()]);
            let error = run(Cli::try_parse_from(args).unwrap(), BINARY_NAME)
                .await
                .unwrap_err();
            assert!(
                error.to_string().contains("only valid")
                    || error.to_string().contains("cannot be combined")
                    || error.to_string().contains("does not support"),
                "unexpected rejection for {inherited:?}: {error}"
            );
        }

        assert_eq!(
            server
                .state
                .lookup_best_path_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0,
            "invalid inherited options must not reach LookupBestPath"
        );
    }

    #[test]
    fn empty_rib_selectors_do_not_change_the_view() {
        for args in [
            &["received", "", "--count"][..],
            &["received", "", "--json-lines"],
            &[
                "--prefix",
                "192.0.2.0/24",
                "--explain",
                "--explain-peer",
                "",
            ],
            &[
                "advertised",
                "192.0.2.1",
                "--prefix",
                "192.0.2.0/24",
                "--explain",
                "--rd",
                "",
            ],
        ] {
            let command = ["rbgp", "rib"].into_iter().chain(args.iter().copied());
            assert!(Cli::try_parse_from(command).is_err(), "{args:?}");
        }
    }

    #[test]
    fn test_parse_rib_received() {
        let cli = Cli::try_parse_from(["rbgp", "rib", "received", "10.0.0.1"]).unwrap();
        if let Command::Rib {
            action: Some(RibAction::Received { address, .. }),
            ..
        } = cli.command
        {
            assert_eq!(address, "10.0.0.1");
        } else {
            panic!("expected Rib Received command");
        }
    }

    #[test]
    fn rib_received_and_advertised_expose_natural_scoped_filters() {
        let received = Cli::try_parse_from([
            "rbgp",
            "rib",
            "received",
            "23.111.167.227",
            "--prefix",
            "1.1.1.0/24",
            "--longer",
            "--origin-asn",
            "13335",
            "--community",
            "13335:100,13335:200",
            "--large-community",
            "13335:1:100",
            "--rpki-state",
            "invalid",
            "--aspa-state",
            "unknown",
            "--as-path-contains",
            "64500",
            "--limit",
            "50",
        ])
        .unwrap();
        let Command::Rib {
            action:
                Some(RibAction::Received {
                    address,
                    limit,
                    filters,
                    ..
                }),
            ..
        } = received.command
        else {
            panic!("expected received route view");
        };
        assert_eq!(address, "23.111.167.227");
        assert_eq!(filters.prefix.as_deref(), Some("1.1.1.0/24"));
        assert!(filters.longer);
        assert_eq!(filters.origin_asn, Some(13335));
        assert_eq!(filters.community, ["13335:100", "13335:200"]);
        assert_eq!(filters.large_community, ["13335:1:100"]);
        assert_eq!(filters.rpki_state, Some(RouteRpkiState::Invalid));
        assert_eq!(filters.aspa_state, Some(RouteAspaState::Unknown));
        assert_eq!(filters.as_path_contains, Some(64500));
        assert_eq!(limit, Some(50));

        let advertised = Cli::try_parse_from([
            "rbgp",
            "rib",
            "advertised",
            "192.0.2.1",
            "--prefix",
            "203.0.113.0/24",
            "--limit",
            "25",
        ])
        .unwrap();
        let Command::Rib {
            action: Some(RibAction::Advertised { limit, filters, .. }),
            ..
        } = advertised.command
        else {
            panic!("expected advertised route view");
        };
        assert_eq!(filters.prefix.as_deref(), Some("203.0.113.0/24"));
        assert_eq!(limit, Some(25));

        let compatible_parent_form = Cli::try_parse_from([
            "rbgp",
            "rib",
            "--prefix",
            "198.51.100.0/24",
            "received",
            "192.0.2.1",
        ])
        .unwrap();
        assert!(matches!(
            compatible_parent_form.command,
            Command::Rib {
                prefix: Some(prefix),
                action: Some(RibAction::Received { .. }),
                ..
            } if prefix == "198.51.100.0/24"
        ));

        let compatible_mixed_form = Cli::try_parse_from([
            "rbgp",
            "rib",
            "--prefix",
            "198.51.100.0/24",
            "received",
            "192.0.2.1",
            "--longer",
        ])
        .unwrap();
        validate_rib_route_view_action(&compatible_mixed_form.command).unwrap();
    }

    #[test]
    fn rib_route_view_help_lists_operator_filters_and_limit() {
        let mut command = Cli::command();
        let rib = command.find_subcommand_mut("rib").unwrap();
        for view in ["received", "advertised"] {
            let help = rib
                .find_subcommand_mut(view)
                .unwrap()
                .render_long_help()
                .to_string();
            for flag in [
                "--prefix",
                "--longer",
                "--origin-asn",
                "--community",
                "--large-community",
                "--rpki-state",
                "--aspa-state",
                "--as-path-contains",
                "--limit",
            ] {
                assert!(help.contains(flag), "{view} help omitted {flag}");
            }
        }
    }

    #[test]
    fn route_view_filters_merge_parent_compatibility_with_natural_flags() {
        let parent = commands::rib::RouteFilterOpts {
            vrf: None,
            prefix: Some("203.0.113.0/24".to_string()),
            longer: false,
            origin_asn: None,
            community: vec![(64496_u32 << 16) | 100],
            large_community: vec![],
            rpki_state: Some(RouteRpkiState::Invalid),
            aspa_state: None,
            as_path_contains: None,
            limit: None,
            page_token: None,
        };
        let view = RouteViewArgs {
            longer: true,
            origin_asn: Some(64496),
            community: vec!["64496:200".to_string()],
            large_community: vec!["64496:1:100".to_string()],
            aspa_state: Some(RouteAspaState::Valid),
            as_path_contains: Some(64500),
            ..Default::default()
        };
        let merged = merge_route_view_filters(parent, view, Some(100)).unwrap();
        assert_eq!(merged.prefix.as_deref(), Some("203.0.113.0/24"));
        assert!(merged.longer);
        assert_eq!(merged.origin_asn, Some(64496));
        assert_eq!(
            merged.community,
            [(64496_u32 << 16) | 100, (64496_u32 << 16) | 200]
        );
        assert_eq!(merged.large_community, ["64496:1:100"]);
        assert_eq!(merged.rpki_state, Some(RouteRpkiState::Invalid));
        assert_eq!(merged.aspa_state, Some(RouteAspaState::Valid));
        assert_eq!(merged.as_path_contains, Some(64500));
        assert_eq!(merged.limit, Some(100));
    }

    #[test]
    fn rib_validation_and_path_filters_reject_bad_vocabulary() {
        for (flag, value) in [
            ("--rpki-state", "unknown"),
            ("--aspa-state", "not_found"),
            ("--as-path-contains", "0"),
            ("--as-path-contains", "064496"),
            ("--as-path-contains", "AS64496"),
        ] {
            assert!(
                Cli::try_parse_from(["rbgp", "rib", "received", "192.0.2.1", flag, value,])
                    .is_err(),
                "invalid {flag} value unexpectedly parsed: {value}"
            );
        }
    }

    #[test]
    fn rib_route_limit_is_one_server_page() {
        for value in ["0", "1001", "not-a-number"] {
            assert!(
                Cli::try_parse_from(["rbgp", "rib", "received", "192.0.2.1", "--limit", value,])
                    .is_err(),
                "invalid route limit unexpectedly parsed: {value}"
            );
        }
        Cli::try_parse_from(["rbgp", "rib", "received", "192.0.2.1", "--limit", "1000"]).unwrap();
    }

    #[test]
    fn rib_route_view_cross_scope_conflicts_are_explicit() {
        let local_conflict = match Cli::try_parse_from([
            "rbgp",
            "rib",
            "advertised",
            "192.0.2.1",
            "--prefix",
            "203.0.113.0/24",
            "--explain",
            "--limit",
            "10",
        ]) {
            Ok(_) => panic!("view-local --explain and --limit unexpectedly parsed"),
            Err(error) => error,
        };
        assert_eq!(
            local_conflict.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "view-local --explain and --limit must conflict in Clap and generated completions"
        );

        for (args, expected) in [
            (
                "rbgp rib --family ipv4_unicast received 192.0.2.1 --family ipv6_unicast",
                "--family may be specified either before or after the route view, not both",
            ),
            (
                "rbgp rib --prefix 203.0.113.0/24 received 192.0.2.1 --prefix 198.51.100.0/24",
                "--prefix may be specified either before or after the route view, not both",
            ),
            (
                "rbgp rib --count received 192.0.2.1 --limit 10",
                "--count cannot be combined with --limit",
            ),
            (
                "rbgp rib received 192.0.2.1 --longer",
                "--longer requires --prefix",
            ),
            (
                "rbgp rib --limit 10 advertised 192.0.2.1 --count",
                "--count cannot be combined with --limit",
            ),
            (
                "rbgp rib --limit 10 advertised 192.0.2.1 --explain --prefix 203.0.113.0/24",
                "--explain cannot be combined with --limit",
            ),
            (
                "rbgp rib received 192.0.2.1 --rejected --prefix 203.0.113.0/24",
                "--rejected does not support accepted-route family, prefix, path-attribute, or limit filters",
            ),
            (
                "rbgp rib received 192.0.2.1 --pre-policy --prefix 203.0.113.0/24",
                "--pre-policy supports only --family and --limit",
            ),
            (
                "rbgp rib --origin-asn 64496 received 192.0.2.1 --pre-policy",
                "--pre-policy supports only --family and --limit",
            ),
            (
                "rbgp rib --limit 10 blackholes",
                "--limit is only valid for best, received, or advertised routes",
            ),
        ] {
            let cli = Cli::try_parse_from(args.split_whitespace()).unwrap();
            assert_eq!(
                validate_rib_route_view_action(&cli.command)
                    .unwrap_err()
                    .to_string(),
                expected,
                "unexpected validation result for {args}"
            );
        }

        for args in [
            "rbgp rib --prefix 203.0.113.0/24 received 192.0.2.1",
            "rbgp rib --prefix 203.0.113.0/24 received 192.0.2.1 --longer",
            "rbgp rib --prefix 203.0.113.0/24 advertised 192.0.2.1 --longer",
            "rbgp rib received 192.0.2.1 --prefix 203.0.113.0/24 --limit 10",
            "rbgp rib advertised 192.0.2.1 --origin-asn 64496 --limit 10",
        ] {
            let cli = Cli::try_parse_from(args.split_whitespace()).unwrap();
            validate_rib_route_view_action(&cli.command)
                .unwrap_or_else(|error| panic!("valid route view rejected for {args}: {error}"));
        }
    }

    #[tokio::test]
    async fn rib_route_view_conflicts_fail_before_transport() {
        for (args, expected) in [
            (
                "rib --count received 192.0.2.1 --limit 10",
                "--count cannot be combined with --limit",
            ),
            (
                "rib received 192.0.2.1 --longer",
                "--longer requires --prefix",
            ),
            (
                "rib received 192.0.2.1 --rejected --prefix 203.0.113.0/24",
                "--rejected does not support accepted-route family, prefix, path-attribute, or limit filters",
            ),
            (
                "rib --limit 10 blackholes",
                "--limit is only valid for best, received, or advertised routes",
            ),
        ] {
            let command = format!("rbgp --addr http://127.0.0.1:1 {args}");
            let cli = Cli::try_parse_from(command.split_whitespace()).unwrap();
            assert_eq!(
                run(cli, BINARY_NAME).await.unwrap_err().to_string(),
                expected,
                "{args} reached transport instead of preflight validation"
            );
        }
    }

    #[test]
    fn test_parse_rib_received_rejected() {
        let cli =
            Cli::try_parse_from(["rbgp", "rib", "received", "10.0.0.1", "--rejected"]).unwrap();
        if let Command::Rib {
            action: Some(RibAction::Received {
                address, rejected, ..
            }),
            ..
        } = cli.command
        {
            assert_eq!(address, "10.0.0.1");
            assert!(rejected);
        } else {
            panic!("expected Rib Received command");
        }
    }

    /// Load-bearing parser proof: removing either local flag, making
    /// `--count` global, or dropping a conflict makes one of these accepted
    /// shapes or rejection assertions red.
    #[test]
    fn rib_count_has_natural_view_scoped_placement_and_conflicts() {
        let best = Cli::try_parse_from(["rbgp", "rib", "--count"]).unwrap();
        assert!(matches!(
            best.command,
            Command::Rib {
                action: None,
                count: true,
                ..
            }
        ));

        for args in [
            vec!["rbgp", "rib", "--count", "received", "192.0.2.1"],
            vec!["rbgp", "rib", "received", "192.0.2.1", "--count"],
            vec!["rbgp", "rib", "--count", "advertised", "192.0.2.2"],
            vec!["rbgp", "rib", "advertised", "192.0.2.2", "--count"],
        ] {
            Cli::try_parse_from(args).expect("both natural count placements parse");
        }
        assert!(route_count_requested(true, false));
        assert!(route_count_requested(false, true));
        assert!(!route_count_requested(false, false));

        assert!(
            Cli::try_parse_from([
                "rbgp",
                "rib",
                "--prefix",
                "203.0.113.0/24",
                "--count",
                "--explain",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "rbgp",
                "rib",
                "received",
                "192.0.2.1",
                "--count",
                "--rejected",
            ])
            .is_err()
        );
        assert!(
            Cli::try_parse_from([
                "rbgp",
                "rib",
                "advertised",
                "192.0.2.2",
                "--count",
                "--explain",
            ])
            .is_err()
        );

        let parent_received = Cli::try_parse_from([
            "rbgp",
            "rib",
            "--count",
            "received",
            "192.0.2.1",
            "--rejected",
        ])
        .unwrap();
        assert_eq!(
            validate_rib_count_action(&parent_received.command)
                .unwrap_err()
                .to_string(),
            "--count cannot be combined with --rejected"
        );
        let parent_advertised = Cli::try_parse_from([
            "rbgp",
            "rib",
            "--prefix",
            "203.0.113.0/24",
            "--count",
            "advertised",
            "192.0.2.2",
            "--explain",
        ])
        .unwrap();
        assert_eq!(
            validate_rib_count_action(&parent_advertised.command)
                .unwrap_err()
                .to_string(),
            "--count cannot be combined with --explain"
        );
    }

    /// Load-bearing scope proof: making the local flag global lets unsupported
    /// local placements parse, while deleting a parent action guard makes its
    /// validator assertion succeed unexpectedly.
    #[test]
    fn rib_count_is_rejected_by_unrelated_subcommands() {
        for subcommand in ["blackholes", "fib", "bgpls", "vpn", "labeled", "rtc"] {
            assert!(
                Cli::try_parse_from(["rbgp", "rib", subcommand, "--count"]).is_err(),
                "rib {subcommand} unexpectedly accepted --count"
            );
            let parent_form = Cli::try_parse_from(["rbgp", "rib", "--count", subcommand]).unwrap();
            assert_eq!(
                validate_rib_count_action(&parent_form.command)
                    .unwrap_err()
                    .to_string(),
                "--count is only valid for best, received, or advertised routes"
            );
        }
    }

    /// Load-bearing preflight proof: bypassing the validator reaches the
    /// deliberately unreachable transport instead of returning this argument
    /// error for each unsupported RIB action class.
    #[tokio::test]
    async fn rib_parent_count_rejects_unrelated_actions_before_transport() {
        for subcommand in ["blackholes", "fib", "bgpls", "vpn", "labeled", "rtc"] {
            let cli = Cli::try_parse_from([
                "rbgp",
                "--addr",
                "http://127.0.0.1:1",
                "rib",
                "--count",
                subcommand,
            ])
            .unwrap();
            assert_eq!(
                run(cli, BINARY_NAME).await.unwrap_err().to_string(),
                "--count is only valid for best, received, or advertised routes",
                "rib {subcommand} did not fail before transport"
            );
        }
    }

    /// Load-bearing fail-closed proof: removing the pre-connect count
    /// validator makes these commands reach AddPath/DeletePath and increments
    /// the corresponding mutation counter.
    #[tokio::test]
    async fn rib_parent_count_never_reaches_route_mutation_rpcs() {
        let server = spawn_mock_server(None).await;
        let add = Cli::try_parse_from([
            "rbgp",
            "--addr",
            &server.addr,
            "rib",
            "--count",
            "add",
            "203.0.113.0/24",
            "--next-hop",
            "192.0.2.1",
        ])
        .unwrap();
        assert_eq!(
            run(add, BINARY_NAME).await.unwrap_err().to_string(),
            "--count is only valid for best, received, or advertised routes"
        );
        let delete = Cli::try_parse_from([
            "rbgp",
            "--addr",
            &server.addr,
            "rib",
            "--count",
            "delete",
            "203.0.113.0/24",
        ])
        .unwrap();
        assert_eq!(
            run(delete, BINARY_NAME).await.unwrap_err().to_string(),
            "--count is only valid for best, received, or advertised routes"
        );
        assert_eq!(
            server
                .state
                .add_path_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert_eq!(
            server
                .state
                .delete_path_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
    }

    /// Load-bearing parent-conflict proof: bypassing the pre-connect
    /// validator makes rejected-route or export-explain RPC evidence appear.
    #[tokio::test]
    async fn rib_parent_count_conflicts_before_rejected_or_explain_rpcs() {
        let server = spawn_mock_server(None).await;
        let received = Cli::try_parse_from([
            "rbgp",
            "--addr",
            &server.addr,
            "rib",
            "--count",
            "received",
            "192.0.2.1",
            "--rejected",
        ])
        .unwrap();
        assert_eq!(
            run(received, BINARY_NAME).await.unwrap_err().to_string(),
            "--count cannot be combined with --rejected"
        );
        let advertised = Cli::try_parse_from([
            "rbgp",
            "--addr",
            &server.addr,
            "rib",
            "--prefix",
            "203.0.113.0/24",
            "--count",
            "advertised",
            "192.0.2.2",
            "--explain",
        ])
        .unwrap();
        assert_eq!(
            run(advertised, BINARY_NAME).await.unwrap_err().to_string(),
            "--count cannot be combined with --explain"
        );
        assert_eq!(
            server
                .state
                .list_rejected_route_calls
                .load(std::sync::atomic::Ordering::SeqCst),
            0
        );
        assert!(server.state.last_explain_advertised.lock().await.is_none());
    }

    /// Load-bearing placement/conflict proof: removing either local age flag,
    /// making it global, dropping the parent/local OR, or removing a direct
    /// Clap conflict makes an exact parse or helper assertion red.
    #[test]
    fn rib_age_has_natural_view_scoped_placement_and_direct_conflicts() {
        let best = Cli::try_parse_from(["rbgp", "rib", "--age"]).unwrap();
        assert!(matches!(
            best.command,
            Command::Rib {
                action: None,
                age: true,
                ..
            }
        ));

        for args in [
            "rbgp rib --age received 192.0.2.1",
            "rbgp rib received 192.0.2.1 --age",
            "rbgp rib --age advertised 192.0.2.2",
            "rbgp rib advertised 192.0.2.2 --age",
        ] {
            Cli::try_parse_from(args.split_whitespace())
                .expect("both natural age placements parse");
        }
        assert!(route_age_requested(true, false));
        assert!(route_age_requested(false, true));
        assert!(!route_age_requested(false, false));

        for args in [
            "rbgp rib --age --count",
            "rbgp rib --prefix 203.0.113.0/24 --age --explain",
            "rbgp rib received 192.0.2.1 --age --count",
            "rbgp rib received 192.0.2.1 --age --rejected",
            "rbgp rib received 192.0.2.1 --age --pre-policy",
            "rbgp rib received 192.0.2.1 --count --pre-policy",
            "rbgp rib received 192.0.2.1 --rejected --pre-policy",
            "rbgp rib advertised 192.0.2.2 --age --explain",
        ] {
            assert!(
                Cli::try_parse_from(args.split_whitespace()).is_err(),
                "conflicting age shape unexpectedly parsed"
            );
        }
    }

    /// Load-bearing cross-scope proof: removing the pre-connect validator or
    /// failing to combine parent and local flags makes one exact diagnostic
    /// disappear.
    #[test]
    fn rib_age_rejects_cross_scope_count_rejected_and_explain() {
        for (args, expected) in [
            (
                "rbgp rib --age received 192.0.2.1 --count",
                "--age cannot be combined with --count",
            ),
            (
                "rbgp rib --count advertised 192.0.2.2 --age",
                "--age cannot be combined with --count",
            ),
            (
                "rbgp rib --age received 192.0.2.1 --rejected",
                "--age cannot be combined with --rejected",
            ),
            (
                "rbgp rib --age received 192.0.2.1 --pre-policy",
                "--age cannot be combined with --pre-policy",
            ),
            (
                "rbgp rib --prefix 203.0.113.0/24 --age advertised 192.0.2.2 --explain",
                "--age cannot be combined with --explain",
            ),
            (
                "rbgp rib --prefix 203.0.113.0/24 --explain received 192.0.2.1 --age",
                "--age cannot be combined with --explain",
            ),
            (
                "rbgp rib --prefix 203.0.113.0/24 --explain advertised 192.0.2.2 --age",
                "--age cannot be combined with --explain",
            ),
        ] {
            let cli = Cli::try_parse_from(args.split_whitespace()).unwrap();
            assert_eq!(
                validate_rib_age_action(&cli.command)
                    .unwrap_err()
                    .to_string(),
                expected
            );
        }
    }

    /// Load-bearing scope proof: making local age global lets unsupported
    /// placements parse, while removing the parent action guard makes an
    /// unsupported command validate.
    #[test]
    fn rib_age_is_rejected_by_unrelated_subcommands() {
        for subcommand in ["blackholes", "fib", "bgpls", "vpn", "labeled", "rtc"] {
            assert!(
                Cli::try_parse_from(["rbgp", "rib", subcommand, "--age"]).is_err(),
                "rib {subcommand} unexpectedly accepted --age"
            );
            let parent_form = Cli::try_parse_from(["rbgp", "rib", "--age", subcommand]).unwrap();
            assert_eq!(
                validate_rib_age_action(&parent_form.command)
                    .unwrap_err()
                    .to_string(),
                "--age is only valid for best, received, or advertised routes"
            );
        }
    }

    /// Load-bearing preflight proof: bypassing the age validator reaches the
    /// deliberately unreachable transport for status and mutating actions.
    #[tokio::test]
    async fn rib_parent_age_rejects_unrelated_actions_before_transport() {
        for action in [
            "blackholes",
            "fib",
            "bgpls",
            "vpn",
            "labeled",
            "rtc",
            "add 203.0.113.0/24 --next-hop 192.0.2.1",
            "delete 203.0.113.0/24",
        ] {
            let args = format!("rbgp --addr http://127.0.0.1:1 rib --age {action}");
            let cli = Cli::try_parse_from(args.split_whitespace()).unwrap();
            assert_eq!(
                run(cli, BINARY_NAME).await.unwrap_err().to_string(),
                "--age is only valid for best, received, or advertised routes",
                "rib {action} did not fail before transport"
            );
        }
    }

    /// Load-bearing parent-explain preflight proof: if the age validator
    /// ignores the parent best-view explain flag, this reaches transport and
    /// returns a connection error instead of the exact argument error.
    #[tokio::test]
    async fn rib_local_age_rejects_parent_explain_before_transport() {
        for view in ["received 192.0.2.1", "advertised 192.0.2.2"] {
            let args = format!(
                "rbgp --addr http://127.0.0.1:1 rib --prefix \
                 203.0.113.0/24 --explain {view} --age"
            );
            let cli = Cli::try_parse_from(args.split_whitespace()).unwrap();
            assert_eq!(
                run(cli, BINARY_NAME).await.unwrap_err().to_string(),
                "--age cannot be combined with --explain"
            );
        }
    }

    #[test]
    fn test_parse_familiar_rib_aliases() {
        let cli = Cli::try_parse_from(["rbgp", "rib", "recv", "10.0.0.1"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Rib {
                action: Some(RibAction::Received { .. }),
                ..
            }
        ));

        let cli = Cli::try_parse_from(["rbgp", "rib", "sent", "10.0.0.1"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Rib {
                action: Some(RibAction::Advertised { .. }),
                ..
            }
        ));
    }

    #[test]
    fn test_parse_rib_bgpls() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "rib",
            "bgpls",
            "--family",
            "linkstate_vpn",
            "--neighbor",
            "192.0.2.1",
            "--nlri-type",
            "1",
        ])
        .unwrap();
        if let Command::Rib {
            action:
                Some(RibAction::BgpLs {
                    family,
                    peer,
                    nlri_type,
                }),
            ..
        } = cli.command
        {
            assert_eq!(family.as_deref(), Some("linkstate_vpn"));
            assert_eq!(peer.as_deref(), Some("192.0.2.1"));
            assert_eq!(nlri_type, Some(1));
        } else {
            panic!("expected Rib BGP-LS command");
        }
    }

    #[test]
    fn rib_blackholes_rejects_route_filters() {
        let err = reject_rib_status_filters(
            BINARY_NAME,
            "blackholes",
            RibStatusFilterArgs {
                family: &Some("ipv4_unicast".to_string()),
                prefix: &None,
                longer: false,
                explain: false,
                explain_peer: &None,
                origin_asn: None,
                community: &[],
                large_community: &[],
                rpki_state: &None,
                aspa_state: &None,
                as_path_contains: None,
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("use `rbgp rib blackholes`"),
            "unexpected error: {err}"
        );

        let err = reject_rib_status_filters(
            BINARY_NAME,
            "blackholes",
            RibStatusFilterArgs {
                family: &None,
                prefix: &Some("203.0.113.66/32".to_string()),
                longer: false,
                explain: false,
                explain_peer: &None,
                origin_asn: None,
                community: &[],
                large_community: &[],
                rpki_state: &None,
                aspa_state: &None,
                as_path_contains: None,
            },
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("use `rbgp rib blackholes`"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rib_fib_rejects_route_filters() {
        let err = reject_rib_status_filters(
            BINARY_NAME,
            "fib",
            RibStatusFilterArgs {
                family: &None,
                prefix: &Some("203.0.113.0/24".to_string()),
                longer: false,
                explain: false,
                explain_peer: &None,
                origin_asn: None,
                community: &[],
                large_community: &[],
                rpki_state: &None,
                aspa_state: &None,
                as_path_contains: None,
            },
        )
        .unwrap_err();
        assert!(
            err.to_string()
                .contains("`rbgp rib fib --prefix 203.0.113.0/24`"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn rib_vpn_and_labeled_prefix_filters_are_placed_after_the_view() {
        for command in ["vpn", "labeled"] {
            for (prefix, longer) in [(Some("203.0.113.0/24".to_string()), false), (None, true)] {
                let err = reject_rib_status_filters(
                    BINARY_NAME,
                    command,
                    RibStatusFilterArgs {
                        family: &None,
                        prefix: &prefix,
                        longer,
                        explain: false,
                        explain_peer: &None,
                        origin_asn: None,
                        community: &[],
                        large_community: &[],
                        rpki_state: &None,
                        aspa_state: &None,
                        as_path_contains: None,
                    },
                )
                .unwrap_err()
                .to_string();
                assert!(
                    err.contains(&format!("put --prefix and --longer after `{command}`")),
                    "unexpected error: {err}"
                );
                assert!(
                    !err.contains(&format!("use `rbgp rib {command}`")),
                    "unfiltered hint returned: {err}"
                );
            }
        }
    }

    #[test]
    fn test_parse_rib_fib_filters() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "rib",
            "fib",
            "--table",
            "edge",
            "--state",
            "rejected",
            "--reason",
            "route_limit_exceeded",
            "--prefix",
            "203.0.113.0/24",
            "--neighbor",
            "198.51.100.2",
            "--limit",
            "50",
            "--page-token",
            "100",
        ])
        .unwrap();

        if let Command::Rib {
            action:
                Some(RibAction::Fib {
                    table,
                    state,
                    reason,
                    prefix,
                    peer,
                    page_size,
                    page_token,
                }),
            ..
        } = cli.command
        {
            assert_eq!(table.as_deref(), Some("edge"));
            assert_eq!(state.as_deref(), Some("rejected"));
            assert_eq!(reason.as_deref(), Some("route_limit_exceeded"));
            assert_eq!(prefix.as_deref(), Some("203.0.113.0/24"));
            assert_eq!(peer.as_deref(), Some("198.51.100.2"));
            assert_eq!(page_size, Some(50));
            assert_eq!(page_token.as_deref(), Some("100"));
        } else {
            panic!("expected Rib Fib command");
        }
    }

    #[test]
    fn test_parse_rib_advertised_explain() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "rib",
            "--prefix",
            "203.0.113.0/24",
            "advertised",
            "192.0.2.1",
            "--explain",
            "--source-peer",
            "198.51.100.2",
            "--source-path-id",
            "0",
        ])
        .unwrap();
        if let Command::Rib {
            action:
                Some(RibAction::Advertised {
                    address,
                    explain,
                    source_peer,
                    source_path_id,
                    ..
                }),
            prefix,
            ..
        } = cli.command
        {
            assert_eq!(address, "192.0.2.1");
            assert!(explain);
            assert_eq!(source_peer.as_deref(), Some("198.51.100.2"));
            assert_eq!(source_path_id, Some(0));
            assert_eq!(prefix.as_deref(), Some("203.0.113.0/24"));
        } else {
            panic!("expected Rib Advertised explain command");
        }
    }

    #[test]
    fn rib_advertised_source_selector_is_paired_and_unicast_only() {
        let base = [
            "rbgp",
            "rib",
            "--prefix",
            "203.0.113.0/24",
            "advertised",
            "192.0.2.1",
            "--explain",
        ];
        assert!(
            Cli::try_parse_from(base.into_iter().chain(["--source-peer", "198.51.100.2"])).is_err()
        );
        assert!(Cli::try_parse_from(base.into_iter().chain(["--source-path-id", "0"])).is_err());
        assert!(
            Cli::try_parse_from(base.into_iter().chain([
                "--source-peer",
                "198.51.100.2",
                "--source-path-id",
                "0",
                "--labeled",
            ]))
            .is_err()
        );
        // Load-bearing proof: removing either pairing direction or the family conflicts makes
        // one of these invalid command lines parse successfully.
    }

    #[test]
    fn test_parse_diff_advertised() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "diff",
            "advertised",
            "--neighbor",
            "192.0.2.1",
            "--against",
            "incumbent.ndjson",
            "--ignore-attribute",
            "med",
            "--max-routes",
            "1000",
        ])
        .unwrap();
        let Command::Diff {
            action:
                DiffAction::Advertised {
                    peer,
                    against,
                    ignore_attribute,
                    max_routes,
                    max_input_bytes,
                    detail,
                    deadline,
                    ..
                },
        } = cli.command
        else {
            panic!("expected Diff Advertised command");
        };
        assert_eq!(peer, vec!["192.0.2.1"]);
        assert_eq!(against, "incumbent.ndjson");
        assert_eq!(ignore_attribute, vec!["med"]);
        assert_eq!(max_routes, 1000);
        assert_eq!(max_input_bytes, 1 << 30);
        assert_eq!(detail, 20);
        assert_eq!(deadline, 120);
    }

    #[test]
    fn test_parse_diff_advertised_bounds_and_detail() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "diff",
            "advertised",
            "--neighbor",
            "192.0.2.1",
            "--against",
            "incumbent.ndjson",
            "--max-routes",
            "7",
            "--max-input-bytes",
            "9",
            "--detail",
            "3",
            "--deadline",
            "5",
        ])
        .unwrap();
        let Command::Diff {
            action:
                DiffAction::Advertised {
                    max_routes,
                    max_input_bytes,
                    detail,
                    deadline,
                    ..
                },
        } = cli.command
        else {
            panic!("expected Diff Advertised command");
        };
        assert_eq!(max_routes, 7);
        assert_eq!(max_input_bytes, 9);
        assert_eq!(detail, 3);
        assert_eq!(deadline, 5);
    }

    #[test]
    fn test_parse_prepare_restart_cancel() {
        let cli = Cli::try_parse_from(["rbgp", "prepare-restart"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::PrepareRestart { cancel: false }
        ));
        let cli = Cli::try_parse_from(["rbgp", "prepare-restart", "--cancel"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::PrepareRestart { cancel: true }
        ));
    }

    #[test]
    fn test_parse_policy_counters_alias() {
        let cli =
            Cli::try_parse_from(["rbgp", "policy", "counters", "--direction", "both"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Policy {
                action: PolicyAction::Stats { .. }
            }
        ));
    }

    /// The command that needs the most stack runs with room to spare on a
    /// smaller stack than the 2 MiB of a test thread. If this overflows, move
    /// arms of `run` or of its command groups into functions of their own.
    #[tokio::test]
    async fn run_leaves_room_on_the_stack_of_a_test_thread() {
        let server = spawn_mock_server(None).await;
        let args = format!(
            "rbgp --addr {} --json evpn explain smet --rd 65000:100 --source * --group * --originator-ip 192.0.2.9",
            server.addr
        );
        // Parsing has large frames too, so it stays on this thread.
        let cli = Cli::try_parse_from(args.split_whitespace()).unwrap();
        let command = std::thread::Builder::new()
            .stack_size(1536 * 1024)
            .spawn(move || cli_runtime().unwrap().block_on(run(cli, BINARY_NAME)))
            .unwrap();
        // The mock server answers from this thread.
        let result = tokio::task::spawn_blocking(|| command.join().unwrap()).await;
        result.unwrap().unwrap();
        assert!(server.state.last_explain_evpn.lock().await.is_some());
    }

    #[tokio::test]
    async fn smet_explain_sends_exact_selector_with_independent_originator() {
        use prost::Message;
        let server = spawn_mock_server(None).await;
        for (source, group, originator, tag) in [
            ("*", "*", "192.0.2.9", 0),
            ("*", "239.1.1.1", "2001:db8::9", 7),
            ("192.0.2.1", "239.1.1.1", "2001:db8::9", 7),
            ("2001:db8::1", "ff3e::1", "192.0.2.9", 7),
        ] {
            let mut args = format!(
                "rbgp --addr {} --json evpn explain smet --rd 65000:100 --source {source} --group {group} --originator-ip {originator}",
                server.addr
            );
            if tag != 0 {
                args.push_str(&format!(" --ethernet-tag {tag}"));
            }
            let cli = Cli::try_parse_from(args.split_whitespace()).unwrap();
            run(cli, BINARY_NAME).await.unwrap();
            let request = server.state.last_explain_evpn.lock().await.clone().unwrap();
            let request =
                proto::ExplainEvpnRouteRequest::decode(request.encode_to_vec().as_slice()).unwrap();
            assert_eq!(
                request,
                proto::ExplainEvpnRouteRequest {
                    key: Some(proto::EvpnRouteSelector {
                        rd: "65000:100".into(),
                        route: Some(proto::evpn_route_selector::Route::Smet(
                            proto::EvpnSmetSelector {
                                ethernet_tag: tag,
                                source: Some(commands::evpn::parse_smet_address(source).unwrap()),
                                group: Some(commands::evpn::parse_smet_address(group).unwrap()),
                                originator_ip: originator.into(),
                            }
                        )),
                    }),
                    ..Default::default()
                }
            );
        }
    }

    #[tokio::test]
    async fn evpn_explain_forwards_an_unambiguous_raw_rd() {
        let server = spawn_mock_server(None).await;
        for rd in ["0x00020000fde80064", "0X00020000FDE80064"] {
            let args = format!(
                "rbgp --addr {} --json evpn explain smet --rd {rd} --source * --group * --originator-ip 192.0.2.9",
                server.addr
            );
            run(
                Cli::try_parse_from(args.split_whitespace()).unwrap(),
                BINARY_NAME,
            )
            .await
            .unwrap();
            let request = server.state.last_explain_evpn.lock().await.clone().unwrap();
            assert_eq!(request.key.unwrap().rd, "0x00020000fde80064");
        }
    }

    #[test]
    fn smet_cli_requires_identity_and_rejects_flags_and_malformed_addresses() {
        let base = "rbgp evpn explain smet --rd 65000:100 --source * --group 239.1.1.1 --originator-ip 192.0.2.9";
        for (flag, value) in [
            ("--source", "*"),
            ("--group", "239.1.1.1"),
            ("--originator-ip", "192.0.2.9"),
        ] {
            let missing = base.replace(&format!(" {flag} {value}"), "");
            assert!(
                Cli::try_parse_from(missing.split_whitespace()).is_err(),
                "{flag}"
            );
            let malformed = base.replace(&format!("{flag} {value}"), &format!("{flag} invalid"));
            assert!(
                Cli::try_parse_from(malformed.split_whitespace()).is_err(),
                "{flag}"
            );
        }
        let flags = format!("{base} --flags 1");
        assert!(Cli::try_parse_from(flags.split_whitespace()).is_err());
        for view in ["", "received 192.0.2.2", "advertised 192.0.2.2"] {
            let args = format!("rbgp evpn {view} --route-type 6");
            let cli = Cli::try_parse_from(args.split_whitespace()).unwrap();
            validate_local_command(&cli.command).unwrap();
        }
    }

    #[test]
    fn test_parse_evpn_peer_views_and_legacy_best() {
        for action in ["received", "advertised"] {
            let cli = Cli::try_parse_from([
                "rbgp",
                "evpn",
                action,
                "fe80::2%eth0",
                "--route-type",
                "3",
                "--rd",
                "0x00020000FDE80064",
                "--mac",
                "00:11:22:33:44:55",
                "--esi",
                "00:01:02:03:04:05:06:07:08:09",
                "--vni",
                "100",
                "--limit",
                "25",
                "--page-token",
                "opaque",
            ])
            .unwrap();
            validate_local_command(&cli.command).unwrap();
            let Command::Evpn {
                action: Some(EvpnAction::Received(args) | EvpnAction::Advertised(args)),
                ..
            } = cli.command
            else {
                panic!("expected EVPN peer view");
            };
            let request = args.into_request();
            assert_eq!(request.neighbor_address, "fe80::2%eth0");
            assert_eq!(request.route_type_filter, 3);
            assert_eq!(request.rd_filter, "0x00020000FDE80064");
            assert_eq!(request.mac_filter, "00:11:22:33:44:55");
            assert_eq!(request.esi_filter, "00:01:02:03:04:05:06:07:08:09");
            assert_eq!(request.vni_filter, Some(100));
            assert_eq!(request.page_size, 25);
            assert_eq!(request.page_token, "opaque");
        }
        let cli = Cli::try_parse_from([
            "rbgp",
            "evpn",
            "--route-type",
            "2",
            "--neighbor",
            "192.0.2.1",
            "--rd",
            "65000:100",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Evpn {
                action: None,
                route_type: Some(2),
                ..
            }
        ));
    }

    #[test]
    fn test_evpn_peer_view_validation_before_connect() {
        for args in [
            vec!["received", "not-an-ip"],
            vec!["advertised", "192.0.2.1", "--rd", "invalid"],
            vec!["received", "192.0.2.1", "--rd", "0x0002"],
            vec!["received", "fe80::1%"],
            vec!["received", "2001:db8::1%eth0"],
            vec!["--neighbor", "192.0.2.2", "received", "192.0.2.1"],
            vec!["--rd", "65000:100", "advertised", "192.0.2.1"],
            vec!["--route-type", "2", "received", "192.0.2.1"],
        ] {
            let mut command = vec!["rbgp", "evpn"];
            command.extend(args);
            let cli = Cli::try_parse_from(command).unwrap();
            assert!(matches!(
                validate_local_command(&cli.command),
                Err(CliError::Argument(_))
            ));
        }
        for (flag, value) in [
            ("--route-type", "0"),
            ("--route-type", "7"),
            ("--limit", "0"),
            ("--limit", "1001"),
            ("--mac", "00:11"),
            ("--esi", "00:01"),
            ("--vni", "16777216"),
        ] {
            assert!(
                Cli::try_parse_from(["rbgp", "evpn", "received", "192.0.2.1", flag, value])
                    .is_err()
            );
        }
        assert!(Cli::try_parse_from(["rbgp", "evpn", "advertised"]).is_err());
    }

    #[test]
    fn test_parse_evpn_diagnose() {
        let cli = Cli::try_parse_from(["rbgp", "evpn", "diagnose"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Evpn {
                action: Some(EvpnAction::Diagnose),
                ..
            }
        ));
    }

    #[test]
    fn test_parse_evpn_nexthops() {
        let cli = Cli::try_parse_from(["rbgp", "evpn", "nexthops"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Evpn {
                action: Some(EvpnAction::Nexthops),
                ..
            }
        ));
    }

    #[test]
    fn test_parse_evpn_managed_netdevs() {
        let cli = Cli::try_parse_from(["rbgp", "evpn", "managed-netdevs"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Evpn {
                action: Some(EvpnAction::ManagedNetdevs),
                ..
            }
        ));
    }

    #[test]
    fn empty_mac_ip_does_not_select_a_mac_only_route() {
        for action in ["add-mac-ip", "delete-mac-ip"] {
            let mut args = vec![
                "rbgp",
                "evpn",
                action,
                "--rd",
                "65000:1",
                "--mac",
                "02:00:00:00:00:01",
            ];
            if action == "add-mac-ip" {
                args.extend(["--label", "100", "--next-hop", "192.0.2.1"]);
            }
            assert!(Cli::try_parse_from(&args).is_ok());
            args.extend(["--ip", ""]);
            assert!(Cli::try_parse_from(args).is_err());
        }
    }

    #[test]
    fn test_parse_evpn_add_ip_prefix() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "evpn",
            "add-ip-prefix",
            "--rd",
            "65000:5000",
            "--prefix",
            "10.50.0.0/24",
            "--label",
            "5000",
            "--next-hop",
            "192.0.2.10",
            "--gateway",
            "192.0.2.254",
            "--router-mac",
            "02:00:00:00:50:00",
            "--rt",
            "65000:5000",
        ])
        .unwrap();
        if let Command::Evpn {
            action:
                Some(EvpnAction::AddIpPrefix {
                    rd,
                    prefix,
                    label,
                    gateway,
                    router_mac,
                    ..
                }),
            ..
        } = cli.command
        {
            assert_eq!(rd, "65000:5000");
            assert_eq!(prefix, "10.50.0.0/24");
            assert_eq!(label, 5000);
            assert_eq!(gateway.as_deref(), Some("192.0.2.254"));
            assert_eq!(router_mac.as_deref(), Some("02:00:00:00:50:00"));
        } else {
            panic!("expected Evpn AddIpPrefix command");
        }
    }

    #[test]
    fn test_parse_evpn_add_ip_prefix_without_router_mac_for_no_vxlan() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "evpn",
            "add-ip-prefix",
            "--rd",
            "65000:5000",
            "--prefix",
            "10.50.0.0/24",
            "--label",
            "5000",
            "--next-hop",
            "192.0.2.10",
            "--rt",
            "65000:5000",
            "--no-vxlan-encap",
        ])
        .unwrap();
        if let Command::Evpn {
            action:
                Some(EvpnAction::AddIpPrefix {
                    gateway,
                    router_mac,
                    no_vxlan_encap,
                    ..
                }),
            ..
        } = cli.command
        {
            assert!(gateway.is_none());
            assert!(router_mac.is_none());
            assert!(no_vxlan_encap);
        } else {
            panic!("expected Evpn AddIpPrefix command");
        }
    }

    #[test]
    fn test_parse_evpn_delete_ip_prefix() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "evpn",
            "delete-ip-prefix",
            "--rd",
            "65000:5000",
            "--prefix",
            "10.50.0.0/24",
        ])
        .unwrap();
        if let Command::Evpn {
            action: Some(EvpnAction::DeleteIpPrefix { rd, prefix, .. }),
            ..
        } = cli.command
        {
            assert_eq!(rd, "65000:5000");
            assert_eq!(prefix, "10.50.0.0/24");
        } else {
            panic!("expected Evpn DeleteIpPrefix command");
        }
    }

    #[test]
    fn test_parse_evpn_clear_duplicate_mac() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "evpn",
            "clear-duplicate-mac",
            "--vni",
            "100",
            "--mac",
            "aa:bb:cc:dd:ee:ff",
        ])
        .unwrap();
        if let Command::Evpn {
            action: Some(EvpnAction::ClearDuplicateMac { vni, mac }),
            ..
        } = cli.command
        {
            assert_eq!(vni, 100);
            assert_eq!(mac, "aa:bb:cc:dd:ee:ff");
        } else {
            panic!("expected Evpn ClearDuplicateMac command");
        }
    }

    #[test]
    fn test_parse_evpn_duplicate_mac_quarantines() {
        let cli = Cli::try_parse_from(["rbgp", "evpn", "duplicate-mac-quarantines"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Evpn {
                action: Some(EvpnAction::DuplicateMacQuarantines),
                ..
            }
        ));
    }

    #[test]
    fn test_parse_evpn_es_drain_and_undrain() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "evpn",
            "es",
            "list",
            "00:11:22:33:44:55:66:77:88:99",
        ])
        .unwrap();
        if let Command::Evpn {
            action:
                Some(EvpnAction::Es {
                    action: EsAction::List { esi },
                }),
            ..
        } = cli.command
        {
            assert_eq!(esi.as_deref(), Some("00:11:22:33:44:55:66:77:88:99"));
        } else {
            panic!("expected Evpn Es List command");
        }

        let cli = Cli::try_parse_from([
            "rbgp",
            "evpn",
            "es",
            "drain",
            "00:11:22:33:44:55:66:77:88:99",
        ])
        .unwrap();
        if let Command::Evpn {
            action:
                Some(EvpnAction::Es {
                    action: EsAction::Drain { esi },
                }),
            ..
        } = cli.command
        {
            assert_eq!(esi, "00:11:22:33:44:55:66:77:88:99");
        } else {
            panic!("expected Evpn Es Drain command");
        }

        let cli = Cli::try_parse_from([
            "rbgp",
            "evpn",
            "es",
            "undrain",
            "00:11:22:33:44:55:66:77:88:99",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Evpn {
                action: Some(EvpnAction::Es {
                    action: EsAction::Undrain { .. }
                }),
                ..
            }
        ));
    }

    #[test]
    fn test_parse_evpn_runtime() {
        let cli = Cli::try_parse_from(["rbgp", "evpn", "runtime"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Evpn {
                action: Some(EvpnAction::Runtime),
                ..
            }
        ));
    }

    #[test]
    fn test_parse_rib_add() {
        let flag = "--next-hop";
        for (expected_prefix, expected_next_hop) in [
            ("10.0.0.0/24", "10.0.0.1"),
            ("2001:db8::/32", "2001:db8::1"),
        ] {
            let cli = Cli::try_parse_from([
                "rbgp",
                "rib",
                "add",
                expected_prefix,
                flag,
                expected_next_hop,
            ])
            .unwrap();
            if let Command::Rib {
                action:
                    Some(RibAction::Add {
                        prefix, nexthop, ..
                    }),
                ..
            } = cli.command
            {
                assert_eq!(prefix, expected_prefix);
                assert_eq!(nexthop, expected_next_hop);
            } else {
                panic!("expected Rib Add command");
            }
        }
    }

    #[test]
    fn rib_add_next_hop_help_and_man_use_canonical_spelling() {
        let mut command = cli_command(BINARY_NAME);
        let help = command
            .find_subcommand_mut("rib")
            .unwrap()
            .find_subcommand_mut("add")
            .unwrap()
            .render_long_help()
            .to_string();
        assert!(help.contains("--next-hop <NEXT_HOP>"), "{help}");
        assert!(!help.contains("nexthop"), "{help}");

        let mut output = Vec::new();
        generate_man(BINARY_NAME, &mut output).unwrap();
        let man = String::from_utf8(output).unwrap();
        let add_section = man
            .split(".SH \"RBGP RIB ADD\"")
            .nth(1)
            .unwrap()
            .split(".SH \"RBGP ")
            .next()
            .unwrap();
        assert!(add_section.contains("next\\-hop"), "{add_section}");
    }

    #[test]
    fn test_parse_shutdown() {
        let cli = Cli::try_parse_from(["rbgp", "shutdown", "--reason", "maintenance"]).unwrap();
        if let Command::Shutdown { reason, .. } = cli.command {
            assert_eq!(reason.unwrap(), "maintenance");
        } else {
            panic!("expected Shutdown command");
        }
    }

    #[test]
    fn confirm_prompts_only_when_interactive_and_accepts_only_yes() {
        // Non-interactive: never reads input or writes a prompt.
        let mut prompt = Vec::new();
        confirm(false, "Q?", &mut std::io::Cursor::new("n\n"), &mut prompt).unwrap();
        assert!(prompt.is_empty());

        for answer in ["y\n", "Y\n", "yes\n", " YES \n"] {
            let mut prompt = Vec::new();
            confirm(true, "Q?", &mut std::io::Cursor::new(answer), &mut prompt)
                .unwrap_or_else(|error| panic!("{answer:?}: {error}"));
            assert_eq!(String::from_utf8(prompt).unwrap(), "Q? [y/N] ");
        }
        for answer in ["\n", "n\n", "no\n", "yy\n", "ye\n", ""] {
            let mut prompt = Vec::new();
            let error = confirm(true, "Q?", &mut std::io::Cursor::new(answer), &mut prompt)
                .expect_err(answer);
            assert!(matches!(error, CliError::Argument(_)), "{answer:?}");
            assert_eq!(error.to_string(), "aborted; nothing was changed");
            // End of input leaves the cursor on the prompt line; move off it.
            let expected = if answer.is_empty() {
                "Q? [y/N] \n"
            } else {
                "Q? [y/N] "
            };
            assert_eq!(String::from_utf8(prompt).unwrap(), expected, "{answer:?}");
        }
    }

    #[test]
    fn daemon_wide_changes_name_endpoint_and_scope() {
        let addr = "unix:///run/rustbgpd/grpc.sock";
        let change = |args: &str| {
            let cli = Cli::try_parse_from(args.split_whitespace()).unwrap();
            daemon_wide_change(&cli.command, addr).map(|change| (change.question, change.yes))
        };
        let chain_question = |verb: &str, direction: &str| {
            format!(
                "{verb} the GLOBAL {direction} chain on {addr}? \
                 This affects every neighbor without its own chain."
            )
        };
        assert_eq!(
            change("rbgp policy chain clear-import --global"),
            Some((chain_question("Clear", "import"), false))
        );
        assert_eq!(
            change("rbgp policy chain clear-export --global -y"),
            Some((chain_question("Clear", "export"), true))
        );
        assert_eq!(
            change("rbgp policy chain set-import --global p1"),
            Some((chain_question("Replace", "import"), false))
        );
        assert_eq!(
            change("rbgp policy chain set-export --global --yes p1"),
            Some((chain_question("Replace", "export"), true))
        );
        assert_eq!(
            change("rbgp shutdown"),
            Some((
                format!("Shut down the rustbgpd daemon at {addr}? This drops every BGP session."),
                false
            ))
        );
        assert_eq!(
            change("rbgp gshut --all"),
            Some((
                format!("Enable GRACEFUL_SHUTDOWN for ALL peers on {addr}?"),
                false
            ))
        );
        assert_eq!(
            change("rbgp gshut --all --clear --yes"),
            Some((
                format!("Clear GRACEFUL_SHUTDOWN for ALL peers on {addr}?"),
                true
            ))
        );
        for scoped in [
            "rbgp policy chain clear-import --neighbor 10.0.0.2",
            "rbgp policy chain set-export --neighbor 10.0.0.2 p1",
            "rbgp policy chain show",
            "rbgp gshut --neighbor 10.0.0.2",
            "rbgp neighbor",
        ] {
            assert_eq!(change(scoped), None, "{scoped}");
        }
    }

    #[test]
    fn test_parse_json_flag() {
        let cli = Cli::try_parse_from(["rbgp", "--json", "health"]).unwrap();
        assert!(cli.json);
    }

    #[test]
    fn test_parse_no_color_flag() {
        let cli = Cli::try_parse_from(["rbgp", "--no-color", "health"]).unwrap();
        assert!(cli.no_color);
    }

    #[test]
    fn test_parse_addr_flag() {
        let cli = Cli::try_parse_from(["rbgp", "--addr", "10.0.0.1:50051", "health"]).unwrap();
        assert_eq!(cli.addr, "10.0.0.1:50051");
    }

    #[test]
    fn test_parse_unix_addr_flag() {
        let cli =
            Cli::try_parse_from(["rbgp", "--addr", "unix:///run/rustbgpd/grpc.sock", "health"])
                .unwrap();
        assert_eq!(cli.addr, "unix:///run/rustbgpd/grpc.sock");
    }

    #[test]
    fn test_parse_token_file_flag() {
        let cli =
            Cli::try_parse_from(["rbgp", "--token-file", "/run/rustbgpd/token", "health"]).unwrap();
        assert_eq!(cli.token_file.as_deref(), Some("/run/rustbgpd/token"));
    }

    #[test]
    fn tls_global_flags_parse_a_complete_client_identity() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "health",
            "--tls-ca",
            "ca.pem",
            "--tls-cert",
            "client.pem",
            "--tls-key",
            "client.key",
            "--tls-server-name",
            "router.example",
        ])
        .unwrap();
        assert_eq!(
            cli.tls.tls_ca.as_deref(),
            Some(std::path::Path::new("ca.pem"))
        );
        assert_eq!(
            cli.tls.tls_cert.as_deref(),
            Some(std::path::Path::new("client.pem"))
        );
        assert_eq!(
            cli.tls.tls_key.as_deref(),
            Some(std::path::Path::new("client.key"))
        );
        assert_eq!(cli.tls.tls_server_name.as_deref(), Some("router.example"));
        let split = Cli::try_parse_from([
            "rbgp",
            "--tls-cert",
            "client.pem",
            "health",
            "--tls-key",
            "client.key",
        ])
        .unwrap();
        assert_eq!(split.tls.tls_cert, cli.tls.tls_cert);
        assert_eq!(split.tls.tls_key, cli.tls.tls_key);
    }

    #[test]
    fn test_parse_watch() {
        let cli = Cli::try_parse_from(["rbgp", "watch"]).unwrap();
        assert!(matches!(cli.command, Command::Watch { .. }));
    }

    #[test]
    fn test_parse_events() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "events",
            "--prefix",
            "203.0.113.0/24",
            "--limit",
            "25",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Events {
                action: None,
                prefix: Some(ref prefix),
                limit: Some(25),
                ..
            } if prefix == "203.0.113.0/24"
        ));
    }

    #[test]
    fn test_parse_events_watch() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "events",
            "watch",
            "--prefix",
            "203.0.113.0/24",
            "--type",
            "added,best_changed",
            "--backfill",
            "25",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Events {
                action: Some(EventsAction::Watch {
                    prefix: Some(ref prefix),
                    ref event_types,
                    backfill: 25,
                    ..
                }),
                ..
            } if prefix == "203.0.113.0/24" && event_types.len() == 2
        ));
    }

    #[test]
    fn test_parse_events_watch_category() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "events",
            "watch",
            "--category",
            "session",
            "--type",
            "established,lost",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Events {
                action: Some(EventsAction::Watch {
                    ref categories,
                    ref event_types,
                    ..
                }),
                ..
            } if categories == &vec!["session".to_string()] && event_types.len() == 2
        ));
    }

    #[test]
    fn test_parse_events_watch_policy_category() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "events",
            "watch",
            "--category",
            "policy",
            "--type",
            "policy_changed",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Events {
                action: Some(EventsAction::Watch {
                    ref categories,
                    ref event_types,
                    ..
                }),
                ..
            } if categories == &vec!["policy".to_string()] && event_types == &vec!["policy_changed".to_string()]
        ));
    }

    #[tokio::test]
    async fn events_watch_rejects_impossible_filters_before_connect() {
        for tail in [
            "--category session --type added",
            "--category policy --type added",
        ] {
            let args = format!("rbgp --addr http://127.0.0.1:1 events watch {tail}");
            let cli = Cli::try_parse_from(args.split_whitespace()).unwrap();
            assert!(
                run(cli, BINARY_NAME)
                    .await
                    .unwrap_err()
                    .to_string()
                    .contains("no possible intersection"),
                "{tail} reached transport"
            );
        }
        for tail in [
            "--category route,session --type added",
            "--category policy --type stream_lagged",
        ] {
            let args = format!("rbgp --addr http://127.0.0.1:1 events watch {tail}");
            let cli = Cli::try_parse_from(args.split_whitespace()).unwrap();
            let err = run(cli, BINARY_NAME).await.unwrap_err();
            assert!(matches!(err, CliError::Connect { .. }), "{tail}: {err}");
        }
    }

    #[test]
    fn test_parse_events_sessions() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "events",
            "sessions",
            "--neighbor",
            "10.0.0.2",
            "--type",
            "established,lost",
            "--limit",
            "5",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Events {
                action: Some(EventsAction::Sessions {
                    address: Some(ref address),
                    ref event_types,
                    limit: Some(5),
                    all: false,
                }),
                ..
            } if address == "10.0.0.2" && event_types.len() == 2
        ));
    }

    #[test]
    fn test_parse_events_policy() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "events",
            "policy",
            "--neighbor",
            "10.0.0.2",
            "--type",
            "policy_changed",
            "--limit",
            "5",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Events {
                action: Some(EventsAction::Policy {
                    address: Some(ref address),
                    ref event_types,
                    limit: Some(5),
                    all: false,
                }),
                ..
            } if address == "10.0.0.2" && event_types == &vec!["policy_changed".to_string()]
        ));
    }

    #[test]
    fn test_parse_events_evpn() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "events",
            "evpn",
            "--neighbor",
            "10.0.0.2",
            "--route-type",
            "2",
            "--rd",
            "65000:100",
            "--type",
            "evpn_added,evpn_best_changed",
            "--limit",
            "5",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Events {
                action: Some(EventsAction::Evpn {
                    address: Some(ref address),
                    route_type: Some(2),
                    rd: Some(ref rd),
                    ref event_types,
                    limit: Some(5),
                    all: false,
                }),
                ..
            } if address == "10.0.0.2"
                && rd == "65000:100"
                && event_types == &vec!["evpn_added".to_string(), "evpn_best_changed".to_string()]
        ));
    }

    #[test]
    fn events_parent_filters_are_rejected_for_subcommands() {
        let err = reject_events_parent_filters_for_subcommand(
            "events sessions",
            &Some("10.0.0.2".to_string()),
            &None,
            &None,
            Some(5),
        )
        .unwrap_err();
        assert!(
            err.to_string().contains("route-history filters"),
            "unexpected error: {err}"
        );

        let cli = Cli::try_parse_from([
            "rbgp",
            "events",
            "--neighbor",
            "10.0.0.2",
            "--limit",
            "5",
            "sessions",
            "--type",
            "lost",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Events {
                action: Some(EventsAction::Sessions {
                    address: None,
                    ref event_types,
                    limit: None,
                    all: false,
                }),
                address: Some(ref address),
                limit: Some(5),
                ..
            } if address == "10.0.0.2" && event_types == &vec!["lost".to_string()]
        ));
    }

    #[test]
    fn test_parse_events_watch_dataplane_category() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "events",
            "watch",
            "--category",
            "dataplane",
            "--type",
            "dataplane_status_changed",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Events {
                action: Some(EventsAction::Watch {
                    ref categories,
                    ref event_types,
                    ..
                }),
                ..
            } if categories == &vec!["dataplane".to_string()] && event_types.len() == 1
        ));
    }

    #[test]
    fn test_parse_events_watch_evpn_category() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "events",
            "watch",
            "--category",
            "evpn",
            "--type",
            "evpn_added,evpn_withdrawn",
            "--neighbor",
            "192.0.2.1",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Events {
                action: Some(EventsAction::Watch {
                    ref categories,
                    ref event_types,
                    address: Some(ref address),
                    ..
                }),
                ..
            } if categories == &vec!["evpn".to_string()]
                && event_types == &vec!["evpn_added".to_string(), "evpn_withdrawn".to_string()]
                && address == "192.0.2.1"
        ));
    }

    #[test]
    fn test_parse_events_watch_comma_filters() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "events",
            "watch",
            "--category",
            "route,session",
            "--type",
            "added,established",
            "--neighbor",
            "192.0.2.1",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Events {
                action: Some(EventsAction::Watch {
                    ref categories,
                    ref event_types,
                    address: Some(ref address),
                    ..
                }),
                ..
            } if categories == &vec!["route".to_string(), "session".to_string()]
                && event_types == &vec!["added".to_string(), "established".to_string()]
                && address == "192.0.2.1"
        ));
    }

    #[test]
    fn test_parse_community_str() {
        assert_eq!(
            parse_community_str("65001:100").unwrap(),
            (65001 << 16) | 100
        );
        assert_eq!(
            parse_community_str("BLACKHOLE").unwrap(),
            rustbgpd_wire::COMMUNITY_BLACKHOLE
        );
        assert_eq!(
            parse_community_str("NO_EXPORT").unwrap(),
            rustbgpd_wire::COMMUNITY_NO_EXPORT
        );
        assert_eq!(
            parse_community_str("NO_ADVERTISE").unwrap(),
            rustbgpd_wire::COMMUNITY_NO_ADVERTISE
        );
        assert_eq!(
            parse_community_str("NO_EXPORT_SUBCONFED").unwrap(),
            rustbgpd_wire::COMMUNITY_NO_EXPORT_SUBCONFED
        );
        assert_eq!(
            parse_community_str("GRACEFUL_SHUTDOWN").unwrap(),
            rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN
        );
        assert_eq!(
            parse_community_str("LLGR_STALE").unwrap(),
            rustbgpd_wire::COMMUNITY_LLGR_STALE
        );
        assert_eq!(
            parse_community_str("NO_LLGR").unwrap(),
            rustbgpd_wire::COMMUNITY_NO_LLGR
        );
        assert!(parse_community_str("invalid").is_err());
        assert!(parse_community_str("70000:1").is_err());
    }

    /// Both option positions must reject typos instead of reporting no matches.
    #[test]
    fn read_filter_hints_large_community_rejects_noncanonical_values() {
        for value in [
            "65000:1",
            "65000-1-100",
            "065000:1:100",
            "65000:01:100",
            "4294967296:1:100",
            "65000:1:100:200",
        ] {
            for args in [
                vec!["rbgp", "rib", "--large-community", value, "--count"],
                vec![
                    "rbgp",
                    "rib",
                    "received",
                    "192.0.2.1",
                    "--large-community",
                    value,
                ],
                vec![
                    "rbgp",
                    "rib",
                    "advertised",
                    "192.0.2.1",
                    "--large-community",
                    value,
                ],
            ] {
                let error = match Cli::try_parse_from(&args) {
                    Ok(_) => panic!("noncanonical large community parsed: {args:?}"),
                    Err(error) => error,
                };
                assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
                assert!(
                    error.to_string().contains("invalid large community"),
                    "{args:?}: {error}"
                );
            }
        }
        for args in [
            vec!["rbgp", "rib", "--large-community", "65000:1:100"],
            vec![
                "rbgp",
                "rib",
                "received",
                "192.0.2.1",
                "--large-community",
                "0:4294967295:1",
            ],
        ] {
            Cli::try_parse_from(args).expect("canonical large community rejected");
        }
    }

    /// `ListRoutesRequest.origin_asn = 0` disables the filter server-side, so
    /// `--origin-asn 0` would list every origin instead of refusing.
    #[test]
    fn read_filter_hints_origin_asn_rejects_zero() {
        for args in [
            vec!["rbgp", "rib", "--origin-asn", "0", "--count"],
            vec!["rbgp", "rib", "received", "192.0.2.1", "--origin-asn", "0"],
            vec![
                "rbgp",
                "rib",
                "advertised",
                "192.0.2.1",
                "--origin-asn",
                "0",
            ],
        ] {
            let error = match Cli::try_parse_from(&args) {
                Ok(_) => panic!("origin ASN 0 parsed: {args:?}"),
                Err(error) => error,
            };
            assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
            assert!(
                error.to_string().contains("origin ASN 0"),
                "{args:?}: {error}"
            );
        }
        for args in [
            vec!["rbgp", "rib", "--origin-asn", "64496"],
            vec![
                "rbgp",
                "rib",
                "received",
                "192.0.2.1",
                "--origin-asn",
                "64496",
            ],
        ] {
            Cli::try_parse_from(args).expect("nonzero origin ASN rejected");
        }
    }

    /// Clap's fuzzy suggestions point at the wrong command for common
    /// spellings from other CLIs; replace the suggestion, never append a
    /// second one.
    #[test]
    fn common_wrong_subcommands_suggest_the_read_command() {
        for (wrong, expected) in [
            ("show", "use `rbgp neighbor`"),
            ("monitor", "use `rbgp watch`"),
            ("peer", "use `rbgp neighbor`"),
            ("peers", "use `rbgp neighbor`"),
            ("interface", "use `rbgp neighbor`"),
            ("interfaces", "use `rbgp neighbor`"),
            ("ls", "use `rbgp rib`"),
        ] {
            let error = match cli_command("rbgp").try_get_matches_from(["rbgp", wrong]) {
                Ok(_) => panic!("wrong subcommand parsed: {wrong}"),
                Err(error) => error,
            };
            let rendered = with_command_tip(error, &[]).to_string();
            assert!(rendered.contains(expected), "{wrong}: {rendered}");
            for stale in ["peer-group", "metrics", "flowspec"] {
                assert!(
                    !rendered.contains(stale),
                    "{wrong}: stale suggestion {stale}: {rendered}"
                );
            }
        }
    }

    #[test]
    fn a_nested_wrong_subcommand_gets_no_top_level_tip() {
        for args in [
            &["rbgp", "policy", "show"][..],
            &["rbgp", "-j", "policy", "chain", "ls"],
            &["rbgp", "config", "monitor"],
        ] {
            let error = match cli_command("rbgp").try_get_matches_from(args) {
                Ok(_) => panic!("wrong subcommand parsed: {args:?}"),
                Err(error) => error,
            };
            let before = error.to_string();
            assert_eq!(with_command_tip(error, &[]).to_string(), before, "{args:?}");
        }
    }

    #[test]
    fn changing_a_neighbor_and_a_missing_token_name_the_working_command() {
        let rendered = |args: &[&str]| match cli_command("rbgp").try_get_matches_from(args) {
            Ok(_) => panic!("parsed: {args:?}"),
            Err(error) => with_command_tip(error, &[]).to_string(),
        };
        for action in ["set", "change", "edit", "modify", "update"] {
            let text = rendered(&["rbgp", "neighbor", "192.0.2.1", action]);
            assert!(text.contains("rbgp reload"), "{text}");
            assert!(text.contains("rbgp config plan"), "{text}");
        }
        let text = rendered(&["rbgp", "neighbor", "set", "192.0.2.1", "hold-time", "30"]);
        assert!(
            text.contains("`rbgp neighbor 192.0.2.1 COMMAND`; to change"),
            "{text}"
        );
        let other = rendered(&["rbgp", "config", "set"]);
        assert!(!other.contains("rbgp reload"), "{other}");
        let apply = ["rbgp", "config", "apply", "new.toml", "--confirm-id", "a"];
        let text = rendered(&apply);
        assert!(text.contains("--expected-runtime-snapshot-token"), "{text}");
        assert!(
            text.contains("`rbgp config plan CANDIDATE` prints"),
            "{text}"
        );
    }

    #[test]
    fn empty_compare_member_is_not_a_whole_chain_comparison() {
        let args = [
            "rbgp",
            "policy",
            "compare",
            "candidate.rpol",
            "--neighbor",
            "192.0.2.1",
            "--policy",
            "new",
        ];
        assert!(Cli::try_parse_from(args).is_ok());
        let replace = args.into_iter().chain(["--replace"]);
        assert!(Cli::try_parse_from(replace.clone().chain(["old"])).is_ok());
        assert!(Cli::try_parse_from(replace.chain([""])).is_err());
    }

    #[test]
    fn test_parse_policy_list() {
        let cli = Cli::try_parse_from(["rbgp", "policy", "list"]).unwrap();
        assert!(matches!(
            cli.command,
            Command::Policy {
                action: PolicyAction::List
            }
        ));
    }

    #[test]
    fn test_parse_policy_set_requires_from_file() {
        // Missing --from-file flag should be a parse error.
        let result = Cli::try_parse_from(["rbgp", "policy", "set", "p1"]);
        assert!(result.is_err());
    }

    #[test]
    fn test_parse_policy_chain_set_import() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "policy",
            "chain",
            "set-import",
            "--neighbor",
            "10.0.0.2",
            "p1",
            "p2",
        ])
        .unwrap();
        if let Command::Policy {
            action:
                PolicyAction::Chain {
                    action: PolicyChainAction::SetImport { scope, policies },
                },
        } = cli.command
        {
            assert_eq!(scope.neighbor.as_deref(), Some("10.0.0.2"));
            assert!(!scope.global && !scope.yes);
            assert_eq!(policies, vec!["p1".to_string(), "p2".to_string()]);
        } else {
            panic!("expected Policy Chain SetImport");
        }
    }

    #[test]
    fn rib_add_delete_reject_parent_route_filters() {
        let filters: &[&[&str]] = &[
            &["--family", "ipv4_unicast"],
            &["--prefix", "203.0.113.0/24"],
            &["--prefix", "203.0.113.0/24", "--longer"],
            &["--origin-asn", "65000"],
            &["--community", "65000:100"],
            &["--large-community", "65000:1:2"],
            &["--rpki-state", "valid"],
            &["--aspa-state", "valid"],
            &["--as-path-contains", "65000"],
        ];
        for (action, tail) in [
            ("add", &["203.0.113.0/24", "--next-hop", "192.0.2.1"][..]),
            ("delete", &["203.0.113.0/24"][..]),
        ] {
            for filter in filters {
                let mut args = vec!["rbgp", "rib"];
                args.extend_from_slice(filter);
                args.push(action);
                args.extend_from_slice(tail);
                let cli = Cli::try_parse_from(&args).unwrap();
                let error = validate_rib_add_delete_route_filters(&cli.command, BINARY_NAME)
                    .unwrap_err()
                    .to_string();
                assert_eq!(
                    error,
                    format!(
                        "rib {action} does not support route filters; use `{BINARY_NAME} rib {action}`"
                    ),
                    "{args:?}"
                );
            }
        }
        let cli = Cli::try_parse_from([
            "rbgp",
            "rib",
            "add",
            "203.0.113.0/24",
            "--next-hop",
            "192.0.2.1",
        ])
        .unwrap();
        validate_rib_add_delete_route_filters(&cli.command, BINARY_NAME).unwrap();
        let cli = Cli::try_parse_from(["rbgp", "rib", "delete", "203.0.113.0/24"]).unwrap();
        validate_rib_add_delete_route_filters(&cli.command, BINARY_NAME).unwrap();
        let cli = Cli::try_parse_from([
            "rbgp",
            "rib",
            "--prefix",
            "203.0.113.0/24",
            "--explain",
            "add",
            "203.0.113.0/24",
            "--next-hop",
            "192.0.2.1",
        ])
        .unwrap();
        let error = validate_rib_add_delete_route_filters(&cli.command, BINARY_NAME)
            .unwrap_err()
            .to_string();
        assert!(error.contains("--explain is only valid"), "{error}");
    }

    #[test]
    fn flowspec_and_evpn_reject_ignored_parent_options() {
        for (args, expected) in [
            (
                vec![
                    "rbgp",
                    "flowspec",
                    "--family",
                    "ipv4_flowspec",
                    "add",
                    "--family",
                    "ipv4_flowspec",
                ],
                "put --family after flowspec add or delete; the parent --family applies only to listings",
            ),
            (
                vec![
                    "rbgp",
                    "flowspec",
                    "--family",
                    "ipv4_flowspec",
                    "delete",
                    "--family",
                    "ipv4_flowspec",
                ],
                "put --family after flowspec add or delete; the parent --family applies only to listings",
            ),
            (
                vec![
                    "rbgp",
                    "flowspec",
                    "--family",
                    "ipv4_flowspec",
                    "received",
                    "192.0.2.1",
                    "--family",
                    "ipv4_flowspec",
                ],
                "--family may be specified either before or after the route view, not both",
            ),
            (
                vec![
                    "rbgp",
                    "flowspec",
                    "--family",
                    "ipv4_flowspec",
                    "advertised",
                    "192.0.2.1",
                    "--family",
                    "ipv4_flowspec",
                ],
                "--family may be specified either before or after the route view, not both",
            ),
        ] {
            let cli = Cli::try_parse_from(&args)
                .unwrap_or_else(|error| panic!("parse failed for {args:?}: {error}"));
            let error = validate_local_command(&cli.command)
                .unwrap_err()
                .to_string();
            assert!(error.contains(expected), "{args:?}: {error}");
        }
        for args in [
            vec!["rbgp", "evpn", "--route-type", "2", "runtime"],
            vec!["rbgp", "evpn", "--neighbor", "192.0.2.1", "instances"],
            vec!["rbgp", "evpn", "--rd", "65000:100", "nexthops"],
            vec!["rbgp", "evpn", "--neighbor", "192.0.2.1", "managed-netdevs"],
            vec!["rbgp", "evpn", "--route-type", "2", "vrfs"],
            vec!["rbgp", "evpn", "--neighbor", "192.0.2.1", "diagnose"],
            vec![
                "rbgp",
                "evpn",
                "--route-type",
                "2",
                "duplicate-mac-quarantines",
            ],
            vec!["rbgp", "evpn", "--neighbor", "192.0.2.1", "es", "list"],
            vec![
                "rbgp",
                "evpn",
                "--route-type",
                "2",
                "clear-duplicate-mac",
                "--vni",
                "100",
                "--mac",
                "00:11:22:33:44:55",
            ],
            vec![
                "rbgp",
                "evpn",
                "--neighbor",
                "192.0.2.1",
                "add-mac-ip",
                "--rd",
                "65000:100",
                "--mac",
                "00:11:22:33:44:55",
                "--label",
                "100",
                "--next-hop",
                "192.0.2.1",
            ],
            vec![
                "rbgp",
                "evpn",
                "--neighbor",
                "192.0.2.1",
                "add-imet",
                "--rd",
                "65000:100",
                "--ip",
                "192.0.2.1",
                "--next-hop",
                "192.0.2.1",
            ],
            vec![
                "rbgp",
                "evpn",
                "--neighbor",
                "192.0.2.1",
                "add-ip-prefix",
                "--rd",
                "65000:100",
                "--prefix",
                "10.0.0.0/24",
                "--label",
                "200",
                "--next-hop",
                "192.0.2.1",
            ],
            vec![
                "rbgp",
                "evpn",
                "--neighbor",
                "192.0.2.1",
                "delete-mac-ip",
                "--rd",
                "65000:100",
                "--mac",
                "00:11:22:33:44:55",
            ],
            vec![
                "rbgp",
                "evpn",
                "--neighbor",
                "192.0.2.1",
                "delete-imet",
                "--rd",
                "65000:100",
                "--ip",
                "192.0.2.1",
            ],
            vec![
                "rbgp",
                "evpn",
                "--neighbor",
                "192.0.2.1",
                "delete-ip-prefix",
                "--rd",
                "65000:100",
                "--prefix",
                "10.0.0.0/24",
            ],
        ] {
            let cli = Cli::try_parse_from(&args)
                .unwrap_or_else(|error| panic!("parse failed for {args:?}: {error}"));
            let error = validate_local_command(&cli.command)
                .unwrap_err()
                .to_string();
            assert!(
                error.contains("EVPN list filters do not apply to `evpn "),
                "{args:?}: {error}"
            );
        }
    }

    #[test]
    fn local_command_validation_accepts_boundaries() {
        for args in [
            "rbgp top --interval 1",
            "rbgp top --interval 60",
            "rbgp policy chain set-import --global import-policy",
            "rbgp policy chain set-export --neighbor 10.0.0.2 export-policy fallback-policy",
            "rbgp watch --family ipv6",
            "rbgp flowspec --family ipv4_flowspec",
            "rbgp flowspec add --family ipv6_flowspec",
            "rbgp rib --family ipv4_unicast",
            "rbgp rib --family ipv4_unicast advertised 192.0.2.1",
            "rbgp rib received 192.0.2.1 --family ipv6_unicast",
            "rbgp rib --family bgpls bgpls",
            "rbgp rib --family vpnv4 vpn",
            "rbgp events --family ipv4",
            "rbgp events watch --family ipv6",
        ] {
            let cli = Cli::try_parse_from(args.split_whitespace()).unwrap();
            validate_local_command(&cli.command)
                .unwrap_or_else(|error| panic!("valid command rejected for {args}: {error}"));
        }
    }

    #[test]
    fn rib_explain_family_preserves_matching_aliases_and_selectors() {
        for (prefix, families) in [
            ("203.0.113.0/24", ["ipv4", "ipv4_unicast"]),
            ("2001:db8::/32", ["ipv6", "ipv6_unicast"]),
        ] {
            for family in std::iter::once("").chain(families) {
                let family = if family.is_empty() {
                    String::new()
                } else {
                    format!("--family {family}")
                };
                for command in [
                    format!("rib {family} --prefix {prefix} --explain"),
                    format!("rib {family} --prefix {prefix} advertised 192.0.2.1 --explain"),
                    format!("rib advertised 192.0.2.1 {family} --prefix {prefix} --explain"),
                ] {
                    let cli = Cli::try_parse_from(
                        std::iter::once("rbgp").chain(command.split_whitespace()),
                    )
                    .unwrap();
                    validate_rib_route_view_action(&cli.command).unwrap();
                    validate_local_command(&cli.command).unwrap();
                }
                for selector in [
                    "--rd 65000:100",
                    "--labeled",
                    "--source-peer 198.51.100.2 --source-path-id 0",
                ] {
                    let command = format!(
                        "rbgp rib advertised 192.0.2.1 {family} --prefix {prefix} --explain {selector}"
                    );
                    let cli = Cli::try_parse_from(command.split_whitespace()).unwrap();
                    validate_rib_route_view_action(&cli.command).unwrap();
                    validate_local_command(&cli.command).unwrap();
                }
            }
        }
    }

    #[tokio::test]
    async fn local_argument_errors_fail_before_transport() {
        for (args, expected) in [
            (
                "top --interval 0",
                "interval must be between 1 and 60 seconds",
            ),
            (
                "top --interval 61",
                "interval must be between 1 and 60 seconds",
            ),
            (
                "policy chain set-import --global",
                "set-import requires at least one policy name; use clear-import to drop the chain",
            ),
            (
                "policy chain set-export --neighbor 10.0.0.2",
                "set-export requires at least one policy name; use clear-export to drop the chain",
            ),
            (
                "policy explain --neighbor 10.0.0.2 --prefix 10.0.0.0/24 --path-id 3 --direction export",
                commands::policy::EXPLAIN_EXPORT_PATH_ID_ERROR,
            ),
            (
                "rib --family ipv6 --prefix 203.0.113.0/24 --explain",
                "--family ipv6 does not match prefix 203.0.113.0/24",
            ),
            (
                "rib advertised 192.0.2.1 --explain",
                "--explain requires --prefix with an exact CIDR",
            ),
            (
                "rib advertised 192.0.2.1 --family ipv4 --explain",
                "--explain requires --prefix with an exact CIDR",
            ),
            (
                "rib --family ipv4 --prefix 2001:db8::/32 --explain",
                "--family ipv4 does not match prefix 2001:db8::/32",
            ),
            (
                "rib --family ipv6 --prefix 203.0.113.0/24 advertised 192.0.2.1 --explain",
                "--family ipv6 does not match prefix 203.0.113.0/24",
            ),
            (
                "rib advertised 192.0.2.1 --family ipv4 --prefix 2001:db8::/32 --explain",
                "--family ipv4 does not match prefix 2001:db8::/32",
            ),
            (
                "rib --family ipv4_flowspec --prefix 203.0.113.0/24 --explain",
                "--explain does not support address family: ipv4_flowspec",
            ),
            (
                "rib advertised 192.0.2.1 --family bgpls --prefix 203.0.113.0/24 --explain",
                "--explain does not support address family: bgpls",
            ),
            ("watch --family bogus", "<unicast>"),
            ("flowspec add --family bogus", "<flowspec>"),
            ("flowspec delete --family bogus", "<flowspec>"),
            ("flowspec --family evpn", "<flowspec>"),
            ("rib --family evpn", "<unicast>"),
            (
                "rib --family ipv4_unicast add 203.0.113.0/24 --next-hop 192.0.2.1",
                "rib add does not support route filters; use `rbgp rib add`",
            ),
            (
                "rib --prefix 203.0.113.0/24 delete 203.0.113.0/24",
                "rib delete does not support route filters; use `rbgp rib delete`",
            ),
            (
                "rib --prefix 203.0.113.0/24 --explain add 203.0.113.0/24 --next-hop 192.0.2.1",
                "--explain is only valid for the default best-routes view (rib --prefix X --explain)",
            ),
            (
                "flowspec --family ipv4_flowspec add --family ipv4_flowspec",
                "put --family after flowspec add or delete; the parent --family applies only to listings",
            ),
            (
                "flowspec --family ipv4_flowspec received 192.0.2.1 --family ipv4_flowspec",
                "--family may be specified either before or after the route view, not both",
            ),
            (
                "evpn --neighbor 192.0.2.1 runtime",
                "EVPN list filters do not apply to `evpn runtime`; put its own options after the subcommand",
            ),
            ("rib --family bogus advertised 192.0.2.1", "<unicast>"),
            ("rib received 192.0.2.1 --family bogus", "<unicast>"),
            ("events --family bogus", "<unicast>"),
            ("events watch --family bogus", "<unicast>"),
        ] {
            let accepted = match expected {
                "<unicast>" => Some(output::UNICAST_FAMILIES),
                "<flowspec>" => Some(output::FLOWSPEC_FAMILIES),
                _ => None,
            };
            let family = args
                .split("--family ")
                .nth(1)
                .and_then(|rest| rest.split_whitespace().next());
            let listed = accepted.map(|accepted| {
                output::unknown_family_error(family.unwrap(), accepted).to_string()
            });
            let expected = listed.as_deref().unwrap_or(expected);
            let command = format!("rbgp --addr http://127.0.0.1:1 {args}");
            let cli = Cli::try_parse_from(command.split_whitespace()).unwrap();
            assert_eq!(
                run(cli, BINARY_NAME).await.unwrap_err().to_string(),
                expected,
                "{args} reached transport instead of local validation"
            );
        }
    }

    #[test]
    fn test_parse_neighbor_set_get() {
        let cli = Cli::try_parse_from(["rbgp", "neighbor-set", "get", "transit-peers"]).unwrap();
        if let Command::NeighborSet {
            action: NeighborSetAction::Get { name },
        } = cli.command
        {
            assert_eq!(name, "transit-peers");
        } else {
            panic!("expected NeighborSet Get");
        }
    }

    /// LAN-329 golden help guard: every subcommand list entry (`about`)
    /// at every nesting level stays one terse line; paragraphs belong
    /// in `long_about` (doc-comment text after a blank line).
    #[test]
    fn help_list_entries_are_terse_one_liners() {
        fn assert_terse(cmd: &clap::Command, path: &str) {
            for sub in cmd.get_subcommands() {
                let sub_path = format!("{path} {}", sub.get_name());
                if let Some(about) = sub.get_about() {
                    let about = about.to_string();
                    assert!(
                        !about.contains('\n'),
                        "`{sub_path}` about must be a single line, got:\n{about}"
                    );
                }
                assert_terse(sub, &sub_path);
            }
        }
        let mut cmd = cli_command(BINARY_NAME);
        cmd.build();
        assert_terse(&cmd, BINARY_NAME);
    }

    #[test]
    fn help_examples_are_parseable_and_present_in_man() {
        let mut output = Vec::new();
        generate_man(BINARY_NAME, &mut output).unwrap();
        let man = String::from_utf8(output).unwrap().replace("\\-", "-");
        for path in ["", "neighbor", "rib"] {
            for long in [false, true] {
                let mut command = cli_command(BINARY_NAME);
                let page = if path.is_empty() {
                    &mut command
                } else {
                    command.find_subcommand_mut(path).unwrap()
                };
                let help = if long {
                    page.render_long_help()
                } else {
                    page.render_help()
                }
                .to_string();
                let examples: Vec<_> = help
                    .lines()
                    .map(str::trim)
                    .filter(|line| line.starts_with("rbgp "))
                    .collect();
                assert_eq!(examples.len(), 5, "{path}: {help}");
                let section = if path.is_empty() {
                    man.split(".SH SUBCOMMANDS").next().unwrap()
                } else {
                    man.split(&format!(".SH \"RBGP {}\"", path.to_uppercase()))
                        .nth(1)
                        .unwrap()
                        .split(".SH \"RBGP ")
                        .next()
                        .unwrap()
                };
                for example in examples {
                    let cli = Cli::try_parse_from(example.split_whitespace()).unwrap();
                    validate_local_command(&cli.command).unwrap();
                    validate_rib_route_view_action(&cli.command).unwrap();
                    validate_neighbor_compare_action(&cli.command).unwrap();
                    assert!(
                        section.contains(example),
                        "{path}: {example} missing from man"
                    );
                }
            }
        }
        assert!(man.contains("0  no checks red (green and yellow warnings may be present)"));
        assert!(man.contains("2  bundle written but one or more checks are red"));
    }

    #[test]
    fn top_level_long_help_documents_exit_codes() {
        let mut command = cli_command(BINARY_NAME);
        let help = command.render_long_help().to_string();
        assert!(help.contains("Exit codes:"), "help was: {help}");
        assert!(
            help.contains("1  error (argument validation,"),
            "help was: {help}"
        );
        assert!(
            help.contains("64 parser or usage error"),
            "help was: {help}"
        );
        assert!(help.contains("config plan"), "help was: {help}");
        assert!(help.contains("config rollback"), "help was: {help}");
        assert!(help.contains("policy fmt"), "help was: {help}");
        let normalized = help.split_whitespace().collect::<Vec<_>>().join(" ");
        assert!(
            normalized.contains(
                "policy check 0 clean / 1 error or compile diagnostics / \
                 2 failing test or no tests under --fail-on-empty / \
                 3 coverage below a threshold / \
                 4 a lint denied by --deny-lints"
            ),
            "help was: {help}"
        );
        assert!(
            normalized.contains(
                "diff snapshots 0 no differences / 1 differences / \
                 2 non-comparable input or error"
            ),
            "help was: {help}"
        );
    }

    #[test]
    fn man_page_renders_exit_codes() {
        let mut output = Vec::new();
        generate_man(BINARY_NAME, &mut output).unwrap();
        let man = String::from_utf8(output).unwrap();
        assert!(
            man.contains("Exit codes:"),
            "man page must carry the exit-code list"
        );
        assert!(
            man.contains("1  error (argument validation,"),
            "man was: {man}"
        );
        assert!(man.contains("64 parser or usage error"), "man was: {man}");
    }

    /// `--neighbor` selects one peer on each of these commands.
    #[test]
    fn neighbor_flag_selects_a_peer() {
        let flag = "--neighbor";
        let cli = Cli::try_parse_from(["rbgp", "gshut", flag, "10.0.0.1"]).unwrap();
        let Command::Gshut { neighbor, .. } = cli.command else {
            panic!("expected Gshut");
        };
        assert_eq!(neighbor.as_deref(), Some("10.0.0.1"), "gshut {flag}");

        let cli = Cli::try_parse_from([
            "rbgp",
            "diff",
            "advertised",
            flag,
            "10.0.0.1",
            "--against",
            "snap.ndjson",
        ])
        .unwrap();
        let Command::Diff {
            action: DiffAction::Advertised { peer, .. },
        } = cli.command
        else {
            panic!("expected Diff Advertised");
        };
        assert_eq!(peer, vec!["10.0.0.1"], "diff advertised {flag}");

        let cli = Cli::try_parse_from([
            "rbgp",
            "policy",
            "explain",
            flag,
            "10.0.0.1",
            "--prefix",
            "10.0.0.0/24",
            "--direction",
            "import",
        ])
        .unwrap();
        let Command::Policy {
            action: PolicyAction::Explain { neighbor, .. },
        } = cli.command
        else {
            panic!("expected Policy Explain");
        };
        assert_eq!(neighbor, "10.0.0.1", "policy explain {flag}");

        let cli = Cli::try_parse_from([
            "rbgp",
            "policy",
            "stats",
            flag,
            "10.0.0.1",
            "--direction",
            "export",
        ])
        .unwrap();
        let Command::Policy {
            action: PolicyAction::Stats { neighbor, .. },
        } = cli.command
        else {
            panic!("expected Policy Stats");
        };
        assert_eq!(neighbor.as_deref(), Some("10.0.0.1"), "policy stats {flag}");

        let cli = Cli::try_parse_from(["rbgp", "rib", "vpn", flag, "10.0.0.1"]).unwrap();
        let Command::Rib {
            action: Some(RibAction::Vpn { peer, .. }),
            ..
        } = cli.command
        else {
            panic!("expected Rib Vpn");
        };
        assert_eq!(peer.as_deref(), Some("10.0.0.1"), "rib vpn {flag}");

        let cli = Cli::try_parse_from(["rbgp", "evpn", flag, "10.0.0.1"]).unwrap();
        let Command::Evpn { peer, .. } = cli.command else {
            panic!("expected Evpn");
        };
        assert_eq!(peer.as_deref(), Some("10.0.0.1"), "evpn {flag}");
    }

    /// Additive spellings: `events` and `diff snapshot` take `--neighbor`,
    /// IMET mutations take
    /// `--originator-ip`, `rib add --origin` takes names, and multi-word
    /// enum values accept the other separator.
    #[test]
    fn flag_vocabulary_aliases_parse() {
        let flag = "--neighbor";
        let cli = Cli::try_parse_from(["rbgp", "events", flag, "10.0.0.1"]).unwrap();
        let Command::Events { address, .. } = cli.command else {
            panic!("expected Events");
        };
        assert_eq!(address.as_deref(), Some("10.0.0.1"), "events {flag}");
        for sub in ["watch", "sessions", "policy", "evpn"] {
            Cli::try_parse_from(["rbgp", "events", sub, flag, "10.0.0.1"])
                .unwrap_or_else(|error| panic!("events {sub} {flag}: {error}"));
        }
        let (flag, asn_flag) = ("--neighbor", "--neighbor-asn");
        let cli = Cli::try_parse_from([
            "rbgp",
            "diff",
            "snapshot",
            "from-mrt",
            "dump.mrt",
            "--view",
            "adj-rib-out-capture",
            flag,
            "192.0.2.1",
            asn_flag,
            "64500",
        ])
        .unwrap();
        let Command::Diff {
            action:
                DiffAction::Snapshot {
                    action:
                        SnapshotAction::FromMrt {
                            peer,
                            view,
                            peer_asn,
                            ..
                        },
                },
        } = cli.command
        else {
            panic!("expected from-mrt");
        };
        assert_eq!(
            (peer.as_str(), view.as_str(), peer_asn),
            ("192.0.2.1", "adj-rib-out-capture", 64500),
            "from-mrt {flag} {asn_flag}"
        );
        let cli = Cli::try_parse_from([
            "rbgp",
            "diff",
            "snapshot",
            "from-bmp",
            "cap.bmp",
            flag,
            "192.0.2.1",
        ])
        .unwrap();
        let Command::Diff {
            action:
                DiffAction::Snapshot {
                    action: SnapshotAction::FromBmp { peer, .. },
                },
        } = cli.command
        else {
            panic!("expected from-bmp");
        };
        assert_eq!(peer, ["192.0.2.1"], "from-bmp {flag}");
        for verb in ["add-imet", "delete-imet"] {
            for flag in ["--ip", "--originator-ip"] {
                let mut args = vec!["rbgp", "evpn", verb, "--rd", "65000:1", flag, "192.0.2.9"];
                if verb == "add-imet" {
                    args.extend(["--next-hop", "192.0.2.9"]);
                }
                let cli = Cli::try_parse_from(args).unwrap();
                let (Command::Evpn {
                    action: Some(EvpnAction::AddImet { ip, .. }),
                    ..
                }
                | Command::Evpn {
                    action: Some(EvpnAction::DeleteImet { ip, .. }),
                    ..
                }) = cli.command
                else {
                    panic!("expected {verb}");
                };
                assert_eq!(ip, "192.0.2.9", "{verb} {flag}");
            }
        }
        for (value, expected) in [("igp", 0), ("EGP", 1), ("incomplete", 2), ("2", 2)] {
            let cli = Cli::try_parse_from([
                "rbgp",
                "rib",
                "add",
                "10.9.0.0/24",
                "--next-hop",
                "192.0.2.1",
                "--origin",
                value,
            ])
            .unwrap();
            let Command::Rib {
                action: Some(RibAction::Add { origin, .. }),
                ..
            } = cli.command
            else {
                panic!("expected Rib Add");
            };
            assert_eq!(origin, Some(expected), "--origin {value}");
        }
        assert!(
            Cli::try_parse_from([
                "rbgp",
                "rib",
                "add",
                "10.9.0.0/24",
                "--next-hop",
                "192.0.2.1",
                "--origin",
                "bogus",
            ])
            .is_err()
        );
        let cli = Cli::try_parse_from(["rbgp", "rib", "--rpki-state", "not_found"]).unwrap();
        let Command::Rib { rpki_state, .. } = cli.command else {
            panic!("expected Rib");
        };
        assert_eq!(rpki_state, Some(RouteRpkiState::NotFound));
        for (value, rs_client) in [
            ("rs-client", true),
            ("route_server_client", true),
            ("route_server", false),
            ("rs", false),
        ] {
            let cli = Cli::try_parse_from([
                "rbgp",
                "rpki",
                "verify-path",
                "64500",
                "--neighbor-asn",
                "64500",
                "--role",
                value,
            ])
            .unwrap_or_else(|error| panic!("--role {value}: {error}"));
            let Command::Rpki {
                action: RpkiAction::VerifyPath { role, .. },
            } = cli.command
            else {
                panic!("expected rpki verify-path");
            };
            assert!(
                matches!(
                    (role, rs_client),
                    (commands::rpki::LocalRole::RsClient, true)
                        | (commands::rpki::LocalRole::RouteServer, false)
                ),
                "--role {value} parsed as {role:?}"
            );
        }
        let cli = Cli::try_parse_from([
            "rbgp",
            "events",
            "sessions",
            "--type",
            "state_changed,peer_enabled",
        ])
        .unwrap();
        let Command::Events {
            action: Some(EventsAction::Sessions { event_types, .. }),
            ..
        } = cli.command
        else {
            panic!("expected Events Sessions");
        };
        assert_eq!(event_types, ["state_changed", "peer_enabled"]);
    }

    /// `-l` means only `--longer`; `--limit 0` is a usage error that points
    /// at `--all`; paged reads spell their size `--limit`; `rib` pairs
    /// `--limit` with `--page-token`.
    #[test]
    fn short_flag_limit_and_page_token_decisions() {
        let parse = |args: &[&str]| Cli::try_parse_from(args.iter().copied());
        assert!(parse(&["rbgp", "rib", "-p", "10.0.0.0/8", "-l"]).is_ok());
        for args in [
            &["rbgp", "events", "-l", "5"][..],
            &["rbgp", "events", "sessions", "-l", "5"],
        ] {
            assert!(parse(args).is_err(), "{args:?}");
        }

        let policy_test = [
            "policy",
            "test",
            "p.rpol",
            "--policy",
            "p",
            "--direction",
            "import",
        ];
        for base in [
            &["events"][..],
            &["events", "sessions"],
            &["events", "policy"],
            &["events", "evpn"],
            &policy_test,
        ] {
            let with = |extra: &[&str]| {
                let mut args = vec!["rbgp"];
                args.extend(base);
                args.extend(extra);
                Cli::try_parse_from(args)
            };
            let error = with(&["--limit", "0"]).err().expect("--limit 0 must fail");
            assert!(error.to_string().contains("--all"), "{base:?}: {error}");
            assert!(with(&["--all"]).is_ok(), "{base:?} --all");
            assert!(with(&["--limit", "5"]).is_ok(), "{base:?} --limit 5");
            assert!(with(&["--all", "--limit", "5"]).is_err(), "{base:?}");
        }
        assert_eq!(events_limit(None, false), 100);
        assert_eq!(events_limit(Some(5), false), 5);
        assert_eq!(events_limit(None, true), 0);

        let flag = "--limit";
        let Command::Evpn {
            action: Some(EvpnAction::Received(args)),
            ..
        } = parse(&["rbgp", "evpn", "received", "192.0.2.1", flag, "5"])
            .unwrap()
            .command
        else {
            panic!("expected evpn received");
        };
        assert_eq!(args.page_size, 5, "evpn {flag}");
        let Command::Rib {
            action: Some(RibAction::Fib { page_size, .. }),
            ..
        } = parse(&["rbgp", "rib", "fib", flag, "5"]).unwrap().command
        else {
            panic!("expected rib fib");
        };
        assert_eq!(page_size, Some(5), "fib {flag}");
        let Command::Evpn {
            action: Some(EvpnAction::Received(args)),
            ..
        } = parse(&["rbgp", "evpn", "received", "192.0.2.1"])
            .unwrap()
            .command
        else {
            panic!("expected evpn received");
        };
        assert_eq!(
            args.page_size, 100,
            "omitted --limit keeps the 100-row page"
        );
        assert!(parse(&["rbgp", "evpn", "received", "192.0.2.1", "--limit", "0"]).is_err());
        assert!(parse(&["rbgp", "rib", "fib", "--limit", "0"]).is_err());

        let view_check =
            |args: &[&str]| validate_rib_route_view_action(&parse(args).unwrap().command);
        for args in [
            &["rbgp", "rib", "--limit", "5", "--page-token", "t"][..],
            &[
                "rbgp",
                "rib",
                "received",
                "192.0.2.1",
                "--limit",
                "5",
                "--page-token",
                "t",
            ],
            &[
                "rbgp",
                "rib",
                "--limit",
                "5",
                "advertised",
                "192.0.2.1",
                "--page-token",
                "t",
            ],
        ] {
            view_check(args).unwrap_or_else(|error| panic!("{args:?}: {error}"));
        }
        for (args, message) in [
            (
                &["rbgp", "rib", "--page-token", "t"][..],
                "requires --limit",
            ),
            (
                &["rbgp", "rib", "received", "192.0.2.1", "--page-token", "t"],
                "requires --limit",
            ),
            (
                &[
                    "rbgp",
                    "rib",
                    "--page-token",
                    "t",
                    "advertised",
                    "192.0.2.1",
                    "--limit",
                    "5",
                    "--page-token",
                    "u",
                ],
                "either before or after",
            ),
            (&["rbgp", "rib", "--page-token", "t", "fib"], "only valid"),
        ] {
            let error = view_check(args).unwrap_err().to_string();
            assert!(error.contains(message), "{args:?}: {error}");
        }
        // JSON-lines continues a limited walk from its end record's token.
        for view in [
            &[][..],
            &["received", "192.0.2.1"],
            &["advertised", "192.0.2.1"],
        ] {
            let mut args = vec!["rbgp", "--json-lines", "rib"];
            args.extend(view);
            args.extend(["--limit", "5", "--page-token", "t"]);
            let cli = parse(&args).unwrap();
            validate_json_lines(&cli).unwrap_or_else(|error| panic!("{args:?}: {error}"));
            validate_rib_route_view_action(&cli.command)
                .unwrap_or_else(|error| panic!("{args:?}: {error}"));
            args.truncate(args.len() - 4);
            args.extend(["--page-token", "t"]);
            let error = view_check(&args).unwrap_err().to_string();
            assert!(error.contains("requires --limit"), "{args:?}: {error}");
        }
    }

    /// Tree-wide flag vocabulary guard (see the CLI conventions block).
    /// Fails when one short flag maps to two long names, when a
    /// peer-selecting flag (`--neighbor` or `--address` in any spelling) is
    /// not canonical `--neighbor`, when any flag or subcommand name or alias
    /// is a removed spelling (`REMOVED_SPELLINGS`), when one flag
    /// name carries two different defaults, when a
    /// `--limit` accepts 0 (everything is `--all`), or when a
    /// `--page-token` has no `--limit` beside it.
    #[test]
    fn flag_vocabulary_is_consistent() {
        use std::collections::{BTreeMap, BTreeSet};

        type Seen = BTreeMap<String, BTreeSet<String>>;
        fn walk(
            cmd: &clap::Command,
            path: &str,
            shorts: &mut Seen,
            defaults: &mut Seen,
            problems: &mut Vec<String>,
        ) {
            let has_long = |name: &str| cmd.get_arguments().any(|arg| arg.get_long() == Some(name));
            if has_long("page-token") && !has_long("limit") {
                problems.push(format!("`{path} --page-token` must pair with `--limit`"));
            }
            for arg in cmd.get_arguments() {
                let Some(long) = arg.get_long() else {
                    continue;
                };
                if let Some(short) = arg.get_short() {
                    shorts
                        .entry(short.to_string())
                        .or_default()
                        .insert(long.to_string());
                }
                let default = arg
                    .get_default_values()
                    .iter()
                    .map(|value| value.to_string_lossy())
                    .collect::<Vec<_>>()
                    .join(",");
                if !default.is_empty() {
                    defaults
                        .entry(long.to_string())
                        .or_default()
                        .insert(default);
                }
                let aliases = arg.get_all_aliases().unwrap_or_default();
                let names = || std::iter::once(long).chain(aliases.iter().copied());
                for name in names() {
                    let flag = format!("--{name}");
                    if let Some((_, replacement)) = REMOVED_SPELLINGS
                        .iter()
                        .find(|(removed, _)| *removed == flag)
                    {
                        problems.push(format!(
                            "`{path} --{long}` spells the removed `{flag}`; use `{replacement}` \
                             with no alias"
                        ));
                    }
                }
                let selects_peer = names().any(|name| matches!(name, "neighbor" | "address"));
                if selects_peer && long != "neighbor" {
                    problems.push(format!(
                        "`{path} --{long}` selects a peer: use long = \"neighbor\""
                    ));
                }
                // Probe this flag's own value parser in isolation.
                let accepts_zero = || {
                    clap::Command::new("probe")
                        .arg(
                            clap::Arg::new("limit")
                                .long("limit")
                                .value_parser(arg.get_value_parser().clone()),
                        )
                        .try_get_matches_from(["probe", "--limit", "0"])
                        .is_ok()
                };
                if long == "limit" && accepts_zero() {
                    problems.push(format!(
                        "`{path} --limit` accepts 0; spell everything as `--all`"
                    ));
                }
            }
            for sub in cmd.get_subcommands() {
                let sub_path = format!("{path} {}", sub.get_name());
                for name in std::iter::once(sub.get_name()).chain(sub.get_all_aliases()) {
                    if let Some((_, replacement)) = REMOVED_SPELLINGS
                        .iter()
                        .find(|(removed, _)| *removed == name)
                    {
                        problems.push(format!(
                            "`{sub_path}` spells the removed `{name}`; use `{replacement}` \
                             with no alias"
                        ));
                    }
                }
                walk(sub, &sub_path, shorts, defaults, problems);
            }
        }

        let mut cmd = cli_command(BINARY_NAME);
        cmd.build();
        let (mut shorts, mut defaults, mut problems) = (Seen::new(), Seen::new(), Vec::new());
        walk(&cmd, BINARY_NAME, &mut shorts, &mut defaults, &mut problems);
        for (kind, seen) in [("short flag", &shorts), ("default of", &defaults)] {
            for (name, values) in seen.iter().filter(|(_, values)| values.len() > 1) {
                problems.push(format!("{kind} `{name}` has conflicting values {values:?}"));
            }
        }
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    #[test]
    fn policy_stats_partial_flag_requires_fleet_selection() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "policy",
            "stats",
            "--direction",
            "import",
            "--allow-partial",
        ])
        .unwrap();
        assert!(matches!(
            cli.command,
            Command::Policy {
                action: PolicyAction::Stats {
                    allow_partial: true,
                    ..
                }
            }
        ));
        let flag = "--neighbor";
        let error = Cli::try_parse_from([
            "rbgp",
            "policy",
            "stats",
            "--direction",
            "both",
            "--allow-partial",
            flag,
            "192.0.2.1",
        ])
        .err()
        .unwrap();
        assert_eq!(error.kind(), clap::error::ErrorKind::ArgumentConflict);
    }

    /// `policy stats` and `policy explain` used to default to opposite
    /// directions, so both now require `--direction`; `both` stays a
    /// `policy stats` value only.
    #[test]
    fn policy_direction_is_required_and_keeps_its_values() {
        let base = [
            "rbgp",
            "policy",
            "explain",
            "--neighbor",
            "10.0.0.1",
            "--prefix",
            "10.0.0.0/24",
        ];
        let direction_of = |cli: Cli| {
            let Command::Policy {
                action: PolicyAction::Explain { direction, .. },
            } = cli.command
            else {
                panic!("expected Policy Explain");
            };
            direction
        };
        for command in [&base[..], &["rbgp", "policy", "stats"][..]] {
            let error = Cli::try_parse_from(command)
                .err()
                .expect("--direction is required");
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::MissingRequiredArgument
            );
            assert!(error.to_string().contains("--direction"), "{error}");
        }
        for direction in ["import", "export", "both"] {
            Cli::try_parse_from(["rbgp", "policy", "stats", "--direction", direction])
                .unwrap_or_else(|error| panic!("stats --direction {direction}: {error}"));
        }
        for direction in ["import", "export"] {
            let cli = Cli::try_parse_from(base.into_iter().chain(["--direction", direction]))
                .unwrap_or_else(|error| panic!("--direction {direction}: {error}"));
            assert_eq!(direction_of(cli), direction);
        }
        assert!(
            Cli::try_parse_from(base.into_iter().chain(["--direction", "both"])).is_err(),
            "explain has no `both` direction"
        );
        // `--path-id` with export parses; the rejection is a local
        // argument error (see `local_argument_errors_fail_before_transport`).
        Cli::try_parse_from(
            base.into_iter()
                .chain(["--path-id", "3", "--direction", "export"]),
        )
        .unwrap();
    }

    /// `--remote-asn` sets the remote AS on both `add` commands.
    #[test]
    fn remote_asn_flag_sets_the_remote_as() {
        let flag = "--remote-asn";
        let cli =
            Cli::try_parse_from(["rbgp", "neighbor", "10.0.0.1", "add", flag, "65001"]).unwrap();
        let Command::Neighbor {
            action: Some(NeighborAction::Add { asn, .. }),
            ..
        } = cli.command
        else {
            panic!("expected Neighbor Add");
        };
        assert_eq!(
            asn,
            commands::neighbor::RemoteAsnArg::Number(65001),
            "neighbor add {flag}"
        );

        let cli = Cli::try_parse_from([
            "rbgp",
            "dynamic-neighbor",
            "add",
            "10.0.0.0/24",
            "--peer-group",
            "edge",
            flag,
            "65001",
        ])
        .unwrap();
        let Command::DynamicNeighbor {
            action: DynamicNeighborAction::Add { asn, .. },
        } = cli.command
        else {
            panic!("expected DynamicNeighbor Add");
        };
        assert_eq!(asn, 65001, "dynamic-neighbor add {flag}");
    }

    /// ADR-0122 L1: config candidates are positional, while JSON CRUD keeps
    /// its separate `--from-file` contract.
    #[test]
    fn config_candidate_is_positional() {
        // Load-bearing: removing the positional CANDIDATE or making it optional
        // changes one of these parse results.
        for args in [
            vec!["rbgp", "config", "diff", "candidate.toml"],
            vec!["rbgp", "config", "plan", "candidate.toml"],
            vec![
                "rbgp",
                "config",
                "apply",
                "candidate.toml",
                "--expected-runtime-snapshot-token",
                "kv1:old:1",
            ],
        ] {
            assert!(Cli::try_parse_from(args).is_ok());
        }

        assert!(Cli::try_parse_from(["rbgp", "config", "diff"]).is_err());
    }

    #[tokio::test]
    async fn run_config_diff_without_candidate_or_history_reports_argument_error() {
        let server = spawn_mock_server(None).await;
        let connection = crate::connection::connect(&server.addr, None)
            .await
            .unwrap();
        let mut cli = Cli::try_parse_from(["rbgp", "config", "history"]).unwrap();
        cli.command = Command::Config {
            action: ConfigAction::Diff {
                candidate: None,
                history: None,
            },
        };
        let error = run_config(cli, connection, None).await.unwrap_err();
        assert_eq!(
            error.to_string(),
            "config diff requires a candidate or --history"
        );
    }

    #[test]
    fn config_diff_history_requires_one_positive_index_or_candidate() {
        for index in [1, u32::MAX] {
            let cli =
                Cli::try_parse_from(["rbgp", "config", "diff", "--history", &index.to_string()])
                    .unwrap();
            assert!(matches!(
                cli.command,
                Command::Config {
                    action: ConfigAction::Diff { candidate: None, history: Some(parsed) }
                } if parsed == index
            ));
        }
        for args in [
            vec!["rbgp", "config", "diff"],
            vec!["rbgp", "config", "diff", "--history"],
            vec!["rbgp", "config", "diff", "--history", "0"],
            vec!["rbgp", "config", "diff", "--history", "-1"],
            vec!["rbgp", "config", "diff", "--history", "4294967296"],
            vec!["rbgp", "config", "diff", "--history", "not-an-index"],
            vec!["rbgp", "config", "diff", "candidate.toml", "--history", "1"],
            vec!["rbgp", "config", "diff", "--history", "1", "candidate.toml"],
        ] {
            assert!(Cli::try_parse_from(&args).is_err(), "{args:?}");
        }
    }

    #[test]
    fn test_parse_peer_group_attach() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "peer-group",
            "attach",
            "10.0.0.2",
            "--group",
            "transit",
        ])
        .unwrap();
        if let Command::PeerGroup {
            action: PeerGroupAction::Attach { address, group },
        } = cli.command
        {
            assert_eq!(address, "10.0.0.2");
            assert_eq!(group, "transit");
        } else {
            panic!("expected PeerGroup Attach");
        }
    }

    #[test]
    fn test_parse_rpki_validate() {
        let cli = Cli::try_parse_from([
            "rbgp",
            "--json",
            "rpki",
            "validate",
            "192.0.2.0/24",
            "64496",
        ])
        .unwrap();
        assert!(cli.json);
        assert!(matches!(
            cli.command,
            Command::Rpki {
                action: RpkiAction::Validate {
                    ref prefix,
                    origin_asn: 64_496,
                },
            } if prefix == "192.0.2.0/24"
        ));
    }

    #[test]
    fn pager_support_is_limited_to_human_unicast_route_lists() {
        for args in [
            "rbgp rib",
            "rbgp rib received 192.0.2.1 --limit 10",
            "rbgp rib advertised 192.0.2.1 --age",
        ] {
            let cli = Cli::try_parse_from(args.split_ascii_whitespace()).unwrap();
            assert!(pager_supported(&cli.command), "{args}");
        }
        for args in [
            "rbgp rib --count",
            "rbgp rib received 192.0.2.1 --rejected",
            "rbgp rib received 192.0.2.1 --pre-policy",
            "rbgp rib advertised 192.0.2.1 --count",
            "rbgp rib blackholes",
            "rbgp top",
        ] {
            let cli = Cli::try_parse_from(args.split_ascii_whitespace()).unwrap();
            assert!(!pager_supported(&cli.command), "{args}");
        }
    }

    #[test]
    fn pager_modes_parse_and_invalid_spelling_is_rejected() {
        for (value, expected) in [
            ("auto", PagerMode::Auto),
            ("always", PagerMode::Always),
            ("never", PagerMode::Never),
        ] {
            let cli = Cli::try_parse_from(["rbgp", "--pager", value, "rib"]).unwrap();
            assert_eq!(cli.pager, expected);
        }
        assert!(Cli::try_parse_from(["rbgp", "--pager", "sometimes", "rib"]).is_err());
        assert_eq!(
            Cli::try_parse_from(["rbgp", "rib"]).unwrap().pager,
            PagerMode::Auto
        );
    }
    #[test]
    fn family_page_cli_accepts_filters_after_view_and_rejects_invalid_values() {
        for args in [
            vec![
                "rbgp",
                "rib",
                "vpn",
                "received",
                "192.0.2.1",
                "--rd",
                "65000:1",
                "--prefix",
                "10.0.0.0/24",
                "--limit",
                "1",
            ],
            vec![
                "rbgp",
                "rib",
                "labeled",
                "advertised",
                "192.0.2.1",
                "-a",
                "labeled-v4",
                "--limit",
                "1000",
            ],
            vec![
                "rbgp",
                "rib",
                "rtc",
                "received",
                "192.0.2.1",
                "--origin-as",
                "0",
                "--route-target",
                "RT:65000:1",
            ],
            vec![
                "rbgp",
                "evpn",
                "best",
                "--mac",
                "00:11:22:33:44:55",
                "--esi",
                "00:01:02:03:04:05:06:07:08:09",
                "--vni",
                "16777215",
            ],
        ] {
            assert!(Cli::try_parse_from(args).is_ok());
        }
        for args in [
            vec![
                "rbgp",
                "rib",
                "vpn",
                "received",
                "192.0.2.1",
                "--limit",
                "0",
            ],
            vec![
                "rbgp",
                "rib",
                "labeled",
                "advertised",
                "192.0.2.1",
                "--limit",
                "1001",
            ],
            vec!["rbgp", "rib", "vpn", "--rd", "bad"],
            vec!["rbgp", "rib", "vpn", "--prefix", "10.0.0.1/24"],
            vec!["rbgp", "rib", "labeled", "--prefix", "2001:db8::1/64"],
            vec!["rbgp", "evpn", "best", "--mac", "bad"],
            vec!["rbgp", "evpn", "best", "--esi", "bad"],
            vec!["rbgp", "evpn", "best", "--vni", "16777216"],
        ] {
            assert!(Cli::try_parse_from(args).is_err());
        }
    }

    #[test]
    fn family_page_peer_arguments_validate_ip_and_scope() {
        for family in ["vpn", "labeled", "rtc"] {
            for view in ["received", "advertised"] {
                for peer in ["192.0.2.1", "2001:db8::1", "fe80::1%eth0"] {
                    assert!(
                        Cli::try_parse_from(["rbgp", "rib", family, view, peer]).is_ok(),
                        "{family} {view} {peer}",
                    );
                }
                for peer in [
                    "invalid",
                    "192.0.2.1%eth0",
                    "2001:db8::1%eth0",
                    "fe80::1%",
                    "fe80::1%eth0%other",
                ] {
                    let Err(error) = Cli::try_parse_from(["rbgp", "rib", family, view, peer])
                    else {
                        panic!("malformed peer must fail argument parsing");
                    };
                    assert_eq!(error.kind(), clap::error::ErrorKind::ValueValidation);
                    assert!(error.to_string().contains("expected a peer IP address"));
                }
            }
        }
    }

    /// One spelling per enum value (see the CLI conventions block): fails
    /// when any flag's possible values, aliases included, hold two
    /// spellings that differ only in `-` vs `_`, or when a `--family` flag
    /// accepts a removed case spelling.
    #[test]
    fn enum_values_have_one_spelling() {
        fn walk(cmd: &clap::Command, path: &str, problems: &mut Vec<String>) {
            for arg in cmd.get_arguments() {
                let flag = arg.get_long().unwrap_or(arg.get_id().as_str());
                let mut seen = std::collections::BTreeMap::<String, String>::new();
                for value in arg.get_possible_values() {
                    for spelling in value.get_name_and_aliases() {
                        if let Some(other) =
                            seen.insert(spelling.replace('-', "_"), spelling.to_owned())
                        {
                            problems.push(format!(
                                "`{path} --{flag}` accepts both `{other}` and `{spelling}`"
                            ));
                        }
                    }
                }
                let accepts = |value: &str| {
                    clap::Command::new("probe")
                        .arg(
                            clap::Arg::new("family")
                                .long("family")
                                .value_parser(arg.get_value_parser().clone()),
                        )
                        .try_get_matches_from(["probe", "--family", value])
                        .is_ok()
                };
                if flag == "family" && accepts("ipv4-unicast") {
                    problems.push(format!(
                        "`{path} --family` accepts `ipv4-unicast`; use value_parser = family_value"
                    ));
                }
            }
            for sub in cmd.get_subcommands() {
                walk(sub, &format!("{path} {}", sub.get_name()), problems);
            }
        }

        let mut cmd = cli_command(BINARY_NAME);
        cmd.build();
        let mut problems = Vec::new();
        walk(&cmd, BINARY_NAME, &mut problems);
        assert!(problems.is_empty(), "{}", problems.join("\n"));
    }

    #[test]
    fn removed_case_spellings_name_the_accepted_spelling() {
        assert_eq!(family_value("ipv4"), Ok("ipv4".to_owned()));
        assert_eq!(family_value("labeled-v4"), Ok("labeled-v4".to_owned()));
        // An unknown value keeps the command's own error and exit code.
        assert_eq!(family_value("bogus-family"), Ok("bogus-family".to_owned()));
        for (removed, accepted) in [
            ("ipv4-unicast", "ipv4_unicast"),
            ("ipv6-unicast", "ipv6_unicast"),
            ("ipv4-flowspec", "ipv4_flowspec"),
            ("ipv6-flowspec", "ipv6_flowspec"),
            ("l3vpn-ipv4-flowspec", "l3vpn_ipv4_flowspec"),
            ("l3vpn-ipv6-flowspec", "l3vpn_ipv6_flowspec"),
            ("bgp-ls", "bgp_ls"),
            ("bgpls-vpn", "bgpls_vpn"),
            ("bgp-ls-vpn", "bgp_ls_vpn"),
            ("linkstate-vpn", "linkstate_vpn"),
            ("vpn-ipv4", "vpn_ipv4"),
            ("vpn-ipv6", "vpn_ipv6"),
            ("labeled_v4", "labeled-v4"),
            ("labeled_v6", "labeled-v6"),
        ] {
            assert_eq!(
                family_value(removed),
                Err(format!("`{removed}` was removed; use `{accepted}`"))
            );
        }
        assert_eq!(
            ignore_attribute_value("local-pref"),
            Err("`local-pref` was removed; use `local_pref`".to_owned())
        );
        assert_eq!(
            snapshot_view_value("adj_rib_in"),
            Err("`adj_rib_in` was removed; use `adj-rib-in`".to_owned())
        );
        let Err(error) = Cli::try_parse_from(["rbgp", "events", "watch", "--type", "best-changed"])
        else {
            panic!("best-changed must fail parsing");
        };
        assert_eq!(error.kind(), clap::error::ErrorKind::InvalidValue);
        assert!(
            error
                .to_string()
                .contains("`best-changed` was removed; use `best_changed`")
        );
    }

    #[test]
    fn main_argument_validators_cover_remaining_reachable_branches() {
        assert_eq!(
            parse_limit_or_all("x").unwrap_err(),
            "limit must be a positive integer"
        );
        assert_eq!(
            parse_origin_asn("x").unwrap_err(),
            "origin ASN must be an unsigned 32-bit integer"
        );
        assert_eq!(
            family_cli_scope(
                Some(FamilyRibViewAction::Received {
                    peer: "192.0.2.1".to_string(),
                }),
                Some("192.0.2.2".to_string())
            )
            .unwrap_err()
            .to_string(),
            "peer views use a positional neighbor, not --neighbor"
        );
        assert_eq!(
            resolve_family(&Some("bogus".to_string()), &[])
                .unwrap_err()
                .to_string(),
            format!(
                "unknown address family: bogus; expected one of: {}",
                output::accepted_family_names(&[])
            )
        );
        assert!(
            merge_scoped_option("--prefix", Some("a"), Some("b"))
                .unwrap_err()
                .to_string()
                .contains(
                    "--prefix may be specified either before or after the route view, not both"
                )
        );
        assert_eq!(
            validate_explain_family(Some("bogus"), Some("203.0.113.0/24"))
                .unwrap_err()
                .to_string(),
            "unknown address family: bogus; expected one of: ipv4_unicast (ipv4), ipv6_unicast (ipv6)"
        );

        for (args, expected) in [
            (
                &[
                    "rbgp",
                    "rib",
                    "--prefix",
                    "203.0.113.0/24",
                    "--explain",
                    "received",
                    "192.0.2.1",
                ][..],
                "--explain is only valid for the default best-routes view (rib --prefix X --explain)",
            ),
            (
                &["rbgp", "rib", "advertised", "192.0.2.1", "--longer"][..],
                "--longer requires --prefix",
            ),
            (
                &[
                    "rbgp",
                    "rib",
                    "--prefix",
                    "203.0.113.0/24",
                    "--explain",
                    "advertised",
                    "192.0.2.1",
                ][..],
                "--explain is only valid for the default best-routes view (rib --prefix X --explain)",
            ),
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert_eq!(
                validate_rib_route_view_action(&cli.command)
                    .unwrap_err()
                    .to_string(),
                expected,
                "{args:?}"
            );
        }

        let cli = Cli::try_parse_from([
            "rbgp",
            "rib",
            "--count",
            "received",
            "192.0.2.1",
            "--pre-policy",
        ])
        .unwrap();
        assert_eq!(
            validate_rib_count_action(&cli.command)
                .unwrap_err()
                .to_string(),
            "--count cannot be combined with --pre-policy"
        );

        let cli = Cli::try_parse_from(["rbgp", "evpn", "--route-type", "2", "best"]).unwrap();
        assert_eq!(
            validate_local_command(&cli.command)
                .unwrap_err()
                .to_string(),
            "put best-view filters after evpn best"
        );
        for args in [
            [
                "rbgp",
                "flowspec",
                "received",
                "192.0.2.1",
                "--family",
                "bogus",
            ],
            [
                "rbgp",
                "flowspec",
                "advertised",
                "192.0.2.1",
                "--family",
                "bogus",
            ],
        ] {
            let cli = Cli::try_parse_from(args).unwrap();
            assert_eq!(
                validate_local_command(&cli.command)
                    .unwrap_err()
                    .to_string(),
                format!(
                    "unknown address family: bogus; expected one of: {}",
                    output::accepted_family_names(output::FLOWSPEC_FAMILIES)
                ),
                "{args:?}"
            );
        }
    }

    #[test]
    fn neighbor_add_and_delete_help_explain_position_and_canonical_rewrite() {
        use clap::CommandFactory as _;
        let mut command = Cli::command();
        let neighbor = command.find_subcommand_mut("neighbor").unwrap();
        for (action, syntax) in [
            ("add", "rbgp neighbor ADDRESS add --remote-asn ASN"),
            ("delete", "rbgp neighbor ADDRESS delete"),
        ] {
            let mut sub = neighbor.find_subcommand_mut(action).unwrap().clone();
            let help = sub.render_long_help().to_string();
            assert!(help.contains(syntax), "{action} help was: {help}");
            assert!(
                help.contains("Persists by writing the config file canonically"),
                "{action} help was: {help}"
            );
            assert!(
                help.contains("comes before the subcommand"),
                "{action} help was: {help}"
            );
        }
    }
}
