//! `rbgp doctor`: live red/green triage checks plus one redacted
//! `rustbgpd-doctor-<ts>.tar.gz` support bundle.
//!
//! Hard rules: the raw daemon config file is never copied (the config
//! section is the daemon's own secret-redacted `GetEffectiveConfig`
//! dump) and no bearer-token material is collected. Log collection is
//! opt-in via `--log-file`; the daemon logs to stdout/journald and the
//! manifest records that instead of shelling out to journalctl.

mod events;
mod evidence;
mod flowspec;
mod history;
mod inputs;

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs;
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use serde::Serialize;

use crate::commands::config::confirmation_status_label;
use crate::commands::fib_table::{lookup_notes, table_id_label};
use crate::commands::watch::bgp_event_json_value;
use crate::connection::{
    Connection, EFFECTIVE_CONFIG_RPC_TIMEOUT, LocalProcess, READ_RPC_TIMEOUT, proc_start_ticks,
    rpc_with_timeout,
};
use crate::credential_file::{
    DaemonIdentity, RuntimeStateAncestorVerdict, judge_runtime_state_ancestor,
};
use crate::error::CliError;
use crate::output::{self, JsonNeighbor, outln};
use crate::proto::control_service_client::ControlServiceClient;
use crate::proto::global_service_client::GlobalServiceClient;
use crate::proto::policy_service_client::PolicyServiceClient;
use crate::proto::rpki_service_client::RpkiServiceClient;
use crate::proto::{
    BfdSession, BfdSessionState, ConfigTransactionConfirmationStatus,
    ConfigTransactionStatusResponse, GetBfdSessionsRequest, GetConfigTransactionStatusRequest,
    GetEffectiveConfigRequest, GetGlobalRequest, GetLastSighupReloadRequest,
    GetLastSighupReloadResponse, GetValidationPolicyPostureRequest,
    GetValidationPolicyPostureResponse, HealthRequest, ListDynamicNeighborsRequest,
    ListFibRoutesRequest, ListFibRoutesResponse, ListFibTablesRequest, ListNeighborsRequest,
    ListPolicyEventsRequest, ListRpkiCachesRequest, ListRpkiCachesResponse,
    ListSessionEventsRequest, MetricsRequest, ValidationPolicyDimensionPosture,
    ValidationPolicyDisposition,
};

/// Bounded recent slice pulled from each event history for triage. The
/// daemon clamps to its own 4096-event ceiling; this keeps the bundle small.
const EVENT_HISTORY_LIMIT: u32 = 256;

/// Keys in the shipped `BgpEvent` JSON whose values are free text that
/// could echo operator/peer-supplied strings (e.g. RFC 9003 shutdown
/// reasons). Redacted the same way `tcp_ao_detail`/metrics are.
const EVENT_FREE_TEXT_KEYS: &[&str] = &["summary", "reason", "shutdown_reason", "target"];

/// A non-Established peer with a retained transition older than this is
/// red, not merely "settling". Missing history cannot prove the age.
const STUCK_PEER_SECS: u64 = 120;

/// Investigation policy, not a bound on legitimate registration deferral.
const OUTBOUND_REGISTRATION_GRACE_SECS: u64 = 300;

/// Twice the default `slow_peer_duration`. This measures pending time,
/// not retries: a paged reload or restart hold can also keep a peer pending.
const OUTBOUND_RESYNC_WARN_SECS: u64 = 60;

/// Fallback causes from the fixed recovery caps or allocation failure; the
/// fourth cause, `missing_proof`, is an ordinary missed delivery.
const UPDATE_GROUP_RECOVERY_LIMIT_CAUSES: [&str; 3] =
    ["peer_limit", "daemon_limit", "allocation_failure"];

/// Established peers that have flapped at least this often get an
/// additional check. It is red only when retained history also proves
/// recent instability; the counter itself covers the daemon lifetime.
const FLAP_REPORT_THRESHOLD: u64 = 5;

/// A retained session loss within this window correlates a high lifetime
/// flap count with instability that is still current.
const RECENT_FLAP_SECS: u64 = 120;

/// Daemon soft `nofile` limits below this are flagged: each peer costs
/// sockets plus per-session file handles, and the systemd default of
/// 1024 exhausts quickly at scale.
const NOFILE_SOFT_MIN: u64 = 4096;

/// Number of lines tailed from `--log-file` into `logs/tail-1000.jsonl`.
const LOG_TAIL_LINES: usize = 1000;

/// Most bytes read from a seekable `--log-file` for the tail.
const LOG_TAIL_MAX_BYTES: u64 = 4 * 1024 * 1024;

/// At most this many panic reports are swept into `crashes/` and each is
/// size-capped, so a pathological crash directory cannot bloat the bundle.
const MAX_CRASH_REPORTS: usize = 10;
const MAX_CRASH_BYTES: u64 = 64 * 1024;

/// Where the daemon keeps runtime state when the effective config is not
/// available (daemon down). Mirrors the config default.
const DEFAULT_STATE_DIR: &str = "/var/lib/rustbgpd";

/// Daemon config file default, mirrored from the daemon's CLI. Used as
/// the probe-target source when the daemon (and thus its effective-config
/// RPC) is down and no local daemon process names another path.
const DEFAULT_CONFIG_PATH: &str = "/etc/rustbgpd/config.toml";

/// Per-endpoint TCP probe budget. Every first-deploy probe is bounded by
/// this so a config full of dead endpoints cannot hang doctor.
const PROBE_TIMEOUT_SECS: u64 = 2;

/// Pause before the single `GetHealth` retry after an `UNAVAILABLE` reply.
/// The daemon returns `UNAVAILABLE` when a core actor misses the 200 ms
/// readiness deadline, which happens in the short tail of a reload while the
/// actors drain post-commit work; a second attempt a second later separates
/// that transient from an actor that stays unresponsive.
const HEALTH_RETRY_DELAY: Duration = Duration::from_secs(1);

/// Free-space thresholds for `runtime_state_dir` and the config folder:
/// below WARN the check is yellow, below FAIL it is red (journal,
/// crash-report or config writes are about to start failing).
const STATE_DIR_DISK_WARN_BYTES: u64 = 1024 * 1024 * 1024;
const STATE_DIR_DISK_FAIL_BYTES: u64 = 100 * 1024 * 1024;

pub(crate) struct DoctorOptions<'a> {
    /// Bundle output path. Defaults to `rustbgpd-doctor-<unix-seconds>.tar.gz`
    /// in the first directory that can store the complete bundle.
    pub output: Option<&'a Path>,
    /// Daemon log file to tail into the bundle (the daemon itself logs to
    /// stdout/journald; only an operator-named file is ever read).
    pub log_file: Option<&'a Path>,
    pub daemon_address: &'a str,
    pub token_file_configured: bool,
    pub json: bool,
    /// `--pre-upgrade CONFIG`: add the read-only pre-upgrade checks against
    /// the config file the upgraded daemon will boot.
    pub pre_upgrade: Option<&'a Path>,
}

#[derive(Debug, Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum CheckStatus {
    Ok,
    Warn,
    Fail,
}

#[derive(Debug, Serialize)]
struct Check {
    name: String,
    status: CheckStatus,
    detail: String,
}

impl Check {
    fn human_text(&self) -> String {
        use owo_colors::{OwoColorize, Stream::Stdout};
        let marker = match self.status {
            CheckStatus::Ok => format!("  {}", "ok".if_supports_color(Stdout, |s| s.green())),
            CheckStatus::Warn => {
                format!("{}", "warn".if_supports_color(Stdout, |s| s.yellow()))
            }
            CheckStatus::Fail => format!("{}", "FAIL".if_supports_color(Stdout, |s| s.red())),
        };
        if self.name.starts_with("evpn.es.")
            || (self.name.starts_with("rpki.cache.") && self.name.ends_with(".record_limit"))
        {
            return format!("{marker}  {}: {}", self.name, self.detail);
        }
        format!("{marker}  {}", self.detail)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum SessionHistoryEvidence {
    /// The history RPC failed, so even the bounded recent window is unknown.
    Unavailable,
    /// The history RPC succeeded. Timestamps and administrative state may
    /// still be absent because the 256-event fleet-wide window did not retain
    /// this peer.
    Retained {
        since_unix: Option<u64>,
        last_loss_unix: Option<u64>,
        latest_admin_state: Option<RetainedAdminState>,
        clock_gap: bool,
    },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RetainedAdminState {
    Enabled,
    Disabled,
}

/// Records checks and prints them live (human mode) as they are produced.
struct Reporter {
    json: bool,
    checks: Vec<Check>,
    /// The first failed print, for example in `rbgp doctor | head`. It ends
    /// the live report, not the collection of the bundle.
    lost_output: Option<CliError>,
}

impl Reporter {
    fn record(
        &mut self,
        name: impl Into<String>,
        status: CheckStatus,
        detail: impl Into<String>,
    ) -> Result<(), CliError> {
        let check = Check {
            name: name.into(),
            status,
            detail: detail.into(),
        };
        self.line(&check.human_text());
        self.checks.push(check);
        Ok(())
    }

    /// Print one line of the live report.
    fn line(&mut self, text: &str) {
        if !self.json && self.lost_output.is_none() {
            self.lost_output = output::print_line(text).err();
        }
    }

    fn any_fail(&self) -> bool {
        self.checks.iter().any(|c| c.status == CheckStatus::Fail)
    }
}

/// Bundle contents buffered in memory, then written as one gzipped tarball
/// under a single root directory so extraction never splatters files into
/// the cwd. Most sections are small; the bounded effective config can be up
/// to 384 MiB and is moved into the bundle exactly once after its checks and
/// deployment probes have borrowed it.
struct Bundle {
    files: Vec<(String, Vec<u8>)>,
}

impl Bundle {
    fn add(&mut self, rel_path: &str, bytes: Vec<u8>) {
        self.files.push((rel_path.to_string(), bytes));
    }

    fn add_json<T: Serialize>(&mut self, rel_path: &str, value: &T) -> Result<(), CliError> {
        self.add(rel_path, serde_json::to_vec_pretty(value)?);
        Ok(())
    }

    fn write_tar_gz(&self, file: &mut fs::File, root: &str) -> std::io::Result<()> {
        let encoder = flate2::write::GzEncoder::new(file, flate2::Compression::default());
        let mut tar = tar::Builder::new(encoder);
        let mtime = now_unix_seconds();
        for (rel_path, bytes) in &self.files {
            let mut header = tar::Header::new_gnu();
            header.set_size(bytes.len() as u64);
            // The bundle holds the effective config and log lines; keep the
            // extracted copies private too.
            header.set_mode(0o600);
            header.set_mtime(mtime);
            tar.append_data(&mut header, format!("{root}/{rel_path}"), bytes.as_slice())?;
        }
        tar.into_inner()?.finish()?.flush()
    }

    fn write_default(&self, dir: &Path, root: &str) -> std::io::Result<PathBuf> {
        let mut name = root.to_string();
        let mut suffix = 0_u64;
        let (path, mut file) = loop {
            let path = dir.join(format!("{name}.tar.gz"));
            // Claim the name atomically, including when two runs finish together.
            // Owner-only, whatever the umask: the bundle can land in /tmp.
            match private_file(&path, true) {
                Ok(file) => break (path, file),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    suffix += 1;
                    name = format!("{root}-{suffix}");
                }
                Err(error) => return Err(error),
            }
        };
        // A full filesystem can allow creation but fail on the first write
        // or the gzip trailer, or report the lost write only when synced.
        // Leave no partial archive behind.
        self.write_tar_gz(&mut file, &name)
            .and_then(|()| file.sync_all())
            .inspect_err(|_| {
                let _ = fs::remove_file(&path);
            })?;
        Ok(path)
    }

    /// Write `root` to `--output`. An existing regular file is replaced by a
    /// fresh 0600 file written beside it and renamed into place; a failed
    /// write removes the temporary file and leaves the old bundle. A symlink
    /// is followed as before: its target is truncated and narrowed to 0600
    /// when regular. Non-regular outputs such as `/dev/null` are written in
    /// place.
    fn write_output(&self, path: &Path, root: &str) -> std::io::Result<()> {
        let existing_regular =
            fs::symlink_metadata(path).is_ok_and(|metadata| metadata.file_type().is_file());
        if !existing_regular {
            let mut file = private_file(path, false)?;
            return self.write_tar_gz(&mut file, root);
        }
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        self.write_tar_gz(file.as_file_mut(), root)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|error| error.error)?;
        Ok(())
    }

    fn save(
        &self,
        output: Option<&Path>,
        cwd: &Path,
        state: &Path,
        temp: &Path,
        started_at: u64,
    ) -> Result<PathBuf, CliError> {
        let default_root = format!("rustbgpd-doctor-{started_at}");
        let failed = |path: &Path, error: std::io::Error| {
            CliError::Argument(format!(
                "cannot write support bundle to {}: {error}\n  \
                 hint: pass --output <FILE> to write it somewhere writable",
                path.display()
            ))
        };
        if let Some(path) = output {
            let root = path
                .file_name()
                .and_then(|n| n.to_str())
                .map(|n| n.trim_end_matches(".tar.gz").trim_end_matches(".tgz"))
                .filter(|n| !n.is_empty())
                .unwrap_or(&default_root);
            self.write_output(path, root)
                .map_err(|error| failed(path, error))?;
            return Ok(path.to_path_buf());
        }
        self.write_default(cwd, &default_root)
            .or_else(|_| self.write_default(state, &default_root))
            .or_else(|_| self.write_default(temp, &default_root))
            .map_err(|error| failed(&temp.join(format!("{default_root}.tar.gz")), error))
    }
}

/// Open a support bundle for writing with mode 0600. A symlink is followed
/// as before: the target is truncated and narrowed to 0600 when regular.
/// Other files, such as `/dev/null`, keep their mode.
fn private_file(path: &Path, create_new: bool) -> std::io::Result<fs::File> {
    use std::os::unix::fs::{OpenOptionsExt as _, PermissionsExt as _};
    let mut options = fs::OpenOptions::new();
    options.write(true).mode(0o600);
    if create_new {
        options.create_new(true);
    } else {
        options.create(true).truncate(true);
    }
    let file = options.open(path)?;
    if file.metadata()?.file_type().is_file() {
        file.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    Ok(file)
}

#[derive(Serialize)]
struct ManifestV2<'a> {
    /// Bundle layout version. 2 = tar.gz with manifest/config/peers/
    /// logs/crashes/system (v1 was a bare directory of seven files).
    format: u32,
    generated_at_unix_seconds: u64,
    cli_version: &'a str,
    /// `None` when the daemon was unreachable or predates the
    /// `daemon_version` health field.
    daemon_version: Option<String>,
    daemon_address: &'a str,
    token_file_configured: bool,
    redaction: &'static str,
    /// Section name -> "collected"/"unavailable: `<reason>`" so a bundle
    /// from a down daemon says exactly what is missing and why.
    sections: BTreeMap<&'static str, String>,
    files: Vec<String>,
    checks: &'a [Check],
    note: &'static str,
}

#[derive(Serialize)]
struct HealthSnapshot {
    healthy: bool,
    uptime_seconds: u64,
    active_peers: u32,
    total_routes: u32,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    vrf_routes: BTreeMap<String, Option<u64>>,
    daemon_version: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    fib_tables_error: String,
}

#[derive(Serialize)]
struct GlobalSnapshot<'a> {
    asn: u32,
    router_id: String,
    listen_port: u32,
    bound_listeners: &'a [String],
    tcp_ao_support: String,
    tcp_ao_detail: String,
}

#[derive(Serialize)]
struct DynamicNeighborSnapshot {
    prefix: String,
    peer_group: String,
    remote_asn: u32,
    description: String,
}

/// Doctor-only join of the redacted support projection and live fields used
/// for diagnosis. Keeping these values in one record prevents scoped peers
/// from being paired with another neighbor's hold-down state.
struct NeighborDoctorRecord {
    support: JsonNeighbor,
    identity: String,
    update_group: String,
    max_prefix_restart_remaining_millis: Option<u64>,
    rib_partial: bool,
}

impl From<&crate::proto::DynamicNeighborRange> for DynamicNeighborSnapshot {
    fn from(range: &crate::proto::DynamicNeighborRange) -> Self {
        Self {
            prefix: range.prefix.clone(),
            peer_group: range.peer_group.clone(),
            remote_asn: range.remote_asn,
            description: redact_text(&range.description),
        }
    }
}

#[derive(Serialize)]
struct EnvironmentSnapshot<'a> {
    os: &'a str,
    arch: &'a str,
    kernel_release: String,
    current_dir: String,
    daemon_address: &'a str,
    token_file_configured: bool,
}

#[derive(Serialize)]
struct EventsSnapshot {
    session: Vec<serde_json::Value>,
    policy: Vec<serde_json::Value>,
}

#[derive(Debug, Serialize, Clone, PartialEq, Eq)]
struct BfdSnapshot {
    peer_address: String,
    peer_interface: String,
    state: String,
    diagnostic: String,
    strict: bool,
    /// `None` is serialized as JSON null so a bundle never silently conflates
    /// an unknown cause with a known non-AdminDown cause.
    remote_administrative_down: Option<bool>,
    multihop: bool,
}

impl From<&BfdSession> for BfdSnapshot {
    fn from(session: &BfdSession) -> Self {
        Self {
            peer_address: session.peer_address.clone(),
            peer_interface: session.peer_interface.clone(),
            state: bfd_state_label(session.state).to_string(),
            diagnostic: session.diagnostic.clone(),
            strict: session.strict,
            remote_administrative_down: session.remote_administrative_down,
            multihop: session.multihop,
        }
    }
}

#[cfg(test)]
tokio::task_local! {
    static INVENTORY_CLOCK: std::cell::Cell<u64>;
}

fn now_unix_seconds() -> u64 {
    #[cfg(test)]
    if let Ok(now) = INVENTORY_CLOCK.try_with(std::cell::Cell::get) {
        return now;
    }
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

fn tcp_ao_support_label(value: i32) -> &'static str {
    match crate::proto::TcpAoSupport::try_from(value) {
        Ok(crate::proto::TcpAoSupport::Supported) => "supported",
        Ok(crate::proto::TcpAoSupport::Unsupported) => "unsupported",
        Ok(crate::proto::TcpAoSupport::ProbeFailed) => "probe_failed",
        Ok(crate::proto::TcpAoSupport::Unspecified) | Err(_) => "unknown",
    }
}

fn bfd_state_label(value: i32) -> &'static str {
    match BfdSessionState::try_from(value) {
        Ok(BfdSessionState::AdminDown) => "admin-down",
        Ok(BfdSessionState::Down) => "down",
        Ok(BfdSessionState::Init) => "init",
        Ok(BfdSessionState::Up) => "up",
        Ok(BfdSessionState::Unspecified) | Err(_) => "unspecified",
    }
}

fn validation_axis_check(response: &GetValidationPolicyPostureResponse, rpki: bool) -> Check {
    let (name, label, advice, aggregate) = if rpki {
        (
            "rpki.invalid_route_policy",
            "RPKI-invalid",
            "add an import policy statement with `match_rpki_validation = \"invalid\"` and \
             `action = \"deny\"`",
            response.rpki_invalid.as_ref(),
        )
    } else {
        (
            "aspa.invalid_route_policy",
            "ASPA-invalid",
            "add an import policy statement with `match_aspa_validation = \"invalid\"` and \
             `action = \"deny\"`",
            response.aspa_invalid.as_ref(),
        )
    };
    let complete = response.complete && response.omitted == 0 && !response.scopes.is_empty();
    let aggregate_disposition = dimension_disposition(aggregate);
    let mut any_scope_enforced = false;
    let mut all_scope_enforced_or_not_applicable = true;
    for scope in &response.scopes {
        let dimension = if rpki {
            scope.rpki_invalid.as_ref()
        } else {
            scope.aspa_invalid.as_ref()
        };
        match dimension_disposition(dimension) {
            Some(ValidationPolicyDisposition::Enforced) => any_scope_enforced = true,
            Some(ValidationPolicyDisposition::NotApplicable) => {}
            _ => all_scope_enforced_or_not_applicable = false,
        }
    }
    let enforced = complete
        && aggregate_disposition == Some(ValidationPolicyDisposition::Enforced)
        && any_scope_enforced
        && all_scope_enforced_or_not_applicable;
    let not_applicable = complete
        && aggregate_disposition == Some(ValidationPolicyDisposition::NotApplicable)
        && response.scopes.iter().all(|scope| {
            dimension_disposition(if rpki {
                scope.rpki_invalid.as_ref()
            } else {
                scope.aspa_invalid.as_ref()
            }) == Some(ValidationPolicyDisposition::NotApplicable)
        });
    let (status, detail) = if enforced {
        (
            CheckStatus::Ok,
            format!(
                "compiled import-policy disposition proves every applicable reported scope denies \
                 {label} routes; this does not prove validation readiness/currentness, traffic, \
                 intent, FIB state, or runtime enforcement"
            ),
        )
    } else if not_applicable {
        (
            CheckStatus::Warn,
            format!(
                "{label} validation is not applicable to every reported scope; no applicable \
                 scope was reported. This advisory does not report validation \
                 readiness/currentness, traffic, intent, FIB state, or runtime enforcement"
            ),
        )
    } else {
        (
            CheckStatus::Warn,
            format!(
                "compiled import-policy disposition does not prove every applicable reported \
                 scope denies {label} routes; {advice}. This advisory does not report validation \
                 readiness/currentness, traffic, intent, FIB state, or runtime enforcement"
            ),
        )
    };
    Check {
        name: name.to_string(),
        status,
        detail,
    }
}

fn dimension_disposition(
    dimension: Option<&ValidationPolicyDimensionPosture>,
) -> Option<ValidationPolicyDisposition> {
    dimension
        .and_then(|dimension| ValidationPolicyDisposition::try_from(dimension.disposition).ok())
}

/// The RPKI/ASPA import-policy advisories target sessions that can carry
/// validation state: eBGP peers and route-server clients. A reflector-only or
/// iBGP-only configuration gets neither advisory.
fn config_has_validation_audience(document: &toml::Value) -> bool {
    let global_asn = document
        .get("global")
        .and_then(|global| global.get("asn"))
        .and_then(toml::Value::as_integer);
    let route_server_client = |row: &toml::Value| {
        // The neighbor's own setting, also `false`, overrides the group's.
        row.get("route_server_client")
            .or_else(|| {
                let group = row.get("peer_group")?.as_str()?;
                document
                    .get("peer_groups")?
                    .get(group)?
                    .get("route_server_client")
            })
            .and_then(toml::Value::as_bool)
            == Some(true)
    };
    let external = |row: &toml::Value| match row.get("remote_asn") {
        Some(toml::Value::String(value)) => value != "internal",
        Some(toml::Value::Integer(asn)) => {
            *asn == 0 || global_asn.is_none_or(|local| *asn != local)
        }
        // Not known to be iBGP: keep the advisories.
        _ => true,
    };
    ["neighbors", "dynamic_neighbors"].iter().any(|table| {
        document
            .get(*table)
            .and_then(toml::Value::as_array)
            .is_some_and(|rows| {
                rows.iter()
                    .any(|row| route_server_client(row) || external(row))
            })
    })
}

/// [`config_has_validation_audience`] for a neighbor the daemon lists. A
/// dynamic neighbor stays connected after its range left the configuration; a
/// departed one whose routes are retained has no session.
fn in_validation_audience(neighbor: &crate::proto::NeighborState, local_asn: Option<u32>) -> bool {
    neighbor.retention_only != Some(true)
        && neighbor.config.as_ref().is_none_or(|config| {
            config.route_server_client || is_ibgp(config, local_asn) != Some(true)
        })
}

fn validation_policy_posture_checks(
    result: Result<GetValidationPolicyPostureResponse, tonic::Status>,
) -> [Check; 2] {
    match result {
        Ok(response) => [
            validation_axis_check(&response, true),
            validation_axis_check(&response, false),
        ],
        Err(status) => {
            let detail = if status.code() == tonic::Code::Unimplemented {
                "serving daemon predates GetValidationPolicyPosture; upgrade it to evaluate the \
                 compiled-policy disposition"
                    .to_string()
            } else {
                format!(
                    "GetValidationPolicyPosture RPC unavailable ({}); compiled-policy \
                     disposition was not evaluated",
                    status.code()
                )
            };
            [true, false].map(|rpki| {
                let name = if rpki {
                    "rpki.invalid_route_policy"
                } else {
                    "aspa.invalid_route_policy"
                };
                Check {
                    name: name.to_string(),
                    status: CheckStatus::Warn,
                    detail: detail.clone(),
                }
            })
        }
    }
}

/// ADR-0112 policy-requirement check for one neighbor, both directions.
///
/// - `not_required` passes silently: enforcement off, or an iBGP session. The
///   compatibility default is off, so warning here would turn every current
///   deployment yellow for using the default.
/// - `missing` fails and names the direction. The reserved internal deny is
///   installed there; the session is up and exchanging keepalives while no
///   route crosses that direction, in any negotiated family.
/// - `unknown` warns rather than passes. A daemon that predates the field
///   sends nothing, and "no evidence" must not read as "no problem".
///
/// Deliberately not wired to readiness. A peer missing operator policy is a
/// configuration state to repair; `/readyz` answers whether this process can
/// serve traffic, and depooling a healthy route reflector over one peer's
/// config widens the blast radius instead of narrowing it.
fn rfc8212_policy_check(address: &str, import: i32, export: i32) -> Check {
    use crate::commands::neighbor::rfc8212_policy_status_label as label;

    let (import, export) = (label(import), label(export));
    let missing: Vec<&str> = [("import", import), ("export", export)]
        .into_iter()
        .filter_map(|(direction, status)| (status == "missing").then_some(direction))
        .collect();
    let (status, verdict) = if missing.is_empty() {
        if import == "unknown" || export == "unknown" {
            (
                CheckStatus::Warn,
                "RFC 8212 policy status is unknown; the serving daemon does not expose it"
                    .to_string(),
            )
        } else if import == "not_required" && export == "not_required" {
            (
                CheckStatus::Ok,
                "RFC 8212 explicit policy is not required (enforcement disabled, or iBGP)"
                    .to_string(),
            )
        } else {
            (
                CheckStatus::Ok,
                format!("RFC 8212 explicit policy present (import: {import}, export: {export})"),
            )
        }
    } else {
        (
            CheckStatus::Fail,
            format!(
                "RFC 8212 explicit policy missing on {}; the reserved internal deny is installed \
                 and no route crosses that direction — configure an explicit policy or disable \
                 [global] ebgp_requires_policy",
                missing.join(" and ")
            ),
        )
    };
    Check {
        name: format!("peer.{address}.rfc8212_policy"),
        status,
        detail: format!("neighbor {address}: {verdict}"),
    }
}

fn bfd_check(session: &BfdSnapshot) -> Check {
    let (status, verdict) = match session.state.as_str() {
        "up" if session.remote_administrative_down != Some(true) => {
            (CheckStatus::Ok, "BFD session is Up".to_string())
        }
        "up" => (
            CheckStatus::Warn,
            "BFD session is Up but the remote AdminDown cause is inconsistent or unknown"
                .to_string(),
        ),
        "down" if session.remote_administrative_down == Some(true) => (
            CheckStatus::Warn,
            "peer administratively disabled BFD; BGP is permitted by RFC 5882 section 4.1"
                .to_string(),
        ),
        "down" if session.remote_administrative_down.is_none() => (
            CheckStatus::Fail,
            format!(
                "BFD session is Down ({}) and the remote AdminDown cause is unknown",
                session.diagnostic
            ),
        ),
        "down" => (
            CheckStatus::Fail,
            format!("BFD session is Down ({})", session.diagnostic),
        ),
        "init" => (
            CheckStatus::Warn,
            "BFD session is still initializing".to_string(),
        ),
        "admin-down" => (
            CheckStatus::Warn,
            "local BFD session is administratively down".to_string(),
        ),
        _ => (
            CheckStatus::Warn,
            "BFD session state is unknown".to_string(),
        ),
    };
    let mut peer = session.peer_address.clone();
    crate::commands::neighbor::scope_address(&mut peer, &session.peer_interface);
    Check {
        name: format!("peer.{peer}.bfd"),
        status,
        detail: format!("neighbor {peer}: {verdict}"),
    }
}

/// Whether `name` appears as a header or field name (optionally quoted),
/// followed by a colon or equals sign.
fn field_form(line: &str, name: &str) -> bool {
    let bytes = line.as_bytes();
    let mut search_from = 0;
    while let Some(pos) = line[search_from..].find(name) {
        let start = search_from + pos;
        let before_ok = start == 0 || {
            let previous = bytes[start - 1];
            !previous.is_ascii_alphanumeric() && previous != b'_'
        };
        let end = start + name.len();
        let rest = &line[end..];
        let rest = rest
            .strip_prefix("\\\"")
            .or_else(|| rest.strip_prefix("\\'"))
            .or_else(|| rest.strip_prefix('"'))
            .or_else(|| rest.strip_prefix('\''))
            .unwrap_or(rest);
        if before_ok && rest.trim_start().starts_with([':', '=']) {
            return true;
        }
        search_from = end.max(start + 1);
    }
    false
}

fn redact_text(input: &str) -> String {
    // A PEM private key spans lines that name nothing: hide the whole block.
    let mut in_private_key = false;
    let mut out: Vec<String> = Vec::new();
    for line in input.lines() {
        let lower = line.to_ascii_lowercase();
        let starts_key = lower.contains("-----begin") && lower.contains("private key");
        let ends_key = lower.contains("-----end") && lower.contains("private key");
        // A log tail can start in the middle of a PEM block, with no BEGIN.
        if !in_private_key && !starts_key && ends_key {
            for previous in &mut out {
                previous.clear();
                previous.push_str("[REDACTED]");
            }
            out.push("[REDACTED]".to_string());
            continue;
        }
        let hide = in_private_key
            || starts_key
            || [
                "password",
                "secret",
                "token",
                "bearer",
                "passphrase",
                "api_key",
                "apikey",
                "key_hex",
            ]
            .iter()
            .any(|word| lower.contains(word))
            || ["authorization", "private key", "private_key", "private-key"]
                .iter()
                .any(|name| field_form(&lower, name));
        if starts_key {
            in_private_key = true;
        }
        if in_private_key && lower.contains("-----end") {
            in_private_key = false;
        }
        if hide {
            out.push("[REDACTED]".to_string());
        } else {
            out.push(line.to_string());
        }
    }
    out.join("\n")
}

/// Text of a failed daemon RPC. `page_token` names a request field, so it alone
/// hides nothing. The whole printed form is checked: it can end with the cause
/// of a client-side error. The gRPC code stays readable in any case.
fn redact_status(status: &tonic::Status) -> String {
    let clean = |text: &str| {
        let text = text.replace("page_token", "");
        redact_text(&text) == text
    };
    let printed = status.to_string();
    if clean(&printed) {
        printed
    } else if clean(status.message()) {
        format!("code: '{}', message: {:?}", status.code(), status.message())
    } else {
        format!("code: '{}', message: [REDACTED]", status.code())
    }
}

/// Redact the free-text leaf fields of one serialized `BgpEvent` in place,
/// mirroring how `tcp_ao_detail`/metrics are scrubbed. State names, ASNs,
/// timestamps, and other structured fields are left untouched.
fn redact_event(mut value: serde_json::Value) -> serde_json::Value {
    if let Some(object) = value.as_object_mut() {
        for key in EVENT_FREE_TEXT_KEYS {
            if let Some(serde_json::Value::String(text)) = object.get_mut(*key) {
                *text = redact_text(text);
            }
        }
    }
    value
}

/// Last N lines of a log text, redacted line-wise.
fn tail_lines(text: &str, n: usize) -> String {
    let lines: Vec<&str> = text.lines().collect();
    let start = lines.len().saturating_sub(n);
    lines[start..].join("\n")
}

/// Last `n` lines of `path`, reading at most `max_bytes` from a seekable
/// file. Returns the tail and whether the byte cap left it with fewer than
/// `n` lines. A non-seekable file (a FIFO or `/dev/stdin`) is read whole, as
/// before; it cannot be bounded without discarding the oldest bytes.
fn tail_file(path: &Path, n: usize, max_bytes: u64) -> std::io::Result<(String, bool)> {
    use std::io::{Read, Seek, SeekFrom};

    let mut file = fs::File::open(path)?;
    if file.stream_position().is_err() {
        let mut bytes = Vec::new();
        file.read_to_end(&mut bytes)?;
        let text = String::from_utf8_lossy(&bytes);
        return Ok((tail_lines(&text, n), false));
    }
    let start = file.metadata()?.len().saturating_sub(max_bytes);
    // Start one byte early so a newline exactly at the window boundary is
    // read and dropped, instead of dropping the complete line after it.
    let window = if start == 0 { 0 } else { start - 1 };
    file.seek(SeekFrom::Start(window))?;
    let mut bytes = Vec::new();
    file.take(max_bytes + 1).read_to_end(&mut bytes)?;
    let text = String::from_utf8_lossy(&bytes);
    let text = if start == 0 {
        text.as_ref()
    } else {
        // The window may open inside a line and inside a multi-byte
        // character; lossy decoding replaces the latter, and both are dropped
        // with the partial first line.
        text.find('\n').map_or("", |index| &text[index + 1..])
    };
    // Count the window's lines before joining: joining drops a final empty line.
    let short = start > 0 && text.lines().count() < n;
    Ok((tail_lines(text, n), short))
}

/// `[global] runtime_state_dir` from the daemon's effective-config TOML.
fn config_state_dir(value: &toml::Value) -> Option<String> {
    Some(
        value
            .get("global")?
            .get("runtime_state_dir")?
            .as_str()?
            .to_string(),
    )
}

fn deploy_config_source<'a>(
    effective_toml: Option<&'a str>,
    local_config_source: Option<&'a (String, String)>,
) -> Option<(&'a str, &'a str)> {
    effective_toml
        .map(|toml_text| (toml_text, "effective config"))
        .or_else(|| {
            local_config_source.map(|(toml_text, source)| (toml_text.as_str(), source.as_str()))
        })
}

fn tcp_ao_configured_targets(value: &toml::Value) -> Vec<String> {
    let mut targets = Vec::new();
    for (table, identity) in [("neighbors", "address"), ("dynamic_neighbors", "prefix")] {
        if let Some(rows) = value.get(table).and_then(toml::Value::as_array) {
            for row in rows {
                if row.get("tcp_ao").is_some()
                    && let Some(target) = row.get(identity).and_then(toml::Value::as_str)
                {
                    targets.push(target.to_string());
                }
            }
        }
    }
    targets.sort();
    targets
}

fn tcp_ao_capability_checks(document: &toml::Value, support: i32) -> Vec<Check> {
    tcp_ao_configured_targets(document)
        .into_iter()
        .map(|target| {
            let (status, verdict) = match crate::proto::TcpAoSupport::try_from(support) {
                Ok(crate::proto::TcpAoSupport::Supported) => {
                    (CheckStatus::Ok, "kernel TCP-AO support available")
                }
                Ok(crate::proto::TcpAoSupport::Unsupported) => (
                    CheckStatus::Fail,
                    "config requires TCP-AO but the kernel reports it unsupported",
                ),
                Ok(crate::proto::TcpAoSupport::ProbeFailed) => (
                    CheckStatus::Warn,
                    "config requires TCP-AO but the kernel capability probe failed",
                ),
                Ok(crate::proto::TcpAoSupport::Unspecified) | Err(_) => (
                    CheckStatus::Warn,
                    "config requires TCP-AO but kernel capability is unknown",
                ),
            };
            Check {
                name: format!("peer.{target}.tcp_ao_capability"),
                status,
                detail: format!("neighbor {target}: {verdict}"),
            }
        })
        .collect()
}

/// Parse the soft/hard "Max open files" row of a `/proc/<pid>/limits`
/// dump. "unlimited" maps to `u64::MAX`.
fn parse_max_open_files(limits: &str) -> Option<(u64, u64)> {
    let line = limits.lines().find(|l| l.starts_with("Max open files"))?;
    let mut fields = line.trim_start_matches("Max open files").split_whitespace();
    let parse = |token: &str| {
        if token == "unlimited" {
            Some(u64::MAX)
        } else {
            token.parse::<u64>().ok()
        }
    };
    let soft = parse(fields.next()?)?;
    let hard = parse(fields.next()?)?;
    Some((soft, hard))
}

/// Limits belong only to the process observed on this connection's UDS stream.
/// TCP, inaccessible procfs, and changed process identities provide no local evidence.
fn local_daemon_limits(connection: Option<&Connection>) -> Option<(u32, String)> {
    let connection = connection?;
    let process = connection.local_process()?;
    let limits = process.read_file("limits")?;
    (connection.local_process() == Some(process)).then_some((process.pid, limits))
}

/// A Unix connect can succeed while the listener cannot accept another socket.
/// Only count slots below the current soft limit: a process can lower it while
/// keeping higher descriptors open.
fn full_descriptor_table(connection: &Connection) -> Option<(u32, u64)> {
    let process = connection.local_process()?;
    let (soft, _) = parse_max_open_files(&process.read_file("limits")?)?;
    let dir = process_directory(process.pid).join("fd");
    // Recent Linux kernels report the count here. Avoid walking a large
    // healthy table; older kernels report zero even with open descriptors.
    let count = fs::metadata(&dir).ok()?.len();
    if count != 0 && count < soft {
        return None;
    }
    let mut used = 0;
    for entry in fs::read_dir(dir).ok()? {
        let fd = entry.ok()?.file_name().to_str()?.parse::<u64>().ok()?;
        used += u64::from(fd < soft);
    }
    (used == soft && connection.local_process() == Some(process)).then_some((process.pid, soft))
}

/// Pure rlimit check: red when the soft `nofile` limit is below
/// [`NOFILE_SOFT_MIN`]. The remediation line is tailored to the detected
/// run context so "raise the limit" names the file to edit.
fn nofile_check(pid: u32, soft: u64, hard: u64, run_context: &str) -> Check {
    let remedy = match run_context {
        "systemd" => "set LimitNOFILE= in the systemd unit and restart",
        "container" => "raise the container runtime's nofile ulimit (e.g. docker --ulimit nofile=)",
        _ => "raise the service's nofile ulimit",
    };
    let (status, verdict) = if soft < NOFILE_SOFT_MIN {
        (
            CheckStatus::Fail,
            format!("low — peers exhaust fds at scale; {remedy}"),
        )
    } else {
        (CheckStatus::Ok, "ok".to_string())
    };
    Check {
        name: format!("daemon.rlimit.nofile.{pid}"),
        status,
        detail: format!("daemon pid {pid} rlimit nofile soft {soft} hard {hard}: {verdict}"),
    }
}

/// v0.50.0 exposes update_group and propagates failed RIB reads. Unknown
/// version strings cannot establish that an empty protobuf field is present.
fn supports_outbound_registration(version: Option<&str>) -> bool {
    let Some(version) = version else {
        return false;
    };
    let identifier = |id: &str| {
        let leading_zero = id.len() > 1 && id.starts_with('0');
        !id.is_empty()
            && id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            && !(leading_zero && id.bytes().all(|b| b.is_ascii_digit()))
    };
    // Build metadata after a `+` is not part of the prerelease.
    let is_prerelease = |suffix: &str| {
        let prerelease = suffix.split_once('+').map_or(suffix, |(id, _)| id);
        prerelease.split('.').all(identifier)
    };
    // A prerelease precedes its release, so the first one past v0.50.0 belongs
    // to v0.50.1.
    let (release, minimum) = match version.split_once('-') {
        Some((release, prerelease)) if is_prerelease(prerelease) => (release, (0, 50, 1)),
        _ => (version, (0, 50, 0)),
    };
    let mut parts = release.split('.');
    let mut next = || {
        parts
            .next()
            .filter(|part| !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit()))
            .and_then(|part| part.parse::<u64>().ok())
    };
    let (Some(major), Some(minor), Some(patch)) = (next(), next(), next()) else {
        return false;
    };
    parts.next().is_none() && (major, minor, patch) >= minimum
}

fn rib_status_incomplete(status: &str) -> bool {
    matches!(status, "timeout" | "unavailable")
}

/// `collect.<what>`: a daemon RPC failed, so this report lacks its evidence.
/// Doctor cannot triage peers or the global state without a required RPC,
/// which is red; an optional one is yellow. The successful checks and the
/// bundle are kept either way.
fn collection_check(
    what: &str,
    rpc: &str,
    required: bool,
    missing: &str,
    error: &tonic::Status,
) -> Check {
    Check {
        name: format!("collect.{what}"),
        status: if required {
            CheckStatus::Fail
        } else {
            CheckStatus::Warn
        },
        detail: format!(
            "{rpc} RPC failed ({}); missing evidence: {missing}",
            redact_status(error)
        ),
    }
}

/// Administrative state reported by the daemon in the neighbor JSON.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ReportedAdminState {
    Enabled,
    OperatorDisabled,
    ConfigAdminDown,
    MaxPrefixLatched,
    SessionCrashLatched,
}

fn reported_admin_state(admin_state: Option<&str>) -> Option<ReportedAdminState> {
    match admin_state? {
        "enabled" => Some(ReportedAdminState::Enabled),
        "operator_disabled" => Some(ReportedAdminState::OperatorDisabled),
        "config_admin_down" => Some(ReportedAdminState::ConfigAdminDown),
        "max_prefix_latched" => Some(ReportedAdminState::MaxPrefixLatched),
        "session_crash_latched" => Some(ReportedAdminState::SessionCrashLatched),
        _ => None,
    }
}

/// The latch holding a neighbor down until `rbgp neighbor <id> enable`, if
/// any, from its JSON admin state.
fn held_latch(admin_state: Option<&str>) -> Option<&'static str> {
    match reported_admin_state(admin_state) {
        Some(ReportedAdminState::SessionCrashLatched) => {
            Some("latched down after repeated session task crashes")
        }
        Some(ReportedAdminState::MaxPrefixLatched) => {
            Some("latched down after max-prefix shutdown")
        }
        _ => None,
    }
}

fn session_evidence_age(
    session_evidence: SessionHistoryEvidence,
    now: u64,
) -> (CheckStatus, String) {
    match session_evidence {
        SessionHistoryEvidence::Retained {
            since_unix: Some(ts),
            ..
        } => {
            let Some(elapsed) = now.checked_sub(ts) else {
                return (
                    CheckStatus::Warn,
                    "for an unknown duration (event timestamp is in the future; check clock skew)"
                        .to_string(),
                );
            };
            let status = if elapsed >= STUCK_PEER_SECS {
                CheckStatus::Fail
            } else {
                CheckStatus::Warn
            };
            (status, format!("for {}", output::format_duration(elapsed)))
        }
        SessionHistoryEvidence::Retained {
            since_unix: None,
            clock_gap: true,
            ..
        } => (
            CheckStatus::Warn,
            "for an unknown duration (inconsistent session timestamps; check clock sync)"
                .to_string(),
        ),
        SessionHistoryEvidence::Retained {
            since_unix: None, ..
        } => (
            CheckStatus::Warn,
            format!(
                "for an unknown duration (no reliable start time in the bounded {EVENT_HISTORY_LIMIT}-event fleet history)"
            ),
        ),
        SessionHistoryEvidence::Unavailable => (
            CheckStatus::Warn,
            "for an unknown duration (session-event history unavailable)".to_string(),
        ),
    }
}

/// Pure per-peer session checks: state (with time-in-state derived from
/// the most recent session event), slow-peer health, and flap count.
/// Called only after a successful neighbor/RIB snapshot read.
#[expect(clippy::too_many_arguments, reason = "snapshot fields")]
fn peer_checks(
    address: &str,
    metric_label: &str,
    state: &str,
    stale: bool,
    max_prefix_restart_remaining_millis: Option<u64>,
    slow_peer: bool,
    update_group: &str,
    uptime_seconds: u64,
    flap_count: u64,
    session_evidence: SessionHistoryEvidence,
    now: u64,
    last_error: &str,
    admin_state: Option<&str>,
) -> Vec<Check> {
    let mut checks = Vec::new();
    // The daemon's reported admin state owns every hold. Its manager-owned
    // holds and countdowns are filled in even when the session query is stale,
    // so they lead; a stale row's placeholder state is not printed as fact.
    // With no reported state, keep the old order: stale first, then history.
    let reported = reported_admin_state(admin_state);
    let latch = held_latch(admin_state);
    let state_suffix = if stale {
        String::new()
    } else {
        format!(" (state {state})")
    };
    let state_prefix = if stale {
        format!("peer {address}")
    } else {
        format!("peer {address} in {state}")
    };
    let hold = if let Some(remaining) = max_prefix_restart_remaining_millis
        .filter(|_| matches!(reported, Some(ReportedAdminState::MaxPrefixLatched)))
    {
        Some(Check {
            name: format!("peer.{address}.session"),
            status: CheckStatus::Warn,
            detail: format!(
                "peer {address} is intentionally held down after max-prefix shutdown; automatic restart countdown has {remaining}ms remaining{state_suffix}"
            ),
        })
    } else if let Some(latch) = latch {
        let (status, since) = session_evidence_age(session_evidence, now);
        let cause = if last_error.is_empty() {
            String::new()
        } else {
            format!("; last error: {last_error}")
        };
        Some(Check {
            name: format!("peer.{address}.session"),
            status,
            detail: if matches!(reported, Some(ReportedAdminState::SessionCrashLatched)) {
                format!("peer {address} {latch} {since}{state_suffix}{cause}")
            } else {
                format!(
                    "{state_prefix} ({latch}) {since}{cause}; after removing excess prefixes, run `rbgp neighbor {address} enable`"
                )
            },
        })
    } else {
        // A session busy enough to leave its stop waiting may not answer the
        // state read either.
        let (status, session) = if stale {
            (
                CheckStatus::Warn,
                "; its session did not answer the state read and may still be up",
            )
        } else if state == "Established" {
            (
                CheckStatus::Warn,
                ", but its session has not taken the stop yet and stays up until it does",
            )
        } else {
            (CheckStatus::Ok, "")
        };
        match reported {
            Some(ReportedAdminState::OperatorDisabled) => Some("operator"),
            Some(ReportedAdminState::ConfigAdminDown) => Some("config admin_down"),
            _ => None,
        }
        .map(|owner| Check {
            name: format!("peer.{address}.session"),
            status,
            detail: format!(
                "peer {address} is administratively disabled by {owner}{state_suffix}{session}"
            ),
        })
    };
    if let Some(hold) = hold {
        checks.push(hold);
    } else if stale {
        checks.push(Check {
            name: format!("peer.{address}.session"),
            status: CheckStatus::Warn,
            detail: format!("peer {address} state read timed out (stale) — session task busy"),
        });
    } else if let Some(remaining) =
        max_prefix_restart_remaining_millis.filter(|_| reported.is_none())
    {
        checks.push(Check {
            name: format!("peer.{address}.session"),
            status: CheckStatus::Warn,
            detail: format!(
                "peer {address} is intentionally held down after max-prefix shutdown; automatic restart countdown has {remaining}ms remaining (state {state})"
            ),
        });
    } else if state == "Established" {
        checks.push(Check {
            name: format!("peer.{address}.session"),
            status: CheckStatus::Ok,
            detail: format!(
                "peer {address} Established for {}",
                output::format_duration(uptime_seconds)
            ),
        });
    } else if reported.is_none()
        && matches!(
            session_evidence,
            SessionHistoryEvidence::Retained {
                latest_admin_state: Some(RetainedAdminState::Disabled),
                ..
            }
        )
    {
        checks.push(Check {
            name: format!("peer.{address}.session"),
            status: CheckStatus::Ok,
            detail: format!("peer {address} administratively disabled (state {state})"),
        });
    } else {
        let (status, since) = session_evidence_age(session_evidence, now);
        let cause = if last_error.is_empty() {
            String::new()
        } else {
            format!("; last recorded error (may predate this outage): {last_error}")
        };
        checks.push(Check {
            name: format!("peer.{address}.session"),
            status,
            detail: format!(
                "peer {address} in {state} {since}{cause}; inspect `rbgp neighbor {address}`"
            ),
        });
    }
    if slow_peer {
        let detail = if update_group == "slow_peer" {
            format!(
                "peer {address} is flagged slow and already isolated from shared update groups: outbound queue persistently backlogged; inspect bgp_peer_outbound_queue_depth{{peer=\"{metric_label}\"}} with `rbgp metrics` and troubleshoot the member's receive path"
            )
        } else {
            format!(
                "peer {address} is flagged slow: outbound queue persistently backlogged; inspect bgp_peer_outbound_queue_depth{{peer=\"{metric_label}\"}} with `rbgp metrics` and enable slow_peer_isolation for chronic single-peer lag"
            )
        };
        checks.push(Check {
            name: format!("peer.{address}.slow_peer"),
            status: CheckStatus::Warn,
            detail,
        });
    }
    if flap_count >= FLAP_REPORT_THRESHOLD {
        let last_loss_unix = match session_evidence {
            SessionHistoryEvidence::Retained { last_loss_unix, .. } => last_loss_unix,
            SessionHistoryEvidence::Unavailable => None,
        };
        let recent_loss_age = last_loss_unix
            .and_then(|ts| now.checked_sub(ts))
            .filter(|age| *age < RECENT_FLAP_SECS);
        let (status, evidence) = if let Some(age) = recent_loss_age {
            (
                CheckStatus::Fail,
                format!(
                    "; retained history shows a session loss {} ago",
                    output::format_duration(age)
                ),
            )
        } else if last_loss_unix.is_some_and(|ts| ts > now) {
            (
                CheckStatus::Warn,
                "; recent correlation is unknown because the loss timestamp is in the future; check clock skew".to_string(),
            )
        } else {
            let evidence = match session_evidence {
                SessionHistoryEvidence::Unavailable => {
                    "; recent correlation is unknown because session-event history is unavailable"
                        .to_string()
                }
                SessionHistoryEvidence::Retained {
                    last_loss_unix: None,
                    clock_gap: true,
                    ..
                } => "; recent correlation is unknown because session timestamps are inconsistent; check clock sync".to_string(),
                SessionHistoryEvidence::Retained { .. } => format!(
                    "; no session loss within the last {} is retained in the bounded history",
                    output::format_duration(RECENT_FLAP_SECS)
                ),
            };
            (CheckStatus::Warn, evidence)
        };
        checks.push(Check {
            name: format!("peer.{address}.flaps"),
            status,
            detail: format!(
                "peer {address} flapped {flap_count} times during this daemon lifetime{evidence}; inspect `rbgp events sessions --neighbor {address}`"
            ),
        });
    }
    checks
}

/// The RIB's pending-registration gauges from doctor's metrics scrape:
/// Established sessions awaiting outbound registration and the oldest wait in
/// seconds. `None` when the scrape failed or predates the gauges.
fn registration_wait_evidence(metrics: Option<&str>) -> Option<(u64, u64)> {
    let metrics = metrics?;
    let gauge = |name: &str| {
        metrics.lines().find_map(|line| {
            line.strip_prefix(name)?
                .strip_prefix(' ')?
                .trim()
                .parse::<u64>()
                .ok()
        })
    };
    Some((
        gauge("bgp_rib_outbound_registration_pending_peers")?,
        gauge("bgp_rib_outbound_registration_pending_oldest_seconds")?,
    ))
}

/// `peer.<addr>.outbound`: an Established session with no outbound
/// registration in a current snapshot, past the investigation grace. Always
/// an advisory: legitimate import deferral has no fixed bound. When doctor's
/// metrics read carries the daemon's wait gauges, their count and oldest age
/// replace "duration unknown". That read precedes the neighbor snapshot and is
/// an independent sample: it neither bounds this peer's wait nor shows that a
/// registration completed.
fn outbound_registration_check(
    address: &str,
    state: &str,
    stale: bool,
    update_group: &str,
    uptime_seconds: u64,
    daemon_version: Option<&str>,
    registration_wait: Option<(u64, u64)>,
) -> Option<Check> {
    if stale
        || state != "Established"
        || !update_group.is_empty()
        || uptime_seconds <= OUTBOUND_REGISTRATION_GRACE_SECS
    {
        return None;
    }
    let detail = if supports_outbound_registration(daemon_version) {
        let wait = match registration_wait {
            None => "absence duration unknown".to_string(),
            Some((0, _)) => {
                "doctor's earlier metrics read counted no Established session awaiting registration"
                    .to_string()
            }
            Some((pending, oldest)) => format!(
                "doctor's earlier metrics read counted {pending} Established session(s) awaiting registration, the oldest for {}",
                output::format_duration(oldest)
            ),
        };
        format!(
            "peer {address} Established for {}; outbound registration is absent in this snapshot ({wait}). Queued imports can defer registration without a fixed deadline; inspect RIB backlog, bgp_rib_outbound_registration_pending_oldest_seconds and peer state",
            output::format_duration(uptime_seconds)
        )
    } else {
        format!(
            "peer {address} outbound registration is unknown: daemon version does not establish update-group field support"
        )
    };
    Some(Check {
        name: format!("peer.{address}.outbound"),
        status: CheckStatus::Warn,
        detail,
    })
}

/// A grouped member in update-group recovery fallback resyncs by withdrawing
/// every candidate it might have advertised; a resync pending well past the
/// one-second retry means the peer is not draining. A short pending resync is
/// reported green so the window stays visible.
/// A neighbor left out of BMP because another monitored neighbor held its
/// link-local address when it was admitted (ADR-0142, every collector
/// set to `on_identity_conflict = "exclude"`). `None` for a monitored one.
/// `name` is `peer.<neighbor>.bmp`, or `interface_only.<if>.bmp`.
fn bmp_identity_exclusion_check(
    name: String,
    identity: &str,
    n: &crate::proto::NeighborState,
) -> Option<Check> {
    n.bmp_identity_excluded.then(|| Check {
        name,
        status: CheckStatus::Warn,
        detail: format!(
            "peer {identity} reports nothing to BMP: another BMP-monitored neighbor held its \
             link-local address when it was admitted, and every collector sets \
             on_identity_conflict = \"exclude\"; collectors do not see this session"
        ),
    })
}

fn outbound_resync_check(identity: &str, n: &crate::proto::NeighborState) -> Option<Check> {
    let cause = n.update_group_recovery_fallback.as_str();
    let pending = n.outbound_resync_pending == Some(true);
    if cause.is_empty() && !pending {
        return None;
    }
    let age = n
        .outbound_dirty_seconds
        .map_or_else(|| "an unknown time".to_string(), output::format_duration);
    let (status, detail) = if !cause.is_empty() {
        // A refusal can mean missing proof or a retained record that cannot
        // grow. NeighborState doesn't distinguish them. Deferral rows are
        // daemon-wide, and `active` is the armed gate, which can outlast
        // deferred selection after a collision failback, so the note is
        // conditional and only an active unicast family this peer
        // negotiated can hold its resync.
        let negotiated = n
            .negotiated_session
            .as_ref()
            .map_or(&[][..], |session| session.families.as_slice());
        let held_rtbh = matches!(cause, "peer_limit" | "daemon_limit" | "allocation_failure")
            && n.selection_deferral.iter().any(|row| {
                let family = match (row.afi, row.safi) {
                    (1, 1) => "ipv4_unicast",
                    (2, 1) => "ipv6_unicast",
                    _ => return false,
                };
                row.active && negotiated.iter().any(|f| f == family)
            });
        (
            CheckStatus::Warn,
            format!(
                "peer {identity} is in update-group recovery fallback (cause {cause}); without a sent-route record, its resync withdraws every candidate prefix it may have advertised, then re-announces the current table; outbound resync pending: {}. For a limit cause, the daemon warning log names the limiting_peer{}",
                if pending { age.as_str() } else { "no" },
                if held_rtbh {
                    ". The selection-deferral gate is active in a unicast family this peer negotiated. While selection there is still deferred and this peer's resync is held, a missing sent-route record leaves only route counts to prove absence: if this daemon has advertised this peer routes learned from other neighbors in that family, a new non-host RTBH route may not be sent to it until the deferral releases, nor a new host RTBH route when one of those routes is a host route. If an export policy change during the hold leaves a full record, a new RTBH host route or an RTBH withdrawal mixed with announcements can wait for the hold and the old-route sweep to finish"
                } else {
                    ""
                }
            ),
        )
    } else if n.outbound_dirty_seconds.unwrap_or(0) >= OUTBOUND_RESYNC_WARN_SECS {
        let label = metric_label_of(identity, n);
        (
            CheckStatus::Warn,
            format!(
                "peer {identity} outbound resync has been pending for {age}: either the peer reads too slowly, a policy or dataset change still goes out in pages, or a restart hold covers its routes (nothing is retried until the hold ends); inspect bgp_peer_outbound_queue_depth{{peer=\"{label}\"}}, the peer's receive path and `rbgp neighbor {identity}`"
            ),
        )
    } else {
        (
            CheckStatus::Ok,
            format!(
                "peer {identity} outbound resync pending for {age}, under the {OUTBOUND_RESYNC_WARN_SECS}s warning threshold"
            ),
        )
    };
    Some(Check {
        name: format!("peer.{identity}.outbound_resync"),
        status,
        detail,
    })
}

/// `bmp.switch_pending`: the live BMP collector switch gauge from the metrics
/// scrape. Absent on daemons that predate it, green at 0, yellow at 1 because
/// the accepted configuration may not yet be applied to every collector.
fn bmp_switch_pending_check(metrics: Option<&str>) -> Option<Check> {
    let metrics = metrics?;
    const NAME: &str = "bmp.switch_pending";
    let mut pending = None;
    let mut malformed = false;
    for line in metrics.lines().map(str::trim_start) {
        let Some(rest) = line.strip_prefix("bmp_switch_pending") else {
            continue;
        };
        if !rest.starts_with([' ', '\t']) {
            continue;
        }
        let mut fields = rest.split_ascii_whitespace();
        let value = fields
            .next()
            .and_then(|value| value.parse::<f64>().ok())
            .filter(|value| value.is_finite());
        let timestamp_ok = match fields.next() {
            Some(timestamp) => timestamp.parse::<i64>().is_ok(),
            None => true,
        };
        let Some(value) = value else {
            malformed = true;
            continue;
        };
        if !timestamp_ok || fields.next().is_some() || pending.replace(value).is_some() {
            malformed = true;
        }
    }
    if malformed {
        return Some(Check {
            name: NAME.to_string(),
            status: CheckStatus::Warn,
            detail: "bmp_switch_pending is malformed or duplicated; inspect /metrics".to_string(),
        });
    }
    let value = pending?;
    if value != 0.0 {
        Some(Check {
            name: NAME.to_string(),
            status: CheckStatus::Warn,
            detail: "a live BMP collector change is still being applied: the configuration was \
                     accepted and BGP sessions continue, but collectors may still use earlier \
                     settings; wait for bmp_switch_pending to clear before assuming the new \
                     configuration is live, and inspect the daemon logs if it stays set"
                .to_string(),
        })
    } else {
        Some(Check {
            name: NAME.to_string(),
            status: CheckStatus::Ok,
            detail: "no live BMP collector switch is pending; accepted BMP configuration has been \
                     applied"
                .to_string(),
        })
    }
}

fn fib_kernel_check(metrics: &str) -> Option<Check> {
    let failed = metrics.lines().any(|line| {
        line.strip_prefix("bgp_fib_kernel_failures_total{")
            .and_then(|sample| sample.split_once("} "))
            .and_then(|(_, value)| value.trim().parse::<u64>().ok())
            .is_some_and(|count| count > 0)
    });
    failed.then(|| Check {
        name: "fib.kernel_failures".into(),
        status: CheckStatus::Warn,
        detail: "kernel FIB operations failed or had unknown outcomes since daemon start; \
                 check `rbgp rib fib` and the daemon logs. For EPERM on a systemd dataplane \
                 host, install the rustbgpd-dataplane.conf drop-in for CAP_NET_ADMIN, \
                 run `systemctl daemon-reload` and restart the service"
            .into(),
    })
}

/// Reasons that leave a wanted route out of Linux until somebody acts. Filters
/// the operator configured, holds that end by themselves, and own routes injected
/// without a gateway are not listed.
const FIB_REJECTIONS: [(&str, &str); 12] = [
    (
        "route_limit_exceeded",
        "the table reached max_routes and is frozen: new routes and next-hop changes are not \
         installed. Raise max_routes or narrow its allow-lists",
    ),
    (
        "foreign_route_exists",
        "another program has a route for the same prefix. rustbgpd leaves it alone",
    ),
    (
        "covers_neighbor_or_next_hop",
        "the route is more specific than this host's own route to a neighbor or next hop and \
         would take it over. Add a static route to that address if BGP should have the prefix",
    ),
    (
        "preferred_source_missing",
        "the address in preferred_sources is not on this host, and Linux refuses such a route",
    ),
    (
        "owned_route_drifted",
        "another program changed the route. rustbgpd leaves it alone",
    ),
    ("next_hop_unresolved", "Linux has no route to the next hop"),
    (
        "next_hop_no_route",
        "the table in resolve_via_table has no route to the next hop",
    ),
    (
        "next_hop_default_route",
        "the table in resolve_via_table has no route to the next hop, only a default route, \
         which is not used",
    ),
    (
        "next_hop_non_unicast",
        "the route to the next hop in resolve_via_table is not a unicast route: it discards \
         packets, for example, or delivers them to this host",
    ),
    (
        "next_hop_unusable",
        "the route to the next hop in resolve_via_table has no gateway or interface that \
         rustbgpd can copy. That is so for a route with MPLS or another encapsulation",
    ),
    (
        "next_hop_family_unsupported",
        "the table does not install this next-hop family",
    ),
    (
        "link_local_next_hop_scope_missing",
        "the link-local next hop has no interface",
    ),
];

fn fib_rejected_check(reason: &str, meaning: &str, rows: &ListFibRoutesResponse) -> Option<Check> {
    let row = rows.routes.first()?;
    let more = if row.sampling_suppressed_rows > 0 {
        "more than "
    } else {
        ""
    };
    let about = if row.detail.is_empty() {
        String::new()
    } else {
        format!(", {}", row.detail)
    };
    Some(Check {
        name: format!("fib.{reason}"),
        status: CheckStatus::Warn,
        detail: format!(
            "{more}{} BGP route(s) not in Linux: {meaning}. First: {}/{} in table {} ({}){about}. List: \
             rbgp rib fib --reason {reason}",
            rows.total_count,
            row.prefix,
            row.prefix_length,
            table_id_label(row.table_id),
            row.table_name,
        ),
    })
}

/// Tables that no traffic uses, and wanted routes that are not in Linux now.
/// A failed route query ends the search but keeps the checks before it.
async fn fib_table_checks(
    connection: &Connection,
    budget: Duration,
) -> Result<Vec<Check>, tonic::Status> {
    let mut client = connection.rib_listing_client();
    let tables = rpc_with_timeout(
        "ListFibTables",
        budget,
        client.list_fib_tables(ListFibTablesRequest {}),
    )
    .await?
    .into_inner();
    if tables.tables.is_empty() {
        return Ok(Vec::new());
    }
    let mut checks: Vec<Check> = lookup_notes(&tables)
        .into_iter()
        .map(|note| Check {
            name: format!("fib.table.{}.{}.lookup_rule", note.table, note.family),
            status: if note.unused {
                CheckStatus::Warn
            } else {
                CheckStatus::Ok
            },
            detail: note.text,
        })
        .collect();
    for (reason, meaning) in FIB_REJECTIONS {
        let request = ListFibRoutesRequest {
            // No state: a missing next hop is `unresolved`, the others are
            // `rejected`.
            reason: reason.into(),
            page_size: 1,
            ..Default::default()
        };
        match rpc_with_timeout("ListFibRoutes", budget, client.list_fib_routes(request)).await {
            Ok(rows) => checks.extend(fib_rejected_check(reason, meaning, &rows.into_inner())),
            Err(error) => {
                checks.push(collection_check(
                    "fib_routes",
                    "ListFibRoutes",
                    false,
                    &format!("BGP routes missing from Linux, from reason {reason} on"),
                    &error,
                ));
                break;
            }
        }
    }
    Ok(checks)
}

fn fib_next_hop_lookup_check(metrics: &str) -> Option<Check> {
    metrics
        .lines()
        .any(|line| line.trim_end() == "bgp_fib_next_hop_lookup_failing 1")
        .then(|| Check {
            name: "fib.next_hop_lookup".into(),
            status: CheckStatus::Warn,
            detail: "the daemon cannot read the Linux routing table in resolve_via_table. \
                     Installed routes keep their last gateway, also if that path is gone, \
                     and new next hops stay unresolved. The daemon tries again every few \
                     seconds; the log names the error"
                .into(),
        })
}

/// Daemon-lifetime fallbacks caused by the fixed recovery caps or allocation
/// failure, plus a current recovery charge above 75% of the daemon cap when
/// the daemon exports that cap. `None` when the metrics snapshot is
/// unavailable or the daemon predates the counter.
fn update_group_recovery_check(metrics: Option<&str>) -> Option<Check> {
    const NAME: &str = "bgp_update_group_recovery_fallback_total{";
    let metrics = metrics?;
    let mut counts: BTreeMap<String, u64> = BTreeMap::new();
    let mut malformed = false;
    for line in metrics.lines() {
        let Some(rest) = line.strip_prefix(NAME) else {
            continue;
        };
        let parsed = rest.split_once("} ").and_then(|(labels, value)| {
            let cause = parse_metric_labels(labels)?.remove("cause")?;
            Some((cause, value.trim().parse::<u64>().ok()?))
        });
        // A duplicate cause row would let a later value hide an earlier one.
        if parsed.is_none_or(|(cause, value)| counts.insert(cause, value).is_some()) {
            malformed = true;
        }
    }
    if counts.is_empty() && !malformed {
        return None;
    }
    let limited: Vec<String> = UPDATE_GROUP_RECOVERY_LIMIT_CAUSES
        .iter()
        .filter_map(|cause| {
            counts
                .get(*cause)
                .filter(|count| **count > 0)
                .map(|count| format!("{cause}={count}"))
        })
        .collect();
    let gauge = |prefix: &str| {
        metrics
            .lines()
            .find_map(|line| line.strip_prefix(prefix)?.trim().parse::<u64>().ok())
    };
    let pressure = gauge("bgp_update_group_recovery_bytes ")
        .zip(gauge("bgp_update_group_recovery_limit_bytes{scope=\"daemon\"} "))
        .filter(|(charge, cap)| u128::from(*charge) * 4 > u128::from(*cap) * 3)
        .map(|(charge, cap)| {
            format!(
                "the update-group recovery charge is {} of the fixed {} daemon cap (above 75%); further captures can fall back with daemon_limit",
                human_bytes(charge),
                human_bytes(cap)
            )
        });
    let (status, detail) = if malformed {
        (
            CheckStatus::Warn,
            "bgp_update_group_recovery_fallback_total is malformed; inspect /metrics".to_string(),
        )
    } else if limited.is_empty() && pressure.is_none() {
        (
            CheckStatus::Ok,
            format!(
                "no update-group recovery fallback from the fixed recovery caps or allocation failure since daemon start (missing_proof={})",
                counts.get("missing_proof").copied().unwrap_or(0)
            ),
        )
    } else {
        let fallback = (!limited.is_empty()).then(|| {
            format!(
                "update-group recovery fell back to conservative withdrawal under a resource limit since daemon start ({}); affected members over-withdraw and re-announce on resync. Find them with rbgp neighbor <addr> (Recovery Fallback) and the warning log's limiting_peer field",
                limited.join(", ")
            )
        });
        (
            CheckStatus::Warn,
            fallback
                .into_iter()
                .chain(pressure)
                .collect::<Vec<_>>()
                .join("; "),
        )
    };
    Some(Check {
        name: "rib.update_group_recovery".to_string(),
        status,
        detail,
    })
}

/// Report retained neighbors and a full limit with past refusals. A limit
/// can fill with live peers alone, without any graceful restart retention.
fn retained_dynamic_neighbors_check(metrics: Option<&str>, observed_at: u64) -> Option<Check> {
    const SERIES: &str = "bgp_dynamic_neighbor_retained_until_timestamp_seconds{";
    const LISTED: usize = 20;
    let metrics = metrics?;
    // Peer -> (range, its routes retained until, it may hold ours until).
    let mut retained: BTreeMap<String, (String, Option<u64>, Option<u64>)> = BTreeMap::new();
    for line in metrics.lines() {
        let Some((labels, value)) = line
            .strip_prefix(SERIES)
            .and_then(|rest| rest.split_once("} "))
        else {
            continue;
        };
        let (Some(mut labels), Ok(until)) = (parse_metric_labels(labels), value.trim().parse())
        else {
            continue;
        };
        let (Some(peer), Some(range), Some(retention)) = (
            labels.remove("peer"),
            labels.remove("range"),
            labels.remove("retention"),
        ) else {
            continue;
        };
        // A lapsed our_routes hold is removed at the neighbor's next check.
        // A lapsed its_routes deadline stays: the peer manager keeps the
        // neighbor's slot until a check finds the routes gone.
        let its = match retention.as_str() {
            "its_routes" => true,
            "our_routes" if until > observed_at => false,
            _ => continue,
        };
        let entry = retained.entry(peer).or_insert((range, None, None));
        if its {
            entry.1 = Some(until);
        } else {
            entry.2 = Some(until);
        }
    }
    let gauge = |prefix: &str| {
        metrics
            .lines()
            .find_map(|line| line.strip_prefix(prefix)?.trim().parse::<u64>().ok())
    };
    let refused =
        gauge("bgp_inbound_connections_dropped_total{reason=\"dynamic_limit\"} ").unwrap_or(0);
    let full_and_refused = refused > 0 && gauge("bgp_dynamic_neighbor_slots_headroom ") == Some(0);
    if retained.is_empty() {
        return full_and_refused.then(|| Check {
            name: "dynamic_neighbors.limit".into(),
            status: CheckStatus::Warn,
            detail: format!("dynamic neighbor slots full; connections refused at dynamic_neighbor_limit since startup: {refused}; review ranges with `rbgp dynamic-neighbor list`"),
        });
    }
    let until = |what: &str, at: u64| {
        if at <= observed_at {
            format!("{what}: deadline unix {at} passed, awaiting re-check")
        } else {
            format!("{what} until unix {at} ({}s)", at - observed_at)
        }
    };
    let mut listed: Vec<String> = retained
        .iter()
        .take(LISTED)
        .map(|(peer, (range, its, ours))| {
            let reason = match (its, ours) {
                (Some(_), Some(_)) => "both",
                (Some(_), None) => "its_routes",
                _ => "our_routes",
            };
            let deadlines: Vec<String> = its
                .map(|at| until("we retain its routes", at))
                .into_iter()
                .chain(ours.map(|at| until("it may hold ours", at)))
                .collect();
            format!(
                "{peer} (range {range}, reason {reason}: {})",
                deadlines.join(", ")
            )
        })
        .collect();
    if retained.len() > LISTED {
        listed.push(format!(
            "and {} more in bgp_dynamic_neighbor_retained_until_timestamp_seconds",
            retained.len() - LISTED
        ));
    }
    let count = retained.len();
    let mut detail = format!(
        "{count} idle dynamic neighbor{} keep{} a dynamic_neighbor_limit slot for graceful restart retention: {}",
        if count == 1 { "" } else { "s" },
        if count == 1 { "s" } else { "" },
        listed.join("; ")
    );
    // A neighbor kept only for our_routes gives its slot to a new address,
    // so the limit refuses one only when every retained neighbor's routes
    // are retained, as the peer manager last found them, lapsed deadline
    // or not.
    let none_evictable = retained.values().all(|(_, its, _)| its.is_some());
    let status = if full_and_refused && none_evictable {
        detail.push_str(&format!(
            ". The limit is full, none of these gives way to a new address while we retain its routes, and {refused} inbound dynamic connection{} refused at it since daemon start. Raise global.dynamic_neighbor_limit, wait for the deadlines, or remove the range",
            if refused == 1 { " was" } else { "s were" }
        ));
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };
    Some(Check {
        name: "dynamic_neighbors.retained".to_string(),
        status,
        detail,
    })
}

/// A blocking episode can outlive the withheld routes during reconciliation.
/// Merely limited (or unlimited) rows are capacity inventory, not failures.
fn outbound_prefix_limit_checks(
    identity: &str,
    rows: &[crate::proto::OutboundPrefixLimitState],
) -> Vec<Check> {
    rows.iter()
        .filter(|row| row.blocking)
        .map(|row| {
            let usage = if row.usage == u64::MAX {
                "unknown".to_string()
            } else {
                row.usage.to_string()
            };
            let limit = row
                .limit
                .map_or_else(|| "unlimited".to_string(), |limit| limit.to_string());
            let reason = row
                .reason
                .as_deref()
                .filter(|reason| !reason.is_empty())
                .unwrap_or("unknown (daemon omitted reason)");
            Check {
                name: format!(
                    "peer.{identity}.outbound_prefix_limit.{}",
                    row.family
                ),
                status: CheckStatus::Fail,
                detail: format!(
                    "peer {identity} family {} has an open outbound prefix-limit blocking episode: usage {}, limit {limit}, reason {reason}; inspect `rbgp neighbor {identity}`",
                    row.family, usage
                ),
            }
        })
        .collect()
}

/// A blocking inbound scope is withholding a member's net-new prefixes under
/// `max_prefix_action = "block"` while the session stays Established. It is a
/// containment state to act on, not a failed daemon, so it warns.
fn inbound_prefix_limit_checks(
    identity: &str,
    rows: &[crate::proto::InboundPrefixLimitState],
) -> Vec<Check> {
    rows.iter()
        .filter(|row| row.blocking)
        .map(|row| {
            let reason = row
                .reason
                .as_deref()
                .filter(|reason| !reason.is_empty())
                .unwrap_or("unknown (daemon omitted reason)");
            Check {
                name: format!(
                    "peer.{identity}.inbound_prefix_limit.{}.{}",
                    row.family, row.stage
                ),
                status: CheckStatus::Warn,
                detail: format!(
                    "peer {identity} family {} stage {} is withholding net-new received prefixes: usage {}, limit {}, reason {reason}",
                    row.family, row.stage, row.usage, row.limit
                ),
            }
        })
        .collect()
}

/// A family in the RFC 9494 LLGR phase is retained by configuration, possibly
/// for months; warn with the time left instead of failing.
fn llgr_retention_checks(
    identity: &str,
    rows: &[crate::proto::GracefulRestartRetentionState],
) -> Vec<Check> {
    rows.iter()
        .filter(|row| row.phase == "llgr")
        .map(|row| Check {
            name: format!("peer.{identity}.llgr_retention.{}", row.family),
            status: CheckStatus::Warn,
            detail: format!(
                "peer {identity} family {} is in the LLGR stale phase{}; sweep in {}",
                row.family,
                row.stale_routes
                    .map(|n| format!(" holding {n} stale route{}", if n == 1 { "" } else { "s" }))
                    .unwrap_or_default(),
                super::neighbor::retention_remaining_label(row.remaining_seconds)
            ),
        })
        .collect()
}

fn is_ibgp(config: &crate::proto::NeighborConfig, local_asn: Option<u32>) -> Option<bool> {
    // `remote_asn = "internal"` reads remote_asn 0 with its mode; a numeric
    // neighbor (or an older daemon without the mode) is iBGP on the local AS.
    // A per-neighbor `local_asn` override is eBGP-only.
    Some(
        match crate::proto::RemoteAsnMode::try_from(config.remote_asn_mode) {
            Ok(crate::proto::RemoteAsnMode::Internal) => true,
            Ok(crate::proto::RemoteAsnMode::External) => false,
            _ if config.local_asn.is_some() => false,
            _ => config.remote_asn == local_asn?,
        },
    )
}

fn reflector_check(
    document: Option<&toml::Value>,
    neighbors: &[crate::proto::NeighborState],
    local_asn: Option<u32>,
) -> Option<Check> {
    let document = document?;
    let explicit_cluster = config_value(document, &["global", "cluster_id"]).is_some();
    let has_client = neighbors
        .iter()
        .any(|n| n.route_reflector_client && n.retention_only != Some(true));
    if !explicit_cluster && !has_client {
        return None;
    }
    let mut non_clients = Vec::new();
    let mut count = 0;
    for n in neighbors {
        if n.retention_only == Some(true) || n.route_reflector_client {
            continue;
        }
        let cfg = n.config.as_ref()?;
        if is_ibgp(cfg, local_asn)? {
            count += 1;
            if count <= 10 {
                non_clients.push(neighbor_identity(cfg, &n.learned_peer_address));
            }
        }
    }
    if count == 0 || (has_client && count == 1) {
        return None;
    }
    // A dormant dynamic range can supply clients not in ListNeighbors.
    let dormant = config_rows(document, &["dynamic_neighbors"])
        .iter()
        .any(|row| {
            row.get("peer_group")
                .and_then(toml::Value::as_str)
                .is_some_and(|group| {
                    config_value(document, &["peer_groups", group, "route_reflector_client"])
                        .and_then(toml::Value::as_bool)
                        == Some(true)
                })
        });
    let no_clients = !has_client && !dormant;
    let verdict = if no_clients {
        "no clients configured; "
    } else {
        ""
    };
    Some(Check {
        name: "reflection.non_clients".into(),
        status: if no_clients {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        detail: format!(
            "route reflector: {verdict}{count} iBGP non-clients ({}{}); routes learned from one are not reflected to another; verify roles with `rbgp -j neighbor`",
            non_clients.join(", "),
            if count > 10 { ", ..." } else { "" }
        ),
    })
}

fn ipv6_export_check(identity: &str, neighbor: &crate::proto::NeighborState) -> Option<Check> {
    if neighbor.stale
        || neighbor.state != crate::proto::SessionState::Established as i32
        || neighbor.negotiated_session.as_ref()?.ipv6_unicast_withheld != Some(true)
    {
        return None;
    }
    Some(Check {
        name: format!("peer.{identity}.ipv6_export"),
        status: CheckStatus::Warn,
        detail: format!(
            "peer {identity} negotiated ipv6_unicast but export is withheld: no usable IPv6 next hop; set local_ipv6_nexthop to a reachable local IPv6 address"
        ),
    })
}

fn inbound_prefix_bound_check(
    identity: &str,
    neighbor: &crate::proto::NeighborState,
    local_asn: Option<u32>,
) -> Option<Check> {
    let config = neighbor.config.as_ref()?;
    if is_ibgp(config, local_asn)?
        || neighbor.stale
        || !super::prefix_limits::limits_reported(neighbor)
        || neighbor.state != crate::proto::SessionState::Established as i32
        || neighbor.route_reflector_client
        || config.max_prefixes.is_some()
        || has_inbound_bound(neighbor, "aggregate")
    {
        return None;
    }
    // An Established session always reports at least one negotiated family:
    // the FSM refuses an OPEN whose family intersection is empty.
    let negotiated = neighbor
        .negotiated_session
        .as_ref()
        .map_or(&[][..], |session| session.families.as_slice());
    let unbounded: Vec<String> = negotiated
        .iter()
        // Received VPN FlowSpec is discarded before the Adj-RIB-In
        // (ADR-0146 §5): no route accumulates, so nothing needs a bound.
        .filter(|family| {
            !matches!(
                family.as_str(),
                "l3vpn_ipv4_flowspec" | "l3vpn_ipv6_flowspec"
            )
        })
        .filter(|family| !family_bounded(neighbor, family))
        .map(|family| format!("{family} ({})", family_bound_keys(family)))
        .collect();
    if unbounded.is_empty() {
        return None;
    }
    let detail = format!(
        "peer {identity} is Established eBGP with no effective inbound prefix bound for negotiated families {}; configure the listed keys on the neighbor or its peer group. The aggregate max_prefixes is an alternative only outside block mode",
        unbounded.join(", ")
    );
    Some(Check {
        name: format!("peer.{identity}.inbound_prefix_bound"),
        status: CheckStatus::Warn,
        detail,
    })
}

/// Whether a finite bound of either stage covers `family` (`aggregate` or a
/// canonical family label).
fn has_inbound_bound(neighbor: &crate::proto::NeighborState, family: &str) -> bool {
    neighbor
        .inbound_prefix_limits
        .iter()
        .any(|row| row.family == family)
}

/// Whether a finite per-family bound, accepted or received, covers one
/// negotiated family.
fn family_bounded(neighbor: &crate::proto::NeighborState, family: &str) -> bool {
    has_inbound_bound(neighbor, family)
}

/// The per-family keys that can bound `family`, besides the aggregate.
fn family_bound_keys(family: &str) -> String {
    match family {
        "ipv4_unicast" => {
            "max_prefixes_ipv4_unicast or max_prefixes_received_ipv4_unicast".to_string()
        }
        "ipv6_unicast" => {
            "max_prefixes_ipv6_unicast or max_prefixes_received_ipv6_unicast".to_string()
        }
        "l3vpn_ipv4_unicast"
        | "l3vpn_ipv6_unicast"
        | "ipv4_labeled_unicast"
        | "ipv6_labeled_unicast"
        | "l2vpn_evpn"
        | "ipv4_flowspec"
        | "ipv6_flowspec"
        | "rtc" => {
            format!("max_prefixes_{family}")
        }
        _ => linkstate_bound_key(family)
            .unwrap_or("aggregate max_prefixes only")
            .to_string(),
    }
}

/// BGP-LS and BGP-LS VPN have independent accepted-object limits.
fn linkstate_bound_key(family: &str) -> Option<&'static str> {
    match family {
        "linkstate" => Some("max_prefixes_linkstate"),
        "linkstate_vpn" => Some("max_prefixes_linkstate_vpn"),
        _ => None,
    }
}

/// Fold in history order, including ties. An incompatible newer transition
/// supersedes the old one even when only the old state matches the snapshot.
fn last_transition_by_peer(
    events: &[serde_json::Value],
    evicted: bool,
) -> HashMap<&str, (&str, u64)> {
    let mut transitions = HashMap::new();
    for event in events {
        let Some(peer) = event["peer_address"].as_str() else {
            continue;
        };
        if event["session_role"] == "inbound_candidate" {
            // Older daemons kept this role after promotion. The preceding
            // primary's timestamp cannot date a possible replacement.
            transitions.remove(peer);
            continue;
        }
        let kind = event["event_type"].as_str();
        // Retry transitions are evicted oldest first, ahead of lifecycle
        // rows. A retained retry therefore covers later retries, whereas a
        // retained Lost or Added row can have a gap after it.
        match kind {
            Some("session_state_changed") => {}
            Some("session_lost" | "session_established" | "peer_added") if !evicted => {}
            Some(
                "session_lost"
                | "session_established"
                | "peer_added"
                | "peer_removed"
                | "peer_enabled"
                | "peer_disabled",
            ) => {
                transitions.remove(peer);
                continue;
            }
            _ => continue,
        }
        let time = event["timestamp"].as_str().and_then(|s| s.parse().ok());
        if let (Some(state), Some(time)) = (event["new_state"].as_str(), time) {
            // Without a TCP connection the session stays in Connect or moves
            // between Connect and Active on every retry. Date the outage.
            let dialing = |state| matches!(state, "connect" | "active");
            let retry = dialing(state) && event["old_state"].as_str().is_some_and(dialing);
            let since = match transitions.get(peer) {
                Some(&(last, since)) if retry && dialing(last) => since,
                _ if retry => {
                    // The first dial can precede the returned history window.
                    transitions.remove(peer);
                    continue;
                }
                _ => time,
            };
            transitions.insert(peer, (state, since));
        } else {
            transitions.remove(peer);
        }
    }
    transitions
}

fn state_entry_time(transition: Option<&(&str, u64)>, state: &str) -> Option<u64> {
    let &(entered, time) = transition?;
    let expected = match state {
        "OpenSent" => "open_sent",
        "OpenConfirm" => "open_confirm",
        "Stale" | "Unknown" => return None,
        other => other,
    };
    entered.eq_ignore_ascii_case(expected).then_some(time)
}

/// A crash hold can outlive the session. Its replacement may never leave
/// Idle. Only a matching manager disable dates the hold, not an FSM event
/// or a subsequent ordinary disable.
fn crash_holds_by_peer(events: &[serde_json::Value]) -> HashMap<&str, (&str, u64)> {
    let mut holds = HashMap::new();
    for event in events {
        let Some(peer) = event["peer_address"].as_str() else {
            continue;
        };
        match event["event_type"].as_str() {
            Some("peer_disabled") => {
                if let Some(reason) = event["reason"].as_str()
                    && reason.starts_with("session task crashed at unix time ")
                    && reason.contains("; peer latched disabled;")
                    && !reason.contains("[REDACTED]")
                    && let Some(time) = event["timestamp_unix_seconds"].as_u64()
                {
                    holds.insert(peer, (reason, time));
                }
            }
            Some("peer_added" | "peer_removed" | "peer_enabled") => {
                holds.remove(peer);
            }
            _ => {}
        }
    }
    holds
}

/// A max-prefix breach ends an Established session, and no other starts
/// while the hold lasts. A loss therefore dates the hold only if nothing after
/// it shows that the peer ran, was enabled or was replaced. The loss event of
/// the hold itself can be missing.
fn max_prefix_holds_by_peer(events: &[serde_json::Value]) -> HashMap<&str, u64> {
    let mut holds = HashMap::new();
    for event in events {
        let Some(peer) = event["peer_address"].as_str() else {
            continue;
        };
        match event["event_type"].as_str() {
            Some("session_lost") => {
                if let Some(time) = event["timestamp_unix_seconds"].as_u64() {
                    holds.insert(peer, time);
                } else {
                    holds.remove(peer);
                }
            }
            Some("session_state_changed") if event["new_state"] == "idle" => {}
            Some(
                "session_state_changed"
                | "session_established"
                | "peer_added"
                | "peer_removed"
                | "peer_enabled",
            ) => {
                holds.remove(peer);
            }
            _ => {}
        }
    }
    holds
}

/// Most recent retained session-loss timestamp per peer, used to
/// distinguish current instability from an old daemon-lifetime counter.
fn last_loss_by_peer(events: &[serde_json::Value]) -> HashMap<String, u64> {
    last_event_by_peer(events, |event| {
        event.get("event_type").and_then(|v| v.as_str()) == Some("session_lost")
    })
}

/// Latest retained operator intent per peer.
///
/// The daemon returns the retained vector oldest-to-newest. Fold that order
/// directly: lifecycle events can share a timestamp, and unrelated
/// later FSM events must not erase the most recent enable/disable intent.
fn latest_admin_state_by_peer(events: &[serde_json::Value]) -> HashMap<String, RetainedAdminState> {
    let mut map = HashMap::new();
    for event in events {
        let state = match event.get("event_type").and_then(|v| v.as_str()) {
            Some("peer_enabled") => RetainedAdminState::Enabled,
            Some("peer_disabled") => RetainedAdminState::Disabled,
            _ => continue,
        };
        let Some(peer) = event
            .get("peer_address")
            .and_then(|v| v.as_str())
            .filter(|peer| !peer.is_empty())
        else {
            continue;
        };
        map.insert(peer.to_string(), state);
    }
    map
}

/// Warn when an enabled iBGP neighbor or route-reflector client configures or
/// negotiates EVPN without an effective EVPN (`max_prefixes_l2vpn_evpn`) or
/// aggregate (`max_prefixes`) inbound prefix limit.
fn evpn_inbound_prefix_bound_check(
    identity: &str,
    neighbor: &crate::proto::NeighborState,
    local_asn: Option<u32>,
    effective_config: Option<&toml::Value>,
) -> Option<Check> {
    let config = neighbor.config.as_ref()?;
    if neighbor.stale
        || !super::prefix_limits::limits_reported(neighbor)
        || matches!(
            crate::proto::NeighborAdminState::try_from(neighbor.admin_state),
            Ok(crate::proto::NeighborAdminState::OperatorDisabled
                | crate::proto::NeighborAdminState::ConfigAdminDown)
        )
    {
        return None;
    }
    let ibgp = is_ibgp(config, local_asn).unwrap_or(false);
    if !ibgp && !neighbor.route_reflector_client {
        return None;
    }
    let negotiates_evpn = neighbor
        .negotiated_session
        .as_ref()
        .is_some_and(|session| session.families.iter().any(|f| f == "l2vpn_evpn"));
    let configures_evpn = config.families.iter().any(|f| f == "l2vpn_evpn");
    if !negotiates_evpn && !configures_evpn {
        return None;
    }
    // Aggregate `max_prefixes` counts `known_evpn` alongside every other
    // counted family, so a finite aggregate limit already protects EVPN.
    if config.max_prefixes.is_some()
        || has_inbound_bound(neighbor, "aggregate")
        || has_inbound_bound(neighbor, "l2vpn_evpn")
    {
        return None;
    }
    // An unbound interface-only neighbor has no session actor yet, so the
    // daemon leaves `inbound_prefix_limits` empty; fall back to the daemon's
    // effective TOML (neighbor and peer group) instead of false-warning.
    if output::discovery_state_label(neighbor).is_some_and(|state| state != "bound") {
        let doc = effective_config?;
        if effective_config_bounds_unbound_evpn_peer(doc, config) {
            return None;
        }
    }
    let role = match (ibgp, neighbor.route_reflector_client) {
        (true, true) => "iBGP route-reflector client",
        (true, false) => "iBGP",
        (false, true) => "route-reflector client",
        (false, false) => unreachable!(),
    };
    let evpn_state = if negotiates_evpn {
        "negotiates l2vpn_evpn"
    } else {
        "configures l2vpn_evpn"
    };
    let advice = match neighbor.max_prefix_action.as_str() {
        "block" => {
            "configure max_prefixes_l2vpn_evpn on the neighbor or its peer group, set above the peer's current EVPN route count (under max_prefix_action = \"block\", net-new EVPN routes above the limit are withheld without teardown; aggregate max_prefixes is rejected in block mode)"
        }
        "warning" => {
            "configure max_prefixes_l2vpn_evpn or aggregate max_prefixes on the neighbor or its peer group, set above the peer's current EVPN route count (max_prefix_action = \"warning\" reports crossings without capping routes; with the default shutdown action, reaching the limit tears down the session)"
        }
        _ => {
            "configure max_prefixes_l2vpn_evpn on the neighbor or its peer group (or aggregate max_prefixes when max_prefix_action is not \"block\"), set above the peer's current EVPN route count — with the default shutdown action, reaching the limit or applying a per-family limit below current usage tears down the session"
        }
    };
    Some(Check {
        name: format!("peer.{identity}.evpn_prefix_bound"),
        status: CheckStatus::Warn,
        detail: format!(
            "peer {identity} is {role} and {evpn_state} with no effective inbound EVPN prefix limit; {advice}"
        ),
    })
}

fn effective_config_bounds_unbound_evpn_peer(
    document: &toml::Value,
    config: &crate::proto::NeighborConfig,
) -> bool {
    // A configured `0` is a valid finite limit (`count > 0` triggers on the
    // first route), not "unlimited".
    let finite_u32 = |table: &toml::Value, key: &str| {
        table
            .get(key)
            .and_then(toml::Value::as_integer)
            .is_some_and(|v| u32::try_from(v).is_ok())
    };
    let group_table = |name: &str| {
        (!name.is_empty())
            .then(|| {
                document
                    .get("peer_groups")
                    .and_then(|groups| groups.get(name))
            })
            .flatten()
    };
    let row = document
        .get("neighbors")
        .and_then(toml::Value::as_array)
        .and_then(|rows| {
            rows.iter().find(|row| {
                row.get("interface").and_then(toml::Value::as_str)
                    == Some(config.interface.as_str())
                    && row
                        .get("address")
                        .and_then(toml::Value::as_str)
                        .unwrap_or_default()
                        .is_empty()
            })
        });
    let group = row
        .and_then(|row| row.get("peer_group").and_then(toml::Value::as_str))
        .and_then(group_table)
        .or_else(|| group_table(&config.peer_group));
    let has_limit = |key: &str| {
        row.is_some_and(|row| finite_u32(row, key))
            || group.is_some_and(|group| finite_u32(group, key))
    };
    has_limit("max_prefixes_l2vpn_evpn") || has_limit("max_prefixes")
}

/// What doctor knows about interface-only neighbor discovery (ADR-0142).
struct UnnumberedEvidence<'a> {
    /// `[global.unnumbered] ra_interval_secs`: the peer's Router
    /// Advertisements are expected at least this often.
    ra_interval_secs: u64,
    /// `[global.unnumbered] router_advertisements`: whether this router
    /// advertises itself so the peer can discover it.
    router_advertisements: bool,
    /// When the daemon started, the earliest discovery could have begun.
    daemon_started_unix: Option<u64>,
    metrics: Option<&'a str>,
}

impl<'a> UnnumberedEvidence<'a> {
    fn new(
        document: Option<&toml::Value>,
        daemon_started_unix: Option<u64>,
        metrics: Option<&'a str>,
    ) -> Self {
        let setting = |key: &str| {
            document.and_then(|document| config_value(document, &["global", "unnumbered", key]))
        };
        Self {
            ra_interval_secs: setting("ra_interval_secs")
                .and_then(toml::Value::as_integer)
                .and_then(|secs| u64::try_from(secs).ok())
                .unwrap_or(10),
            router_advertisements: setting("router_advertisements")
                .and_then(toml::Value::as_bool)
                .unwrap_or(true),
            daemon_started_unix,
            metrics,
        }
    }

    /// One unlabelled or `peer`-labelled counter sample from the scrape.
    fn counter(&self, series: &str) -> u64 {
        self.metrics
            .and_then(|metrics| {
                metrics
                    .lines()
                    .find_map(|line| line.strip_prefix(series)?.strip_prefix(' '))
            })
            .and_then(|value| value.trim().parse().ok())
            .unwrap_or(0)
    }
}

/// Most recent retained session event on `interface` (a scoped
/// `addr%interface` peer): a binding coming or going restarts discovery's
/// wait.
fn last_event_on_interface(events: &[serde_json::Value], interface: &str) -> Option<u64> {
    events
        .iter()
        .filter(|event| {
            event
                .get("peer_address")
                .and_then(|v| v.as_str())
                .and_then(|peer| peer.rsplit_once('%'))
                .is_some_and(|(_, scope)| scope == interface)
        })
        .filter_map(|event| event.get("timestamp")?.as_str()?.parse::<u64>().ok())
        .max()
}

/// `interface_only.<if>.*`: where an interface-only neighbor's discovery
/// stands, whether admission refused the address it learned, and whether a
/// second router shares its link. `last_error` is the unbound neighbor's,
/// which names a refusal. A bound neighbor's session is checked like any
/// other peer's; an unbound one held down is named here, because the hold
/// outlasts discovery. As for any peer, a max-prefix restart countdown is a
/// timed, yellow hold unless a session-crash latch also holds it.
#[expect(clippy::too_many_arguments, reason = "snapshot fields")]
fn interface_only_checks(
    interface: &str,
    discovery: &str,
    last_error: &str,
    admin_state: Option<&str>,
    max_prefix_restart_remaining_millis: Option<u64>,
    last_event_unix: Option<u64>,
    evidence: &UnnumberedEvidence<'_>,
    now: u64,
) -> Vec<Check> {
    let name = |what: &str| format!("interface_only.{interface}.{what}");
    let mut checks = Vec::new();
    let unbound = discovery != "bound";
    let reported = reported_admin_state(admin_state);
    let restart = max_prefix_restart_remaining_millis.filter(|_| {
        unbound && matches!(reported, Some(ReportedAdminState::MaxPrefixLatched) | None)
    });
    let latch = held_latch(admin_state).filter(|_| unbound);
    let disabled_detail = unbound
        .then(|| match reported {
            Some(ReportedAdminState::OperatorDisabled) => Some(format!(
                "interface-only neighbor on {interface} is administratively disabled by operator"
            )),
            Some(ReportedAdminState::ConfigAdminDown) => Some(format!(
                "interface-only neighbor on {interface} is administratively disabled by config admin_down"
            )),
            _ => None,
        })
        .flatten();
    if let Some(remaining) = restart {
        checks.push(Check {
            name: name("session"),
            status: CheckStatus::Warn,
            detail: format!(
                "interface-only neighbor on {interface} is intentionally held down after \
                 max-prefix shutdown; automatic restart countdown has {remaining}ms remaining"
            ),
        });
    } else if let Some(latch) = latch {
        // Severity as for any peer held by a latch: red once it has been
        // stuck past the bound.
        let (status, since) = match last_event_unix.and_then(|ts| now.checked_sub(ts)) {
            Some(elapsed) => (
                if elapsed >= STUCK_PEER_SECS {
                    CheckStatus::Fail
                } else {
                    CheckStatus::Warn
                },
                format!("for {}", output::format_duration(elapsed)),
            ),
            None => (CheckStatus::Warn, "for an unknown duration".to_string()),
        };
        let cause = if last_error.is_empty() {
            String::new()
        } else {
            format!("; last error: {}", redact_text(last_error))
        };
        checks.push(Check {
            name: name("session"),
            status,
            detail: format!(
                "interface-only neighbor on {interface} is {latch} {since}{cause}; it stays down, even once a peer is discovered. Once a peer address is bound on the link, `rbgp neighbor {interface} enable` clears it"
            ),
        });
    } else if let Some(detail) = disabled_detail {
        checks.push(Check {
            name: name("session"),
            status: CheckStatus::Ok,
            detail,
        });
    }
    // An address was learned and admission turned it away: discovery itself
    // worked, so the refusal replaces the discovery hints.
    let refusal = (discovery == "awaiting_discovery")
        .then(|| {
            if last_error.starts_with("bmp_identity_conflict:") {
                Some((
                    "bmp",
                    format!(
                        "interface-only neighbor on {interface}: {last_error}. Another BMP-monitored neighbor holds that address and a BMP collector cannot tell the two sessions apart; set on_identity_conflict = \"exclude\" on every collector to admit it without BMP"
                    ),
                ))
            } else if last_error.starts_with("shared_address_feature:") {
                Some((
                    "admission",
                    format!(
                        "interface-only neighbor on {interface}: {last_error}. BFD, TCP MD5, TCP-AO, GTSM and log_level state is keyed by the bare address and cannot serve two neighbors"
                    ),
                ))
            } else {
                None
            }
        })
        .flatten();
    let refused = refusal.is_some();
    if let Some((what, detail)) = refusal {
        checks.push(Check {
            name: name(what),
            status: CheckStatus::Warn,
            detail,
        });
    }
    let discovery_check = match discovery {
        _ if refused => None,
        "interface_missing" => Some((
            CheckStatus::Fail,
            format!(
                "interface-only neighbor on {interface}: the interface does not exist; create it or fix the neighbor's `interface`"
            ),
        )),
        "link_down" => Some((
            CheckStatus::Warn,
            if matches!(reported, Some(ReportedAdminState::Enabled)) {
                format!(
                    "interface-only neighbor on {interface}: the link is down (carrier or admin); the session starts when it comes up"
                )
            } else {
                format!(
                    "interface-only neighbor on {interface}: the link is down (carrier or admin)"
                )
            },
        )),
        "awaiting_discovery" => {
            let since = last_event_unix.max(evidence.daemon_started_unix);
            let bound = 3 * evidence.ra_interval_secs;
            match since.and_then(|since| now.checked_sub(since)) {
                Some(waited) if waited < bound => Some((
                    CheckStatus::Ok,
                    format!(
                        "interface-only neighbor on {interface}: waiting for the peer's Router Advertisement ({})",
                        output::format_duration(waited)
                    ),
                )),
                None => Some((
                    CheckStatus::Warn,
                    format!(
                        "interface-only neighbor on {interface}: waiting for the peer's Router Advertisement for an unknown duration"
                    ),
                )),
                Some(waited) => {
                    let waited = output::format_duration(waited);
                    let own = if evidence.router_advertisements {
                        ""
                    } else {
                        "; this router sends no Router Advertisements (router_advertisements = false), so the peer cannot discover it unless another router advertises on the link"
                    };
                    Some((
                        CheckStatus::Warn,
                        format!(
                            "interface-only neighbor on {interface}: no peer address learned for {waited}, at least three RA intervals ({bound}s). The peer may send no Router Advertisements: on FRR, check for `no bgp ipv6-auto-ra`, and use `neighbor {interface} interface v6only` so FRR does not prefer an IPv4 /30 or /31 session{own}"
                        ),
                    ))
                }
            }
        }
        _ => None,
    };
    if let Some((status, detail)) = discovery_check {
        checks.push(Check {
            name: name("discovery"),
            status,
            detail,
        });
    }
    let conflicts = evidence.counter(&format!(
        "bgp_unnumbered_ra_conflicts_total{{peer=\"interface:{interface}\"}}"
    ));
    if conflicts > 0 {
        checks.push(Check {
            name: name("multiple_routers"),
            status: CheckStatus::Warn,
            detail: format!(
                "interface-only neighbor on {interface}: a second router was seen on the link {conflicts} time{} since the daemon started (`multiple_routers_on_link` in the log); an interface-only link has one peer",
                if conflicts == 1 { "" } else { "s" }
            ),
        });
    }
    checks
}

/// `unnumbered.ra_socket`: failed opens of a discovery socket since the
/// daemon started. Each is retried, so a count shows trouble, not that it
/// persists.
fn ra_socket_check(evidence: &UnnumberedEvidence<'_>) -> Option<Check> {
    let failures = evidence.counter("bgp_unnumbered_ra_socket_open_failures_total");
    (failures > 0).then(|| Check {
        name: "unnumbered.ra_socket".to_string(),
        status: CheckStatus::Warn,
        detail: format!(
            "{failures} failed open{} of an interface's Router Advertisement socket since the daemon started (`cannot open RA socket` in the log); discovery retries with backoff, but a persistent failure leaves that interface's neighbor undiscovered",
            if failures == 1 { "" } else { "s" }
        ),
    })
}

/// The neighbor's `peer` metric label: `interface:<name>` for an
/// interface-only neighbor, whose series name its interface, else its
/// identity (scoped for a link-local neighbor).
fn metric_label_of(identity: &str, n: &crate::proto::NeighborState) -> String {
    match n.config.as_ref() {
        Some(config) if config.address.is_empty() && !config.interface.is_empty() => {
            format!("interface:{}", config.interface)
        }
        _ => identity.to_string(),
    }
}

/// [`metric_label_of`] for a support-bundle row.
fn metric_peer_label(identity: &str, row: &JsonNeighbor) -> String {
    if row.address.is_empty() && !row.interface.is_empty() {
        format!("interface:{}", row.interface)
    } else {
        identity.to_string()
    }
}

/// A neighbor's identity in check names: its address, scoped for a
/// link-local neighbor; for an interface-only neighbor (empty address), its
/// learned address on its interface, or the interface while unbound. A
/// neighbor in a VRF has the VRF in front, as in its metric labels.
fn neighbor_identity(config: &crate::proto::NeighborConfig, learned: &str) -> String {
    let identity = match (config.address.is_empty(), learned.is_empty()) {
        (true, true) if !config.interface.is_empty() => config.interface.clone(),
        (true, false) => peer_identity(learned, &config.interface),
        _ => peer_identity(&config.address, &config.interface),
    };
    super::neighbor::target_label(&identity, config.vrf.as_deref())
}

fn peer_identity(address: &str, interface: &str) -> String {
    if interface.is_empty() {
        address.to_string()
    } else {
        format!("{address}%{interface}")
    }
}

#[derive(Default)]
struct GtsmInventory {
    static_peers: HashMap<String, Option<u8>>,
    peer_groups: HashMap<String, Option<u8>>,
}

#[derive(Default)]
struct AdminEnabledInventory {
    peers: HashMap<String, Option<bool>>,
}

fn configured_gtsm_hops(row: &toml::Value, group: Option<&toml::Value>) -> Option<u8> {
    let setting = |name| {
        row.get(name)
            .or_else(|| group.and_then(|group| group.get(name)))
    };
    if setting("ttl_security").and_then(toml::Value::as_bool) != Some(true) {
        return None;
    }
    match setting("ttl_security_hops") {
        None => Some(1),
        Some(value) => value
            .as_integer()
            .and_then(|hops| u8::try_from(hops).ok())
            .filter(|hops| *hops != 0),
    }
}

fn insert_unique(map: &mut HashMap<String, Option<u8>>, key: String, hops: u8) {
    match map.entry(key) {
        std::collections::hash_map::Entry::Vacant(entry) => {
            entry.insert(Some(hops));
        }
        std::collections::hash_map::Entry::Occupied(mut entry) => {
            entry.insert(None);
        }
    }
}

fn md5_configured_peers(value: &toml::Value) -> BTreeSet<String> {
    let mut peers = BTreeSet::new();
    for row in value
        .get("neighbors")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
    {
        let group = row
            .get("peer_group")
            .and_then(toml::Value::as_str)
            .and_then(|name| value.get("peer_groups")?.get(name));
        let configured = row.get("md5_password").is_some()
            || group.is_some_and(|group| group.get("md5_password").is_some());
        if !configured {
            continue;
        }
        let address = row
            .get("address")
            .and_then(toml::Value::as_str)
            .unwrap_or_default();
        let interface = row
            .get("interface")
            .and_then(toml::Value::as_str)
            .unwrap_or_default();
        peers.insert(peer_identity(address, interface));
    }
    peers
}

fn md5_connect_check(
    identity: &str,
    state: &str,
    stale: bool,
    md5_configured: bool,
) -> Option<Check> {
    if stale || state != "Connect" || !md5_configured {
        return None;
    }
    Some(Check {
        name: format!("peer.{identity}.md5_password"),
        status: CheckStatus::Warn,
        detail: format!(
            "peer {identity} has TCP MD5 configured and is in Connect; confirm the MD5 password matches on both sides (the password is not printed). The kernel drops mismatched packets before BGP can send a NOTIFICATION. Run 'nstat -az TcpExtTCPMD5Failure TcpExtTCPMD5NotFound' to check for a rising count (wrong password, or none sent); without nstat, read /proc/net/netstat."
        ),
    })
}

fn gtsm_inventory(value: &toml::Value) -> GtsmInventory {
    let mut inventory = GtsmInventory::default();
    for row in value
        .get("neighbors")
        .and_then(toml::Value::as_array)
        .into_iter()
        .flatten()
    {
        let group = row
            .get("peer_group")
            .and_then(toml::Value::as_str)
            .and_then(|name| value.get("peer_groups")?.get(name));
        let Some(hops) = configured_gtsm_hops(row, group) else {
            continue;
        };
        let address = row
            .get("address")
            .and_then(toml::Value::as_str)
            .unwrap_or_default();
        let interface = row
            .get("interface")
            .and_then(toml::Value::as_str)
            .unwrap_or_default();
        let vrf = row.get("vrf").and_then(toml::Value::as_str);
        insert_unique(
            &mut inventory.static_peers,
            super::neighbor::target_label(&peer_identity(address, interface), vrf),
            hops,
        );
    }
    for (name, row) in value
        .get("peer_groups")
        .and_then(toml::Value::as_table)
        .into_iter()
        .flat_map(toml::map::Map::iter)
    {
        if let Some(hops) = configured_gtsm_hops(row, None) {
            insert_unique(&mut inventory.peer_groups, name.clone(), hops);
        }
    }
    inventory
}

fn parse_metric_labels(input: &str) -> Option<HashMap<String, String>> {
    let mut labels = HashMap::new();
    let mut rest = input;
    while !rest.is_empty() {
        let (name, after_name) = rest.split_once('=')?;
        if name.is_empty() || !after_name.starts_with('"') {
            return None;
        }
        let mut value = String::new();
        let mut escaped = false;
        let mut end = None;
        for (offset, ch) in after_name[1..].char_indices() {
            if escaped {
                value.push(match ch {
                    'n' => '\n',
                    '\\' => '\\',
                    '"' => '"',
                    _ => return None,
                });
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                end = Some(offset + 2);
                break;
            } else {
                value.push(ch);
            }
        }
        let end = end?;
        if labels.insert(name.to_string(), value).is_some() {
            return None;
        }
        rest = &after_name[end..];
        if rest.is_empty() {
            break;
        }
        rest = rest.strip_prefix(',')?;
    }
    Some(labels)
}

fn admin_enabled_inventory(metrics: &str) -> Option<AdminEnabledInventory> {
    let mut inventory = AdminEnabledInventory::default();
    for line in metrics.lines() {
        let Some(rest) = line.strip_prefix("bgp_peer_admin_enabled{") else {
            continue;
        };
        let (label_text, value_text) = rest.split_once("} ")?;
        let labels = parse_metric_labels(label_text)?;
        let peer = labels.get("peer")?.clone();
        let interface = labels.get("interface")?.clone();
        let enabled = match value_text {
            "0" => false,
            "1" => true,
            _ => return None,
        };
        let key = if let Some(name) = peer.strip_prefix("interface:") {
            if interface.is_empty() || name != interface {
                continue;
            }
            peer
        } else {
            match peer.split_once('%') {
                Some((_, scope)) if !interface.is_empty() && scope == interface => peer,
                Some(_) => continue,
                None => peer_identity(&peer, &interface),
            }
        };
        match inventory.peers.entry(key) {
            std::collections::hash_map::Entry::Vacant(entry) => {
                entry.insert(Some(enabled));
            }
            std::collections::hash_map::Entry::Occupied(mut entry) => {
                entry.insert(None);
            }
        }
    }
    (!inventory.peers.is_empty()).then_some(inventory)
}

fn gtsm_advisory_check(
    record: &NeighborDoctorRecord,
    session_evidence: SessionHistoryEvidence,
    inventory: Option<&GtsmInventory>,
    admin_enabled: Option<&AdminEnabledInventory>,
) -> Option<Check> {
    let held = match reported_admin_state(record.support.admin_state) {
        Some(ReportedAdminState::Enabled) => false,
        Some(_) => true,
        None => matches!(
            session_evidence,
            SessionHistoryEvidence::Retained {
                latest_admin_state: Some(RetainedAdminState::Disabled),
                ..
            }
        ),
    };
    if record.support.stale
        || record.support.state == "Established"
        || record
            .support
            .discovery_state
            .is_some_and(|state| state != "bound")
        || record.support.flap_count != 0
        || record.max_prefix_restart_remaining_millis.is_some()
        || held
    {
        return None;
    }
    let inventory = inventory?;
    let hops = if record.support.is_dynamic {
        let peer_group = &record.support.accepted_dynamic_range.as_ref()?.peer_group;
        inventory.peer_groups.get(peer_group).copied().flatten()?
    } else {
        inventory
            .static_peers
            .get(&super::neighbor::target_label(
                &peer_identity(&record.support.address, &record.support.interface),
                record.support.vrf.as_deref(),
            ))
            .copied()
            .flatten()?
    };
    if admin_enabled?
        .peers
        .get(&metric_peer_label(&record.identity, &record.support))
        != Some(&Some(true))
    {
        return None;
    }
    Some(Check {
        name: format!("peer.{}.ttl_security", record.identity),
        status: CheckStatus::Warn,
        detail: format!(
            "peer {} has ttl_security enabled (ttl_security_hops={hops}) and has not established during the current session-task lifetime; GTSM drops occur in the kernel before BGP and produce no NOTIFICATION. Confirm the peer transmits TTL/Hop Limit 255 and that ttl_security_hops covers the actual path; this is an advisory, not a diagnosis.",
            record.identity
        ),
    })
}

fn last_event_by_peer(
    events: &[serde_json::Value],
    include: impl Fn(&serde_json::Value) -> bool,
) -> HashMap<String, u64> {
    let mut map: HashMap<String, u64> = HashMap::new();
    for event in events {
        if !include(event) {
            continue;
        }
        let Some(peer) = event.get("peer_address").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(ts) = event
            .get("timestamp")
            .and_then(|v| v.as_str())
            .and_then(|s| s.parse::<u64>().ok())
        else {
            continue;
        };
        let entry = map.entry(peer.to_string()).or_insert(0);
        *entry = (*entry).max(ts);
    }
    map
}

/// Count every detected report, even if its contents cannot go in the bundle.
fn sweep_crash_reports(crash_dir: &Path, bundle: &mut Bundle) -> (CheckStatus, String) {
    let entries = match fs::read_dir(crash_dir) {
        Ok(entries) => entries,
        // The daemon creates crash/ on the first panic.
        Err(e)
            if e.kind() == std::io::ErrorKind::NotFound
                && !crash_dir.is_symlink()
                && crash_dir.parent().is_some_and(Path::is_dir) =>
        {
            return (
                CheckStatus::Ok,
                format!("no panic reports in {}", crash_dir.display()),
            );
        }
        Err(e) => {
            return (
                CheckStatus::Warn,
                format!(
                    "panic report inventory unknown in {}: {e}",
                    crash_dir.display()
                ),
            );
        }
    };
    let mut partial = false;
    let mut names = Vec::new();
    for entry in entries {
        let Ok(entry) = entry else {
            partial = true;
            continue;
        };
        let name = entry.file_name();
        let bytes = name.as_encoded_bytes();
        if bytes.starts_with(b"panic-") && bytes.ends_with(b".toml") {
            names.push(name);
        }
    }
    let found = names.len();
    if found == 0 {
        return if partial {
            (
                CheckStatus::Warn,
                format!(
                    "panic report inventory unknown: incomplete listing of {}",
                    crash_dir.display()
                ),
            )
        } else {
            (
                CheckStatus::Ok,
                format!("no panic reports in {}", crash_dir.display()),
            )
        };
    }
    // Timestamped names: lexicographic sort is chronological. Newest first.
    names.sort_unstable_by(|a, b| b.cmp(a));
    names.truncate(MAX_CRASH_REPORTS);
    let mut attached = 0;
    for name in names {
        let Some(name) = name.to_str() else { continue };
        let path = crash_dir.join(name);
        if let Some(contents) = read_state_file(&path, true, MAX_CRASH_BYTES) {
            bundle.add(
                &format!("crashes/{name}"),
                redact_text(&contents).into_bytes(),
            );
            attached += 1;
        }
    }
    let qualifier = if partial {
        "partial inventory: at least "
    } else {
        ""
    };
    (
        CheckStatus::Fail,
        format!(
            "{qualifier}{found} panic report(s) found in {}; {attached} attached",
            crash_dir.display()
        ),
    )
}

// ---- first-deploy probes (LAN-482) ----------------------------------
//
// All probes are read-only: TCP connects that are immediately dropped, a
// test-bind that is immediately released, statvfs/access, and /proc
// reads. Each network touch is bounded by [`PROBE_TIMEOUT_SECS`].

/// Host probes must inspect the daemon's network namespace, not a remote CLI's.
#[cfg(target_os = "linux")]
fn host_ipv6_is_local(connection: Option<&Connection>, daemon_address: &str) -> bool {
    if !daemon_address.starts_with("unix://") {
        return false;
    }
    let Some(connection) = connection else {
        return false;
    };
    let Some(process) = connection.local_process() else {
        return false;
    };
    shares_network_namespace(process.pid) && connection.local_process() == Some(process)
}

#[cfg(target_os = "linux")]
fn shares_network_namespace(pid: impl std::fmt::Display) -> bool {
    let local = fs::read_link("/proc/self/ns/net");
    let daemon = fs::read_link(format!("/proc/{}/ns/net", pid));
    match (local, daemon) {
        (Ok(local), Ok(daemon)) => local == daemon,
        (Ok(_), Err(error)) if error.kind() == std::io::ErrorKind::PermissionDenied => {
            use std::os::unix::fs::MetadataExt as _;

            // Linux can deny access to another user's namespace link even for
            // socket group members. The net/dev inode belongs to the network namespace.
            let local = fs::metadata("/proc/self/net/dev");
            let daemon = fs::metadata(format!("/proc/{}/net/dev", pid));
            matches!((local, daemon), (Ok(a), Ok(b)) if (a.dev(), a.ino()) == (b.dev(), b.ino()))
        }
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn host_ipv6_checks(document: &toml::Value, local: bool) -> Vec<Check> {
    let mut interfaces = BTreeMap::new();
    for row in config_rows(document, &["neighbors"]) {
        let Some(interface) = row.get("interface").and_then(toml::Value::as_str) else {
            continue;
        };
        let address = row
            .get("address")
            .and_then(toml::Value::as_str)
            .unwrap_or("");
        if address.is_empty()
            || address
                .parse::<std::net::Ipv6Addr>()
                .is_ok_and(|a| a.is_unicast_link_local())
        {
            interfaces.insert(interface, address.is_empty());
        }
    }
    if interfaces.is_empty() {
        return Vec::new();
    }
    let inspector = local.then(crate::host_ipv6::Inspector::new);
    let mut checks = Vec::new();
    for (interface, interface_only) in interfaces {
        let Some(inspector) = &inspector else {
            checks.push(Check {
                name: format!("interface.{interface}.ipv6_state_unavailable"),
                status: CheckStatus::Warn,
                detail: format!("interface {interface}: run doctor through a local Unix socket in the daemon's network namespace to inspect IPv6 prerequisites"),
            });
            continue;
        };
        let Some(findings) = inspector.inspect(interface, interface_only) else {
            continue;
        };
        for finding in findings {
            checks.push(Check {
                name: format!("interface.{interface}.{}", finding.condition),
                status: if finding.unusable {
                    CheckStatus::Fail
                } else {
                    CheckStatus::Warn
                },
                detail: format!(
                    "interface {interface}: {}: {}",
                    finding.condition, finding.detail
                ),
            });
        }
    }
    checks
}

/// Read a documented key path without projecting the daemon's config schema.
/// The effective document is parsed once and shared by all doctor checks.
fn config_value<'a>(document: &'a toml::Value, path: &[&str]) -> Option<&'a toml::Value> {
    path.iter().try_fold(document, |value, key| value.get(*key))
}

fn config_rows<'a>(document: &'a toml::Value, path: &[&str]) -> &'a [toml::Value] {
    config_value(document, path)
        .and_then(toml::Value::as_array)
        .map_or(&[], Vec::as_slice)
}

fn config_addresses(document: &toml::Value, path: &[&str]) -> Vec<String> {
    config_rows(document, path)
        .iter()
        .filter_map(|row| row.get("address").and_then(toml::Value::as_str))
        .map(str::to_string)
        .collect()
}

fn config_listen_port(document: &toml::Value) -> Option<u16> {
    config_value(document, &["global", "listen_port"])
        .and_then(toml::Value::as_integer)
        .and_then(|port| u16::try_from(port).ok())
}

fn rpki_vrp_table_check(configured_caches: &[String], metrics: Option<&str>) -> Option<Check> {
    if configured_caches.is_empty() {
        return None;
    }
    let Some(metrics) = metrics else {
        return Some(Check {
            name: "rpki.vrp_table".to_string(),
            status: CheckStatus::Warn,
            detail: "RPKI caches are configured but the metrics snapshot is unavailable; \
                     rerun doctor after the metrics RPC succeeds"
                .to_string(),
        });
    };
    let count = crate::commands::control::rpki_vrp_count_sum(metrics);
    let readiness = crate::commands::control::rpki_cache_end_of_data_readiness(metrics);
    let (status, detail) = match (count, readiness) {
        (None, _) => (
            CheckStatus::Warn,
            "RPKI caches are configured but bgp_rpki_vrps is absent or malformed; \
             inspect /metrics and RTR synchronization"
                .to_string(),
        ),
        (_, None) => (
            CheckStatus::Warn,
            "RPKI caches are configured but bgp_rpki_cache_end_of_data_ready is malformed; \
             inspect /metrics and RTR synchronization"
                .to_string(),
        ),
        (Some(count), Some(readiness)) => {
            let configured = configured_caches
                .iter()
                .map(|cache| {
                    let key = crate::commands::control::rpki_cache_label_key(cache)
                        .unwrap_or_else(|| cache.clone());
                    (cache.as_str(), key)
                })
                .collect::<Vec<_>>();
            let not_ready = configured
                .iter()
                .filter(|(_, key)| readiness.get(key) == Some(&false))
                .map(|(cache, _)| (*cache).to_string())
                .collect::<Vec<_>>();
            let missing = configured
                .iter()
                .filter(|(_, key)| !readiness.contains_key(key))
                .map(|(cache, _)| (*cache).to_string())
                .collect::<Vec<_>>();
            if count > 0 && not_ready.is_empty() && missing.is_empty() {
                (
                    CheckStatus::Ok,
                    format!(
                        "RPKI VRP table contains {count} IPv4+IPv6 entries; every configured cache has retained accepted complete End-of-Data readiness"
                    ),
                )
            } else {
                let mut reasons = Vec::new();
                if count == 0 {
                    reasons.push("merged VRP count is 0".to_string());
                }
                if !not_ready.is_empty() {
                    reasons.push(format!("not ready: {}", not_ready.join(", ")));
                }
                if !missing.is_empty() {
                    reasons.push(format!("readiness missing: {}", missing.join(", ")));
                }
                (
                    CheckStatus::Warn,
                    format!(
                        "RPKI merged-table prerequisites are incomplete ({})",
                        reasons.join("; ")
                    ),
                )
            }
        }
    };
    Some(Check {
        name: "rpki.vrp_table".to_string(),
        status,
        detail,
    })
}

/// One `rpki.cache.<addr>.session` check per configured cache, from the
/// daemon's own `ListCaches` inventory. An ordinary disconnect retains the
/// cache's contribution until the effective expire, so readiness and the
/// merged VRP count stay green through the outage; this is the daemon-side
/// session signal. Retention is reported from the row's `accepted` state,
/// which a flush or expiry clears, never assumed from the disconnect.
fn rpki_cache_session_checks(
    configured_caches: &[String],
    inventory: Result<&ListRpkiCachesResponse, &str>,
) -> Vec<Check> {
    configured_caches
        .iter()
        .map(|configured| {
            let row = inventory.as_ref().ok().and_then(|inventory| {
                inventory
                    .caches
                    .iter()
                    .find(|row| {
                        let key = crate::commands::control::rpki_cache_label_key;
                        key(configured).is_some_and(|cache| key(&row.address) == Some(cache))
                    })
            });
            let (status, detail) = match (inventory, row) {
                (Err(error), _) => (
                    CheckStatus::Warn,
                    format!("daemon-side RTR session state unavailable: {error}"),
                ),
                (Ok(inventory), None) if !inventory.complete => (
                    CheckStatus::Warn,
                    format!(
                        "daemon-side RTR session state unknown: the RPKI cache inventory is \
                         incomplete ({} omitted) and does not include this cache",
                        inventory.omitted
                    ),
                ),
                (Ok(_), None) => (
                    CheckStatus::Warn,
                    "the daemon's RPKI cache inventory has no row for this configured cache; \
                     run rbgp rpki caches"
                        .to_string(),
                ),
                (Ok(_), Some(row)) => match (row.connected, &row.accepted) {
                    (true, Some(accepted)) => (
                        CheckStatus::Ok,
                        format!(
                            "RTR session established; last End of Data accepted {}s ago",
                            accepted.age_seconds
                        ),
                    ),
                    (true, None) => (
                        CheckStatus::Ok,
                        "RTR session established; no End of Data accepted yet".to_string(),
                    ),
                    (false, Some(accepted)) => {
                        let last_error = row
                            .last_error
                            .as_deref()
                            .map(|error| format!("; last error: {error}"))
                            .unwrap_or_default();
                        (
                            CheckStatus::Warn,
                            format!(
                                "RTR session down; the contribution accepted {}s ago is retained and \
                                 still used for validation until a reconnect replaces or flushes it \
                                 or the effective expire (bgp_rpki_cache_effective_expire_seconds \
                                 in rbgp metrics) passes{last_error}; run rbgp rpki caches",
                                accepted.age_seconds
                            ),
                        )
                    }
                    (false, None) => {
                        let last_error = row
                            .last_error
                            .as_deref()
                            .map(|error| format!("; last error: {error}"))
                            .unwrap_or_default();
                        (
                            CheckStatus::Warn,
                            format!(
                                "RTR session down and no contribution is retained (flushed, expired, or \
                                 never synchronized){last_error}; run rbgp rpki caches"
                            ),
                        )
                    }
                },
            };
            Check {
                name: format!("rpki.cache.{configured}.session"),
                status,
                detail: format!("RTR cache {configured}: {detail}"),
            }
        })
        .collect()
}

/// Compare retained contributions from one scrape, not the merged table.
fn rpki_cache_record_checks(configured: &[String], metrics: Option<&str>) -> Vec<Check> {
    use crate::commands::control::{
        rpki_cache_flags, rpki_cache_record_totals, rpki_cache_samples,
    };
    // Match RpkiCacheRecordDisagreement. Different validators can use
    // different trust anchors; this is not the single-cache drop threshold.
    const DISAGREEMENT_PERCENT: u128 = 10;
    let Some(metrics) = metrics else {
        return Vec::new();
    };
    let mut checks = Vec::new();
    let drops = rpki_cache_flags(metrics, "bgp_rpki_cache_record_drop");
    let totals = rpki_cache_record_totals(metrics);
    let seconds = |name| rpki_cache_samples(metrics, name, |s| s.parse::<u64>().ok());
    let ages = seconds("bgp_rpki_cache_end_of_data_age_seconds");
    let intervals = seconds("bgp_rpki_cache_effective_expire_seconds");
    if drops.is_none() || totals.is_none() {
        checks.push(Check {
            name: "rpki.cache_records".to_string(),
            status: CheckStatus::Warn,
            detail: "malformed RPKI cache record metrics; inspect bgp_rpki_cache_records and bgp_rpki_cache_record_drop".to_string(),
        });
    }
    let drops = drops.unwrap_or_default();
    let totals = totals.unwrap_or_default();
    let caches = configured
        .iter()
        .map(|cache| {
            let key = crate::commands::control::rpki_cache_label_key(cache)
                .unwrap_or_else(|| cache.clone());
            (cache.as_str(), key)
        })
        .collect::<Vec<_>>();
    let largest = caches.iter().filter_map(|(_, key)| totals.get(key)).max();
    for (cache, key) in &caches {
        if let (Some(&age), Some(&expire)) = (
            ages.as_ref().and_then(|rows| rows.get(key)),
            intervals.as_ref().and_then(|rows| rows.get(key)),
        ) && expire > 0
            && u128::from(age) * 4 > u128::from(expire) * 3
        {
            checks.push(Check {
                name: format!("rpki.cache.{cache}.near_expiry"),
                status: CheckStatus::Warn,
                detail: format!("RTR cache {cache}: End of Data age {age}s exceeds 75% of the reported {expire}s expire interval; check refresh with `rbgp rpki caches`"),
            });
        }
        if drops.get(key) == Some(&true) {
            checks.push(Check {
                name: format!("rpki.cache.{cache}.record_drop"),
                status: CheckStatus::Warn,
                detail: format!("RTR cache {cache}: accepted record count fell by more than 2%; check `rbgp rpki caches` and the validator logs"),
            });
        }
        if let (Some(&count), Some(&max)) = (totals.get(key), largest)
            && count * 100 < max * (100 - DISAGREEMENT_PERCENT)
        {
            checks.push(Check {
                name: format!("rpki.cache.{cache}.record_disagreement"),
                status: CheckStatus::Warn,
                detail: format!("RTR cache {cache}: {count} retained records versus {max} in the largest cache; compare `rbgp rpki caches`, trust anchors and validator logs"),
            });
        }
    }
    checks
}

/// One `rpki.cache.<addr>.record_limit` warning per configured cache whose
/// RTR session refused a transfer for exceeding `max_records_per_cache` or
/// `max_records_total`; the detail names the offending limit. Historical
/// refusals keep counting in `bgp_rpki_rtr_record_limit_refusals_total` until
/// restart, so a cache that previously hit a limit stays flagged.
fn rpki_cache_record_limit_checks(
    configured_caches: &[String],
    metrics: Option<&str>,
) -> Vec<Check> {
    let Some(metrics) = metrics else {
        return Vec::new();
    };
    let Some(refusals) = crate::commands::control::rpki_rtr_record_limit_refusals(metrics) else {
        return vec![Check {
            name: "rpki.record_limit".to_string(),
            status: CheckStatus::Warn,
            detail: "configured RPKI record-limit counter is malformed; inspect \
                     bgp_rpki_rtr_record_limit_refusals_total"
                .to_string(),
        }];
    };
    let mut checks = Vec::new();
    for configured in configured_caches {
        let Some(key) = crate::commands::control::rpki_cache_label_key(configured) else {
            continue;
        };
        let Some(limits) = refusals.get(&key) else {
            continue;
        };
        let mut parts = Vec::new();
        for (limit, config_key) in [
            ("per_cache", "max_records_per_cache"),
            ("total", "max_records_total"),
        ] {
            if let Some(count) = limits.get(limit).copied().filter(|&count| count > 0) {
                parts.push(format!(
                    "{count} time(s) against {config_key} (limit={limit})"
                ));
            }
        }
        if parts.is_empty() {
            continue;
        }
        checks.push(Check {
            name: format!("rpki.cache.{configured}.record_limit"),
            status: CheckStatus::Warn,
            detail: format!(
                "RTR transfers refused since daemon start for exceeding the RPKI record limit: {}; \
                 see the cache session check for current retention \
                 (bgp_rpki_rtr_record_limit_refusals_total)",
                parts.join(", ")
            ),
        });
    }
    checks
}

/// One `evpn.es.<interface>.auto_esi` check per `esi = "auto-lacp"`
/// Ethernet Segment, from the daemon's `evpn_es_auto_esi_state` gauge.
/// A NotReady segment is absent from `rbgp evpn es list` once its state
/// has been applied, so this is where its reason surfaces.
fn evpn_auto_esi_checks(document: &toml::Value, metrics: Option<&str>) -> Vec<Check> {
    const FAMILY: &str = "evpn_es_auto_esi_state{";
    // Every state at 1 per interface, sorted, so more than one is reported
    // as such rather than whichever row the exposition listed last.
    let mut states: HashMap<String, BTreeSet<String>> = HashMap::new();
    for line in metrics.unwrap_or_default().lines() {
        let Some((labels, value)) = line
            .strip_prefix(FAMILY)
            .and_then(|rest| rest.split_once("} "))
        else {
            continue;
        };
        let Some(labels) = parse_metric_labels(labels) else {
            continue;
        };
        let (Some(interface), Some(state)) = (labels.get("interface"), labels.get("state")) else {
            continue;
        };
        let entry = states.entry(interface.clone()).or_default();
        if value.trim() == "1" {
            entry.insert(state.clone());
        }
    }
    config_rows(document, &["ethernet_segments"])
        .iter()
        .filter(|row| row.get("esi").and_then(toml::Value::as_str) == Some("auto-lacp"))
        .filter_map(|row| row.get("interface").and_then(toml::Value::as_str))
        .map(|interface| {
            let active = states
                .get(interface)
                .map(|set| set.iter().map(String::as_str).collect::<Vec<_>>())
                .unwrap_or_default();
            let (status, detail) = match (metrics, active.as_slice()) {
                (None, _) => (
                    CheckStatus::Warn,
                    "auto-lacp readiness unknown: the metrics snapshot is unavailable".to_string(),
                ),
                (Some(_), []) => (
                    CheckStatus::Warn,
                    "no auto-lacp readiness reported for this segment yet; the daemon probes \
                     every 2 s, so rerun doctor"
                        .to_string(),
                ),
                (Some(_), [_, _, ..]) => (
                    CheckStatus::Warn,
                    format!(
                        "auto-lacp readiness ambiguous: more than one state reads 1 ({}); \
                         rerun doctor",
                        active.join(", ")
                    ),
                ),
                (Some(_), ["ready"]) => (
                    CheckStatus::Ok,
                    "ready: originating under the RFC 7432 type 1 ESI derived from the bond's \
                     LACP partner"
                        .to_string(),
                ),
                (Some(_), [reason @ "reconverge_failed"]) => (
                    CheckStatus::Warn,
                    format!(
                        "not ready ({reason}): readiness settlement failed, so the previous ESI \
                         binding and its routes may still be originated; {}",
                        auto_lacp_not_ready_hint(reason, interface)
                    ),
                ),
                (Some(_), [reason]) => (
                    CheckStatus::Warn,
                    format!(
                        "not ready ({reason}): the segment originates nothing; {}",
                        auto_lacp_not_ready_hint(reason, interface)
                    ),
                ),
            };
            Check {
                name: format!("evpn.es.{interface}.auto_esi"),
                status,
                detail,
            }
        })
        .collect()
}

/// Every `state` reading 1 per `interface` in one state-set family.
fn state_set(metrics: &str, family: &str) -> HashMap<String, BTreeSet<String>> {
    let mut states: HashMap<String, BTreeSet<String>> = HashMap::new();
    for line in metrics.lines() {
        let Some((labels, value)) = line
            .strip_prefix(family)
            .and_then(|rest| rest.strip_prefix('{'))
            .and_then(|rest| rest.split_once("} "))
        else {
            continue;
        };
        let Some(labels) = parse_metric_labels(labels) else {
            continue;
        };
        let (Some(interface), Some(state)) = (labels.get("interface"), labels.get("state")) else {
            continue;
        };
        let entry = states.entry(interface.clone()).or_default();
        if value.trim() == "1" {
            entry.insert(state.clone());
        }
    }
    states
}

/// ADR-0140: one `evpn.es.<interface>.core_isolation` check per bound
/// segment while `[evpn_core_isolation] enabled = true`, from the daemon's
/// `evpn_es_core_isolation_state` gauge, plus `evpn.core_isolation.uplinks`
/// when every configured uplink lacks carrier while EVPN sessions are up.
fn evpn_core_isolation_checks(document: Option<&toml::Value>, metrics: Option<&str>) -> Vec<Check> {
    let isolation = document.and_then(|doc| doc.get("evpn_core_isolation"));
    let enabled = isolation
        .and_then(|t| t.get("enabled"))
        .and_then(toml::Value::as_bool)
        .unwrap_or(false);
    let states = state_set(metrics.unwrap_or_default(), "evpn_es_core_isolation_state");
    let bound = document
        .filter(|_| enabled)
        .map(|doc| config_rows(doc, &["ethernet_segments"]))
        .unwrap_or_default();
    let mut checks: Vec<Check> = bound
        .iter()
        .filter_map(|row| row.get("interface").and_then(toml::Value::as_str))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .map(|interface| {
            let active = states
                .get(interface)
                .map(|set| set.iter().map(String::as_str).collect::<Vec<_>>())
                .unwrap_or_default();
            let (status, detail) = match (metrics, active.as_slice()) {
                (None, _) => (
                    CheckStatus::Warn,
                    "core-isolation state unknown: the metrics snapshot is unavailable".to_string(),
                ),
                (Some(_), []) => (
                    CheckStatus::Warn,
                    "no core-isolation state reported for this binding yet; rerun doctor"
                        .to_string(),
                ),
                (Some(_), [_, _, ..]) => (
                    CheckStatus::Warn,
                    format!(
                        "core-isolation state ambiguous: more than one state reads 1 ({}); \
                         rerun doctor",
                        active.join(", ")
                    ),
                ),
                (Some(_), [state]) => core_isolation_status(state, interface, document),
            };
            Check {
                name: format!("evpn.es.{interface}.core_isolation"),
                status,
                detail,
            }
        })
        .collect();
    // A failure outlives the table: a release that failed after a disable or
    // an unbind still leaves a link down, so it is reported for any
    // interface, configured or not.
    let covered: BTreeSet<String> = checks.iter().map(|c| c.name.clone()).collect();
    let failing: BTreeMap<&String, &BTreeSet<String>> = states.iter().collect();
    for (interface, set) in failing {
        let name = format!("evpn.es.{interface}.core_isolation");
        if covered.contains(&name) {
            continue;
        }
        if let [state] = set
            .iter()
            .map(String::as_str)
            .collect::<Vec<_>>()
            .as_slice()
        {
            let (status, detail) = core_isolation_status(state, interface, document);
            if status == CheckStatus::Fail {
                checks.push(Check {
                    name,
                    status,
                    detail,
                });
            }
        }
    }
    if !enabled {
        return checks;
    }
    let signal = |name: &str| {
        metrics.and_then(|text| {
            text.lines()
                .find_map(|line| {
                    line.strip_prefix(&format!("evpn_core_isolated{{signal=\"{name}\"}} "))
                })
                .map(|value| value.trim() == "1")
        })
    };
    let uplinks_configured = isolation
        .and_then(|t| t.get("uplinks"))
        .and_then(toml::Value::as_array)
        .is_some_and(|u| !u.is_empty());
    if uplinks_configured && signal("uplinks") == Some(true) && signal("sessions") == Some(false) {
        checks.push(Check {
            name: "evpn.core_isolation.uplinks".to_string(),
            status: CheckStatus::Warn,
            detail: "every configured uplink lacks carrier while EVPN sessions are up, so the \
                     uplink signal isolates a PE that still reaches the overlay; check the \
                     [evpn_core_isolation] uplinks list"
                .to_string(),
        });
    }
    checks
}

/// Doctor mapping for one `evpn_es_core_isolation_state` (ADR-0140
/// decision 7).
fn core_isolation_status(
    state: &str,
    interface: &str,
    document: Option<&toml::Value>,
) -> (CheckStatus, String) {
    match state {
        "released" => (
            CheckStatus::Ok,
            "released: the CE-facing links are up".to_string(),
        ),
        "startup_hold" | "recovering" => (
            CheckStatus::Ok,
            format!("{state}: CE-facing links held down until EVPN syncs and settles"),
        ),
        "disabled" => (CheckStatus::Ok, "disabled".to_string()),
        "isolated" => (
            CheckStatus::Warn,
            "isolated: the PE lost its EVPN sessions or every uplink, and the CE-facing \
             members are held down; check the underlay and rbgp neighbor"
                .to_string(),
        ),
        "backstop_released" => (
            CheckStatus::Warn,
            "backstop_released: the backstop released the hold before EVPN synced, so the CE \
             may send traffic this PE has no routes for; check that EVPN sessions reach \
             End-of-RIB"
                .to_string(),
        ),
        "suppressed_no_peer" => (
            CheckStatus::Warn,
            "suppressed_no_peer: the PE is isolated but the segment had no remote ES peer, so \
             its links stay up and the CE has no other path"
                .to_string(),
        ),
        "overridden" => (
            CheckStatus::Warn,
            format!(
                "overridden: another writer raised a held member of {interface}; rustbgpd owns \
                 this admin state while the feature is enabled (check systemd-networkd \
                 ActivationPolicy, NetworkManager and manual ip link use)"
            ),
        ),
        "ownership_ambiguous" => {
            let hook = match document {
                Some(doc) => {
                    let state_dir = config_state_dir(doc);
                    format!(
                        "rustbgpd --release-core-isolation --runtime-state-dir {}",
                        super::config::shell_word(
                            state_dir.as_deref().unwrap_or(DEFAULT_STATE_DIR)
                        )
                    )
                }
                None => "directory unknown, check the instance's runtime_state_dir".to_string(),
            };
            (
                CheckStatus::Fail,
                format!(
                    "ownership_ambiguous: a receipt entry no longer matches its link, which is \
                 left down (see the daemon log for the member); raise or delete the link by \
                 hand, and the stop hook ({hook}) or the next start drops the entry"
                ),
            )
        }
        "action_failed" => (
            CheckStatus::Fail,
            "action_failed: an admin-state write or receipt publication failed; see the daemon \
             log"
            .to_string(),
        ),
        "uplink_overlap" => (
            CheckStatus::Fail,
            format!(
                "uplink_overlap: a configured uplink is {interface}, is enslaved under it or is \
                 stacked on it, so it is excluded from the uplink signal; fix the uplinks list"
            ),
        ),
        other => (
            CheckStatus::Warn,
            format!("unknown core-isolation state {other}"),
        ),
    }
}

/// Remediation for one `auto-lacp` not-ready reason, as in the reasons
/// table of the EVPN VTEP troubleshooting runbook. Only the bond reasons
/// point at the bond: the others persist with a healthy LACP partner.
fn auto_lacp_not_ready_hint(reason: &str, interface: &str) -> String {
    match reason {
        "not_found"
        | "not_bond"
        | "not_lacp_mode"
        | "down"
        | "no_active_aggregator"
        | "no_partner" => format!(
            "it needs an 802.3ad bond that is up with an LACP partner; check \
             /proc/net/bonding/{interface} and the CE's LACP config"
        ),
        "netlink_error" => "the kernel bond read failed or got no reply within 1 s; see the \
                            daemon log"
            .to_string(),
        "esi_collision" => "the derived ESI matches another segment's ESI and explicit ESIs \
                            win; the daemon log names the derived ESI, so compare it with \
                            rbgp evpn es list and the other [[ethernet_segments]] entries"
            .to_string(),
        "reconverge_failed" => "applying the derived ESI failed and is retried every 2 s; see \
                                the daemon log line \"auto-lacp ESI change failed to \
                                re-converge\" for the error"
            .to_string(),
        _ => "see the daemon log".to_string(),
    }
}

/// One bounded TCP connect, immediately dropped on success.
async fn probe_tcp(addr: &str) -> Result<(), String> {
    let connect = async {
        // SocketAddr parses numeric scopes only. Give the resolver a bare
        // host with its interface name, not the brackets used for display.
        if let Some((host, port)) = addr.strip_prefix('[').and_then(|s| s.split_once("]:"))
            && host.contains('%')
            && let Ok(port) = port.parse::<u16>()
        {
            return tokio::net::TcpStream::connect((host, port)).await;
        }
        tokio::net::TcpStream::connect(addr).await
    };
    match tokio::time::timeout(std::time::Duration::from_secs(PROBE_TIMEOUT_SECS), connect).await {
        Ok(Ok(_stream)) => Ok(()),
        Ok(Err(e)) => Err(e.to_string()),
        Err(_) => Err(format!("timed out after {PROBE_TIMEOUT_SECS}s")),
    }
}

struct ProbeSpec {
    name: String,
    label: String,
    addr: String,
    advice: &'static str,
    cli_vantage: bool,
}

struct ProbeTaskIdentity {
    name: String,
    label: String,
    addr: String,
}

struct ProbeTask {
    identity: ProbeTaskIdentity,
    handle: tokio::task::JoinHandle<Check>,
}

async fn run_probe(spec: ProbeSpec) -> Check {
    let vantage = spec
        .cli_vantage
        .then_some(" from the rbgp CLI network vantage");
    match probe_tcp(&spec.addr).await {
        Ok(()) => Check {
            name: spec.name,
            status: CheckStatus::Ok,
            detail: format!(
                "{} {} reachable{}",
                spec.label,
                spec.addr,
                vantage.unwrap_or_default()
            ),
        },
        Err(e) => Check {
            name: spec.name,
            status: if spec.cli_vantage {
                CheckStatus::Warn
            } else {
                CheckStatus::Fail
            },
            detail: format!(
                "{} {} unreachable{} ({e}) — {}{}",
                spec.label,
                spec.addr,
                vantage.unwrap_or_default(),
                if spec.cli_vantage {
                    "this is not daemon-side connectivity evidence; "
                } else {
                    ""
                },
                spec.advice
            ),
        },
    }
}

async fn collect_probe_tasks(tasks: Vec<ProbeTask>) -> (Vec<Check>, bool) {
    let mut checks = Vec::with_capacity(tasks.len());
    let mut task_failed = false;
    for task in tasks {
        match task.handle.await {
            Ok(check) => checks.push(check),
            Err(error) => {
                task_failed = true;
                checks.push(Check {
                    name: task.identity.name,
                    status: CheckStatus::Fail,
                    detail: format!(
                        "{} {} reachability probe task failed ({error}); \
                         doctor could not determine reachability",
                        task.identity.label, task.identity.addr
                    ),
                });
            }
        }
    }
    (checks, task_failed)
}

/// The management host is a fallback only for remote wildcard listeners.
fn daemon_probe_host(daemon_address: &str) -> Option<String> {
    let uri = if daemon_address.starts_with("http://") || daemon_address.starts_with("https://") {
        daemon_address.to_string()
    } else {
        format!("http://{daemon_address}")
    };
    tonic::codegen::http::Uri::try_from(uri)
        .ok()?
        .host()
        .map(|host| host.trim_matches(['[', ']']).to_string())
}

fn local_daemon(daemon_address: &str) -> bool {
    daemon_address.starts_with("unix://")
        || daemon_probe_host(daemon_address).is_some_and(|host| {
            host == "localhost"
                || host
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|ip| ip.is_loopback())
        })
}

const WILDCARDS: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::UNSPECIFIED),
    IpAddr::V6(Ipv6Addr::UNSPECIFIED),
];

fn family_name(ip: IpAddr) -> &'static str {
    if ip.is_ipv4() { "IPv4" } else { "IPv6" }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LocalFamily {
    NoAddress,
    NoLoopback,
    Probe,
}

// A wildcard can bind even with no addresses of that family. Conversely, a
// host without the usual loopback can still serve peers on other interfaces.
fn local_listener_families() -> [LocalFamily; 2] {
    let Ok(interfaces) = nix::ifaddrs::getifaddrs() else {
        // No inventory is not evidence that a family is missing.
        return [LocalFamily::Probe; 2];
    };
    let mut families = [LocalFamily::NoAddress; 2];
    for addr in interfaces.filter_map(|interface| interface.address) {
        let (family, loopback) = if let Some(v4) = addr.as_sockaddr_in() {
            (&mut families[0], v4.ip() == Ipv4Addr::LOCALHOST)
        } else if let Some(v6) = addr.as_sockaddr_in6() {
            (&mut families[1], v6.ip() == Ipv6Addr::LOCALHOST)
        } else {
            continue;
        };
        if loopback {
            *family = LocalFamily::Probe;
        } else if *family == LocalFamily::NoAddress {
            *family = LocalFamily::NoLoopback;
        }
    }
    families
}

/// Explicit addresses come from `[global].listen_addresses`, including when
/// management uses a Unix socket. Omitted addresses mean tolerant dual wildcard
/// listeners: either family can serve if the other is unavailable.
fn listener_probe_hosts(document: &toml::Value, daemon_address: &str) -> Vec<String> {
    if config_value(document, &["global", "listen_addresses"]).is_some() {
        return config_rows(document, &["global", "listen_addresses"])
            .iter()
            .filter_map(toml::Value::as_str)
            .map(str::to_string)
            .collect();
    }
    if local_daemon(daemon_address) {
        vec!["127.0.0.1".to_string(), "::1".to_string()]
    } else {
        daemon_probe_host(daemon_address).into_iter().collect()
    }
}

// A hostname does not tell us which family the TCP probe will use.
fn wildcard_probe_port(bound: &[SocketAddr]) -> Result<u16, Check> {
    let mut sockets = bound.iter().filter(|addr| addr.ip().is_unspecified());
    if let Some(socket) = sockets.next()
        && sockets.all(|other| other.port() == socket.port())
    {
        return Ok(socket.port());
    }
    Err(Check {
        name: "bgp.listener".to_string(),
        status: CheckStatus::Warn,
        detail: format!(
            "skipped TCP probe: no single wildcard port for the remote hostname; rustbgpd reported these startup binds: {bound:?}"
        ),
    })
}

async fn listener_reachability_check(
    document: &toml::Value,
    daemon_address: &str,
    same_netns: bool,
    port: u16,
    bound: &[SocketAddr],
) -> Check {
    // A mounted Unix socket can cross network namespaces. Its peer's
    // loopback is then no more reachable than a remote daemon's.
    let local =
        same_netns || (!daemon_address.starts_with("unix://") && local_daemon(daemon_address));
    let explicit = config_value(document, &["global", "listen_addresses"]).is_some();
    let mut hosts = listener_probe_hosts(document, daemon_address);
    let mut tasks = Vec::new();
    let mut checks = Vec::new();
    // Port zero lets the kernel choose a different port for each socket.
    let binding = |ip| {
        bound
            .iter()
            .find(|addr| addr.ip() == ip && (port == 0 || addr.port() == port))
    };
    let [v4, v6] = WILDCARDS;
    // Even a loopback management endpoint can be a forwarded port.
    // Only a verified namespace match explains a missing startup bind.
    if !explicit {
        let families = if same_netns {
            local_listener_families()
        } else {
            [LocalFamily::Probe; 2]
        };
        for (ip, family) in WILDCARDS.into_iter().zip(families) {
            let missing = !bound.is_empty() && binding(ip).is_none();
            if missing && family != LocalFamily::NoAddress {
                checks.push(missing_listener(
                    SocketAddr::new(ip, port),
                    CheckStatus::Warn,
                ));
            } else if family != LocalFamily::Probe {
                let loopback = if ip.is_ipv4() { "127.0.0.1" } else { "::1" };
                hosts.retain(|host| host != loopback);
                checks.push(Check {
                    name: "bgp.listener".to_string(),
                    // Not a successful probe: the other family must answer.
                    status: CheckStatus::Fail,
                    detail: format!("No {} loopback address on this host", family_name(ip)),
                });
            }
        }
    }
    for host in hosts {
        // The zone selects the outgoing link, not the daemon's wildcard family.
        let bare = super::neighbor::bare_ip_rpc_address(&host);
        let ip = bare.parse::<IpAddr>().ok();
        let mut probe_port = port;
        if !bound.is_empty()
            && let Some(ip) = ip
        {
            let expected = if explicit {
                ip
            } else if ip.is_ipv4() {
                v4
            } else {
                v6
            };
            let Some(socket) = binding(expected) else {
                if explicit {
                    checks.push(missing_listener(
                        SocketAddr::new(ip, port),
                        CheckStatus::Fail,
                    ));
                }
                continue;
            };
            probe_port = socket.port();
        } else if !bound.is_empty() && port == 0 {
            probe_port = match wildcard_probe_port(bound) {
                Ok(actual) => actual,
                Err(check) => {
                    checks.push(check);
                    continue;
                }
            };
        }
        let addr = match ip {
            Some(_) if bare != host => format!("[{host}]:{probe_port}"),
            Some(ip) => SocketAddr::new(ip, probe_port).to_string(),
            None => format!("{host}:{probe_port}"),
        };
        if !local && ip.is_some_and(|ip| ip.is_loopback()) {
            checks.push(Check {
                name: "bgp.listener".to_string(),
                status: CheckStatus::Warn,
                detail: format!("BGP listener {addr} is daemon-local; a remote CLI cannot probe this bind — run doctor on the daemon host"),
            });
            continue;
        }
        let bound_at_startup = !bound.is_empty() && ip.is_some();
        let spec = ProbeSpec {
            name: "bgp.listener".to_string(),
            label: if !bound_at_startup {
                "TCP endpoint (owner unverified)".to_string()
            } else if explicit {
                "TCP endpoint (bound at startup; current owner unverified)".to_string()
            } else {
                "TCP endpoint (wildcard bound at startup; current owner unverified)".to_string()
            },
            addr,
            advice: if local && bound_at_startup {
                "check the current listener, firewall and kernel logs for neighbor table overflow or a full conntrack table"
            } else if local {
                "check the daemon log for listener bind errors (a port below 1024 needs CAP_NET_BIND_SERVICE)"
            } else {
                "run doctor on the daemon host to verify listener binds; remote routing or filtering can prevent this CLI probe"
            },
            cli_vantage: !local,
        };
        tasks.push(ProbeTask {
            identity: ProbeTaskIdentity {
                name: spec.name.clone(),
                label: spec.label.clone(),
                addr: spec.addr.clone(),
            },
            handle: tokio::spawn(run_probe(spec)),
        });
    }
    let (results, task_failed) = collect_probe_tasks(tasks).await;
    let no_local_target = local && !explicit && results.is_empty();
    checks.extend(results);
    listener_probe_summary(checks, task_failed || no_local_target, explicit)
}

fn missing_listener(address: SocketAddr, status: CheckStatus) -> Check {
    Check {
        name: "bgp.listener".to_string(),
        status,
        detail: format!(
            "rustbgpd did not bind {address} at startup; {} may be unavailable on the daemon host, or another process may hold the port; check the daemon log",
            family_name(address.ip())
        ),
    }
}

fn listener_probe_summary(checks: Vec<Check>, probe_failed: bool, explicit: bool) -> Check {
    let status = if checks.is_empty() || probe_failed {
        CheckStatus::Fail
    } else if !explicit && checks.iter().any(|check| check.status == CheckStatus::Ok) {
        // Either family can serve, but a known missing bind is still a warning.
        if checks.iter().any(|check| check.status == CheckStatus::Warn) {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        }
    } else if checks.iter().any(|check| check.status == CheckStatus::Fail) {
        CheckStatus::Fail
    } else if checks.iter().any(|check| check.status == CheckStatus::Warn) {
        CheckStatus::Warn
    } else {
        CheckStatus::Ok
    };
    let detail = if checks.is_empty() {
        "BGP listener addresses unavailable in config; cannot verify a bind".to_string()
    } else {
        let details = checks
            .into_iter()
            .map(|check| check.detail)
            .collect::<Vec<_>>()
            .join("; ");
        if !explicit && status == CheckStatus::Ok {
            format!(
                "{details}; default wildcard mode requires at least one reachable address family"
            )
        } else {
            details
        }
    };
    Check {
        name: "bgp.listener".to_string(),
        status,
        detail,
    }
}

/// TCP reachability probes for the BGP listener (daemon-up only) and
/// every configured RTR cache / BMP collector / gNMI dial-out collector.
/// Probes run concurrently; results keep config order.
async fn reachability_checks(
    daemon_reachable: bool,
    daemon_address: &str,
    same_netns: bool,
    document: &toml::Value,
    bound: &[SocketAddr],
) -> Vec<Check> {
    let mut specs = Vec::new();
    for addr in config_addresses(document, &["rpki", "cache_servers"]) {
        specs.push(ProbeSpec {
            name: format!("rpki.cache.{addr}.reachable_from_cli"),
            label: "RTR cache".to_string(),
            addr,
            advice: "inspect the daemon-side rpki.cache.<addr>.session and rpki.vrp_table \
                     checks for actual cache state; troubleshoot the CLI path only when rbgp \
                     and rustbgpd are expected to share a network vantage",
            cli_vantage: true,
        });
    }
    for addr in config_addresses(document, &["bmp", "collectors"]) {
        specs.push(ProbeSpec {
            name: format!("bmp.collector.{addr}.reachable_from_cli"),
            label: "BMP collector".to_string(),
            addr,
            advice: "inspect rustbgpd and collector logs for actual export state; troubleshoot \
                     the CLI path only when rbgp and rustbgpd are expected to share a network \
                     vantage",
            cli_vantage: true,
        });
    }
    for row in config_rows(document, &["gnmi_dialout", "targets"]) {
        let (Some(name), Some(addr)) = (
            row.get("name").and_then(toml::Value::as_str),
            row.get("address").and_then(toml::Value::as_str),
        ) else {
            continue;
        };
        specs.push(ProbeSpec {
            name: format!("gnmi_dialout.{name}.reachable_from_cli"),
            label: format!("gNMI dial-out collector {name}"),
            addr: addr.to_string(),
            advice: "inspect the daemon-side gnmi_dialout_connected metric and logs for actual \
                     dial-out state; troubleshoot the CLI path only when rbgp and rustbgpd are \
                     expected to share a network vantage",
            cli_vantage: true,
        });
    }
    let tasks = specs
        .into_iter()
        .map(|spec| {
            let identity = ProbeTaskIdentity {
                name: spec.name.clone(),
                label: spec.label.clone(),
                addr: spec.addr.clone(),
            };
            ProbeTask {
                identity,
                handle: tokio::spawn(run_probe(spec)),
            }
        })
        .collect();
    let mut checks = Vec::new();
    if daemon_reachable && let Some(port) = config_listen_port(document) {
        checks.push(
            listener_reachability_check(document, daemon_address, same_netns, port, bound).await,
        );
    }
    checks.extend(collect_probe_tasks(tasks).await.0);
    checks
}

// Match the daemon's pre-bind options. In particular, a dual-stack IPv6
// socket would report a single IPv4 holder as a conflict on both families.
fn test_bind_wildcard(addr: SocketAddr) -> std::io::Result<()> {
    use nix::sys::socket::{Backlog, listen, setsockopt, sockopt};
    use tokio::net::TcpSocket;

    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        let socket = TcpSocket::new_v6()?;
        setsockopt(&socket, sockopt::Ipv6V6Only, &true)?;
        socket
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    listen(&socket, Backlog::MAXCONN)?;
    Ok(())
}

fn wildcard_bind_check(port: u16) -> Check {
    let mut usable = false;
    let mut warning = false;
    let mut busy = false;
    let mut detail = String::new();
    for (ip, family) in WILDCARDS.into_iter().zip(local_listener_families()) {
        let addr = SocketAddr::new(ip, port);
        let result = test_bind_wildcard(addr);
        if !detail.is_empty() {
            detail.push_str("; ");
        }
        if (family == LocalFamily::NoAddress && result.is_ok())
            || result.as_ref().is_err_and(|error| {
                error.kind() == std::io::ErrorKind::AddrNotAvailable
                    || error.raw_os_error() == Some(nix::libc::EAFNOSUPPORT)
            })
        {
            detail.push_str(&format!("{} is unavailable on this host", family_name(ip)));
            continue;
        }
        if result.is_ok() {
            usable = true;
        } else {
            warning = true;
        }
        let check = bind_check_from_result(addr, result);
        busy |= check.status == CheckStatus::Warn;
        detail.push_str(family_name(ip));
        detail.push_str(": ");
        detail.push_str(&check.detail);
    }
    Check {
        name: "bgp.listener".to_string(),
        // A daemon this run could not reach may hold the ports.
        status: if !usable && !busy {
            CheckStatus::Fail
        } else if warning {
            CheckStatus::Warn
        } else {
            CheckStatus::Ok
        },
        detail,
    }
}

/// The daemon binds explicit addresses atomically, so any one failing is
/// the verdict. The default wildcards can serve independently.
fn listener_bind_check(document: &toml::Value, port: u16) -> Check {
    if config_value(document, &["global", "listen_addresses"]).is_none() {
        return wildcard_bind_check(port);
    }
    let checks = config_rows(document, &["global", "listen_addresses"])
        .iter()
        .filter_map(toml::Value::as_str)
        .map(|host| match host.parse::<std::net::IpAddr>() {
            Ok(ip) => {
                let addr = std::net::SocketAddr::new(ip, port);
                bind_check_from_result(addr, std::net::TcpListener::bind(addr).map(drop))
            }
            Err(_) => Check {
                name: "bgp.listener".to_string(),
                status: CheckStatus::Fail,
                detail: format!("listen address {host:?} is not an IP address"),
            },
        })
        .collect::<Vec<_>>();
    let status = [CheckStatus::Fail, CheckStatus::Warn]
        .into_iter()
        .find(|status| checks.iter().any(|check| check.status == *status))
        .unwrap_or(if checks.is_empty() {
            CheckStatus::Fail
        } else {
            CheckStatus::Ok
        });
    let detail = if checks.is_empty() {
        "[global].listen_addresses is empty; no BGP listener to test-bind".to_string()
    } else {
        checks
            .into_iter()
            .map(|check| check.detail)
            .collect::<Vec<_>>()
            .join("; ")
    };
    Check {
        name: "bgp.listener".to_string(),
        status,
        detail,
    }
}

fn bind_check_from_result(addr: std::net::SocketAddr, result: std::io::Result<()>) -> Check {
    let name = "bgp.listener".to_string();
    let (status, detail) = match result {
        Ok(()) => (
            CheckStatus::Ok,
            format!("BGP listener {addr} is bindable (daemon not running; test-bind released)"),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::AddrInUse => (
            CheckStatus::Warn,
            format!(
                "BGP listener {addr} is already in use — another process (possibly a \
                 rustbgpd this doctor run could not reach) holds it"
            ),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::PermissionDenied => (
            CheckStatus::Fail,
            format!(
                "cannot bind BGP listener {addr}: permission denied — grant the daemon \
                 CAP_NET_BIND_SERVICE (systemd: AmbientCapabilities=CAP_NET_BIND_SERVICE) \
                 or use a port >= 1024"
            ),
        ),
        Err(e) if e.kind() == std::io::ErrorKind::AddrNotAvailable => (
            CheckStatus::Fail,
            format!(
                "cannot bind BGP listener {addr}: the address is not assigned on this host — \
                 the daemon exits at startup; fix [global].listen_addresses or add the address"
            ),
        ),
        Err(e) => (
            CheckStatus::Fail,
            format!("cannot bind BGP listener {addr}: {e}"),
        ),
    };
    Check {
        name,
        status,
        detail,
    }
}

/// Widen a `statvfs` field: nix returns libc's platform alias, which is
/// `u64` on Linux and a `u32` block count on macOS.
fn statvfs_u64(value: impl TryInto<u64>) -> Option<u64> {
    value.try_into().ok()
}

/// Free bytes available to unprivileged writers on that filesystem.
fn disk_free_bytes_result(vfs: nix::Result<nix::sys::statvfs::Statvfs>) -> std::io::Result<u64> {
    let vfs = vfs?;
    let blocks = statvfs_u64(vfs.blocks_available())
        .ok_or_else(|| std::io::Error::other("statvfs block count does not fit u64"))?;
    let fragment = statvfs_u64(vfs.fragment_size())
        .ok_or_else(|| std::io::Error::other("statvfs fragment size does not fit u64"))?;
    Ok(blocks.saturating_mul(fragment))
}

fn disk_free_bytes(path: &Path) -> Option<u64> {
    disk_free_bytes_result(nix::sys::statvfs::statvfs(path)).ok()
}

fn human_bytes(bytes: u64) -> String {
    #[allow(
        clippy::cast_precision_loss,
        reason = "human-readable GiB display does not need integer precision"
    )]
    let gib = bytes as f64 / (1024.0 * 1024.0 * 1024.0);
    if gib >= 1.0 {
        format!("{gib:.1} GiB")
    } else {
        format!("{} MiB", bytes / (1024 * 1024))
    }
}

/// State-dir health: existence, the daemon's owner and mode rule, and free
/// disk space against the yellow/red thresholds. `daemon_uid` is the verified
/// local daemon's effective user; without one the invoking user stands in,
/// and a directory that would suit only its own owner is yellow, not red.
fn state_dir_checks(dir: &Path, daemon: Option<DaemonIdentity>) -> Vec<Check> {
    let Some(judged) = crate::credential_file::runtime_state_dir_path(dir) else {
        return vec![Check {
            name: "state_dir.writable".to_string(),
            status: CheckStatus::Fail,
            detail: format!(
                "runtime state dir {} must name a directory, not end in `..`; the daemon \
                 refuses to start with it",
                dir.display()
            ),
        }];
    };
    let ancestor_review = match review_state_dir_ancestors(&judged, daemon) {
        Ok(review) => review,
        Err(detail) => {
            return vec![Check {
                name: "state_dir.writable".to_string(),
                status: CheckStatus::Fail,
                detail,
            }];
        }
    };
    // Only an absent entry is "not yet created": a file or a symlink, even a
    // dangling one, is something the daemon refuses.
    let metadata = match fs::symlink_metadata(&judged) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            if let Some(finding) = ancestor_review.rejected {
                return vec![state_dir_ancestor_check(&judged, &finding, daemon)];
            }
            let mut detail = format!(
                "runtime state dir {} does not exist yet — the daemon creates it at \
                 startup; ensure the parent directory is writable by the daemon user",
                dir.display()
            );
            if let Some(finding) = ancestor_review.group_unknown {
                detail.push(' ');
                detail.push_str(&state_dir_group_unknown_detail(&judged, &finding));
            }
            return vec![Check {
                name: "state_dir.writable".to_string(),
                status: CheckStatus::Warn,
                detail,
            }];
        }
        result => result.ok(),
    };
    let mut check = state_dir_owner_check(
        dir,
        metadata.as_ref(),
        nix::sys::statvfs::statvfs(&judged)
            .is_ok_and(|vfs| vfs.flags().contains(nix::sys::statvfs::FsFlags::ST_RDONLY)),
        daemon,
    );
    if let Some(finding) = ancestor_review.rejected {
        if check.status != CheckStatus::Fail {
            check = state_dir_ancestor_check(&judged, &finding, daemon);
        }
    } else if let Some(finding) = ancestor_review.group_unknown {
        match check.status {
            CheckStatus::Ok => {
                check.status = CheckStatus::Warn;
                check.detail = state_dir_group_unknown_detail(&judged, &finding);
            }
            CheckStatus::Warn => {
                check.detail.push(' ');
                check
                    .detail
                    .push_str(&state_dir_group_unknown_detail(&judged, &finding));
            }
            CheckStatus::Fail => {}
        }
    }
    let mut checks = vec![check];
    if !judged.is_dir() {
        return checks;
    }
    checks.push(disk_space_check(
        "state_dir.disk",
        dir,
        "critically low — state writes may fail; check `df -h` and free space or move runtime_state_dir",
        "low — the journal and crash reports write here",
    ));
    checks
}

fn disk_space_check(name: &str, dir: &Path, fail: &str, warn: &str) -> Check {
    match disk_free_bytes(dir) {
        None => Check {
            name: name.to_string(),
            status: CheckStatus::Warn,
            detail: format!("could not stat free space on {}", dir.display()),
        },
        Some(free) => disk_space_check_for_free(name, dir, free, fail, warn),
    }
}

fn disk_space_check_for_free(name: &str, shown: &Path, free: u64, fail: &str, warn: &str) -> Check {
    let (status, verdict) = if free < STATE_DIR_DISK_FAIL_BYTES {
        (CheckStatus::Fail, fail)
    } else if free < STATE_DIR_DISK_WARN_BYTES {
        (CheckStatus::Warn, warn)
    } else {
        (CheckStatus::Ok, "ok")
    };
    Check {
        name: name.to_string(),
        status,
        detail: format!(
            "free space for {}: {} — {verdict}",
            shown.display(),
            human_bytes(free)
        ),
    }
}

fn filesystem_id(path: &Path) -> Option<u64> {
    use std::os::unix::fs::MetadataExt as _;
    fs::metadata(path).ok().map(|metadata| metadata.dev())
}

/// Follow the relative symlinks of `base/path`. An absolute one leads to the
/// returned path, which starts at the root directory of the process that uses it.
#[cfg(target_os = "linux")]
fn absolute_symlink_target(base: &Path, path: &Path) -> Option<PathBuf> {
    let parts = |path: &Path| path.iter().rev().map(PathBuf::from).collect::<Vec<_>>();
    let mut pending = parts(path);
    let mut at = base.to_path_buf();
    // The kernel's own limit. Past it, opening the path fails anyway.
    let mut links = 0;
    while let Some(part) = pending.pop() {
        let next = at.join(part);
        match fs::read_link(&next) {
            Ok(mut target) if target.is_absolute() => {
                target.extend(pending.into_iter().rev());
                return Some(target);
            }
            Ok(target) if links < 40 => {
                links += 1;
                pending.extend(parts(&target));
            }
            _ => at = next,
        }
    }
    None
}

/// Open a path of the daemon whose `/proc/<pid>` is `proc_dir` without reading
/// the file. Its absolute symlinks start at the daemon's root directory. A
/// plain open through `/proc/<pid>/root` starts them at this process's root, so
/// it serves only a path without one.
#[cfg(target_os = "linux")]
fn open_daemon_path(proc_dir: &Path, path: &Path) -> std::io::Result<fs::File> {
    use nix::errno::Errno;
    use nix::fcntl::{OFlag, OpenHow, ResolveFlag, open, openat2};
    use nix::sys::stat::Mode;

    let flags = OFlag::O_PATH | OFlag::O_CLOEXEC;
    let root = proc_dir.join("root");
    let (base, relative) = match path.strip_prefix("/") {
        Ok(relative) => (root.clone(), relative),
        Err(_) => (proc_dir.join("cwd"), path),
    };
    let link = absolute_symlink_target(&base, relative);
    let in_root = if path.is_absolute() {
        Some(path)
    } else {
        link.as_deref()
    };
    if let Some(target) = in_root {
        let how = OpenHow::new()
            .flags(flags)
            .resolve(ResolveFlag::RESOLVE_IN_ROOT);
        match openat2(open(&root, flags, Mode::empty())?, target, how) {
            // An old kernel or a seccomp filter.
            Err(Errno::ENOSYS | Errno::EPERM) if link.is_none() => {}
            file => return Ok(file?.into()),
        }
    }
    Ok(open(&base.join(relative), flags, Mode::empty())?.into())
}

#[cfg(not(target_os = "linux"))]
fn open_daemon_path(_proc_dir: &Path, path: &Path) -> std::io::Result<fs::File> {
    fs::File::open(path)
}

/// A path to what `file` has open, for a call that takes a path.
pub(crate) fn descriptor_path(file: &fs::File) -> PathBuf {
    use std::os::fd::AsRawFd as _;
    PathBuf::from(format!("/proc/self/fd/{}", file.as_raw_fd()))
}

/// Free space where the config file is stored, unless `state_dir.disk`
/// already reports that same filesystem. `proc_dir` is the `/proc/<pid>` of
/// the process that uses the file. A missing file falls back to its parent
/// folder. A path that this process cannot open or resolve is skipped,
/// matching config freshness; a real error stays yellow.
fn config_dir_disk_checks(
    proc_dir: &Path,
    config_file: &Path,
    state_disk_dir: Option<&Path>,
) -> Vec<Check> {
    use std::io::ErrorKind;
    use std::os::unix::fs::MetadataExt as _;

    let file = match (
        open_daemon_path(proc_dir, config_file),
        config_file.parent(),
    ) {
        (Err(error), Some(dir)) if error.kind() == ErrorKind::NotFound => {
            open_daemon_path(proc_dir, dir)
        }
        (file, _) => file,
    };
    let probe = file.and_then(|file| {
        let free = disk_free_bytes_result(nix::sys::statvfs::fstatvfs(&file))?;
        Ok((free, file.metadata()?.dev()))
    });
    let (free, filesystem) = match probe {
        Ok(probe) => probe,
        Err(error)
            if matches!(
                error.kind(),
                ErrorKind::PermissionDenied | ErrorKind::Unsupported
            ) =>
        {
            return Vec::new();
        }
        Err(error) => {
            return vec![Check {
                name: "config_dir.disk".to_string(),
                status: CheckStatus::Warn,
                detail: format!(
                    "could not stat free space for {}: {error}",
                    config_file.display()
                ),
            }];
        }
    };
    if state_disk_dir.and_then(filesystem_id) == Some(filesystem) {
        return Vec::new();
    }
    vec![disk_space_check_for_free(
        "config_dir.disk",
        config_file,
        free,
        "critically low — saved config changes cannot be written; free space or move the config file",
        "low — saved config changes are written here",
    )]
}

/// The daemon's user as the kernel checks a write: its effective ids and its
/// other groups.
struct DaemonWriter {
    uid: u32,
    gid: u32,
    groups: Vec<u32>,
}

impl DaemonWriter {
    fn from_status(status: &str) -> Option<Self> {
        let identity = parse_proc_status_identity(status)?;
        Some(Self {
            uid: identity.uid,
            gid: identity.gid,
            groups: status
                .lines()
                .find_map(|line| line.strip_prefix("Groups:"))?
                .split_whitespace()
                .filter_map(|group| group.parse().ok())
                .collect(),
        })
    }

    /// The mode bits only: an ACL can allow more.
    fn can_write(&self, owner: u32, group: u32, mode: u32) -> bool {
        let shift = if self.uid == 0 {
            return true;
        } else if self.uid == owner {
            6
        } else if self.gid == group || self.groups.contains(&group) {
            3
        } else {
            0
        };
        (mode >> shift) & 0o3 == 0o3
    }
}

/// The directory of the real config file (a symlink counts where it points),
/// opened through the daemon's filesystem view.
fn open_config_directory(proc_dir: &Path, config_file: &Path) -> Option<(PathBuf, fs::File)> {
    use std::os::unix::fs::MetadataExt as _;

    let file = open_daemon_path(proc_dir, config_file).ok()?;
    let real = fs::read_link(descriptor_path(&file)).ok()?;
    let parent = real.parent()?.to_path_buf();
    let directory = open_daemon_path(proc_dir, &parent).ok()?;
    let found = fs::metadata(descriptor_path(&directory).join(real.file_name()?)).ok()?;
    let file = file.metadata().ok()?;
    ((found.dev(), found.ino()) == (file.dev(), file.ino())).then_some((parent, directory))
}

/// `config_dir.writable`: the daemon replaces its config file through a
/// rename, so a change by command needs a writable directory, and a confirmed
/// apply also needs one that no other user can write. Never red: a config that
/// only an operator edits is supported. A read-only mount is such a setup.
fn config_dir_write_check(
    directory: &Path,
    (owner, group, mode): (u32, u32, u32),
    read_only: bool,
    daemon: &DaemonWriter,
) -> Check {
    let DaemonWriter { uid, gid, .. } = daemon;
    let shown = directory.display();
    let facts = format!("config directory {shown} (owner {owner}:{group}, mode {mode:04o})");
    // Another user's directory can be a shared one (`/usr/local/etc`): only one
    // named after the daemon is safe to give to it.
    let named = directory
        .file_name()
        .is_some_and(|name| name.to_string_lossy().contains("rustbgpd"));
    let fix = match directory.to_str() {
        Some(exact) if (owner == *uid || named) && mode & 0o1000 == 0 => {
            let exact = exact.replace('\'', r"'\''");
            let chown = (owner != *uid).then(|| format!("sudo chown {uid}:{gid} '{exact}'"));
            // The daemon as the owner needs these, and `--confirm-id` refuses
            // the others.
            let chmod = match (mode & 0o300 != 0o300, mode & 0o022 != 0) {
                (true, true) => Some("u+wx,go-w"),
                (true, false) => Some("u+wx"),
                (false, true) => Some("go-w"),
                (false, false) => None,
            }
            .map(|change| format!("sudo chmod {change} '{exact}'"));
            let commands: Vec<_> = chown.into_iter().chain(chmod).collect();
            format!("run `{}`", commands.join(" && "))
        }
        _ => {
            "keep the config file in a directory of its own that the daemon's user owns".to_string()
        }
    };
    let refused = "changes by command, such as `rbgp neighbor ADDRESS add`, are refused";
    let on_purpose = "ignore this if you change the config only by editing the file";
    let (status, detail) = if read_only {
        // A supported setup, and never an accident of file modes.
        (
            CheckStatus::Ok,
            format!(
                "{facts} is mounted read-only for the daemon: only editing the file and \
                 `rbgp reload` change the config, and {refused}"
            ),
        )
    } else if !daemon.can_write(owner, group, mode) {
        (
            CheckStatus::Warn,
            format!(
                "the daemon (uid {uid}, gid {gid}) cannot write {facts}, so {refused}; {fix}; \
                 {on_purpose}"
            ),
        )
    } else if owner != *uid {
        (
            CheckStatus::Warn,
            format!(
                "`rbgp config apply --confirm-id` refuses {facts}, because it does not belong to \
                 the daemon (uid {uid}); {fix}"
            ),
        )
    } else if mode & 0o022 != 0 {
        (
            CheckStatus::Warn,
            format!(
                "`rbgp config apply --confirm-id` refuses {facts}, because other users can write \
                 it; {fix}"
            ),
        )
    } else {
        (
            CheckStatus::Ok,
            format!("{facts} belongs to the daemon, and no other user can write it"),
        )
    };
    Check {
        name: "config_dir.writable".to_string(),
        status,
        detail,
    }
}

/// The check for the connected local daemon. `None` where its user or its
/// directory cannot be read.
fn local_config_dir_write_check(process: LocalProcess, config_file: &Path) -> Option<Check> {
    use nix::sys::statvfs::{FsFlags, fstatvfs};
    use std::os::unix::fs::MetadataExt as _;

    let daemon = DaemonWriter::from_status(&process.read_file("status")?)?;
    let (path, directory) = open_config_directory(&process_directory(process.pid), config_file)?;
    let metadata = directory.metadata().ok()?;
    let read_only = fstatvfs(&directory).is_ok_and(|vfs| vfs.flags().contains(FsFlags::ST_RDONLY));
    Some(config_dir_write_check(
        &path,
        (metadata.uid(), metadata.gid(), metadata.mode() & 0o7777),
        read_only,
        &daemon,
    ))
}

/// A verified local daemon's runtime state dir as this process can read it.
/// `proc_dir` is the daemon's `/proc/<pid>`. A relative path resolves against
/// the daemon's working directory, not this one's. A daemon under another
/// root directory than `host_root` is out of reach: doctor does not read
/// through `/proc/<pid>/root`, so `Err` says to run it in that namespace.
fn daemon_state_dir(proc_dir: &Path, host_root: &Path, dir: &Path) -> Result<PathBuf, String> {
    use std::os::unix::fs::MetadataExt as _;

    let identity = |path: &Path| fs::metadata(path).ok().map(|m| (m.dev(), m.ino()));
    if let (Some(daemon), Some(host)) = (identity(&proc_dir.join("root")), identity(host_root))
        && daemon != host
    {
        return Err(
            "the daemon runs under another root directory; run doctor inside the daemon's \
             mount namespace"
                .to_string(),
        );
    }
    if dir.is_absolute() {
        return Ok(dir.to_path_buf());
    }
    fs::read_link(proc_dir.join("cwd"))
        .map(|cwd| cwd.join(dir))
        .map_err(|error| {
            format!(
                "cannot resolve the relative runtime state dir {} against the daemon's working \
                 directory ({error}); run doctor as root or as the daemon user",
                dir.display()
            )
        })
}

/// The runtime state dir to inspect and the daemon identity to judge it for.
/// Only a verified local daemon supplies its user and group, through
/// [`daemon_state_dir`]; without one the path is read as given and the group
/// is unknown.
fn local_state_dir(
    connection: Option<&Connection>,
    state_dir: Option<&str>,
) -> (Option<DaemonIdentity>, Result<PathBuf, String>) {
    let dir = PathBuf::from(state_dir.unwrap_or(DEFAULT_STATE_DIR));
    let Some(process) = connection.and_then(Connection::local_process) else {
        return (None, Ok(dir));
    };
    let identity = process
        .read_file("status")
        .and_then(|status| parse_proc_status_identity(&status));
    let resolved = daemon_state_dir(&process_directory(process.pid), Path::new("/"), &dir);
    if connection.and_then(Connection::local_process) == Some(process) {
        (identity, resolved)
    } else {
        (None, Ok(dir))
    }
}

fn state_dir_whom(daemon: Option<DaemonIdentity>, uid: u32) -> String {
    if daemon.is_some() {
        format!("the daemon's user (uid {uid})")
    } else {
        format!("this user (uid {uid}; no verified local daemon process)")
    }
}

#[derive(Debug)]
struct StateDirAncestorFinding {
    path: PathBuf,
    uid: u32,
    gid: u32,
    mode: u32,
    verdict: RuntimeStateAncestorVerdict,
}

#[derive(Default)]
struct StateDirAncestorReview {
    rejected: Option<StateDirAncestorFinding>,
    group_unknown: Option<StateDirAncestorFinding>,
}

fn inspect_state_dir_ancestor(
    ancestor: &Path,
    dir: &Path,
    daemon_user: u32,
    daemon_group: Option<u32>,
) -> Result<Option<StateDirAncestorFinding>, String> {
    use std::os::unix::fs::MetadataExt as _;

    let metadata = match fs::metadata(ancestor) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "cannot inspect {} above runtime state dir {}: {error}",
                ancestor.display(),
                dir.display()
            ));
        }
    };
    let verdict = judge_runtime_state_ancestor(&metadata, daemon_user, daemon_group);
    Ok(
        (verdict != RuntimeStateAncestorVerdict::Accepted).then(|| StateDirAncestorFinding {
            path: ancestor.to_path_buf(),
            uid: metadata.uid(),
            gid: metadata.gid(),
            mode: metadata.mode(),
            verdict,
        }),
    )
}

fn record_state_dir_ancestor(
    review: &mut StateDirAncestorReview,
    finding: StateDirAncestorFinding,
) -> bool {
    if finding.verdict == RuntimeStateAncestorVerdict::GroupWriteUnknown {
        if review.group_unknown.is_none() {
            review.group_unknown = Some(finding);
        }
        false
    } else {
        review.rejected = Some(finding);
        true
    }
}

fn review_state_dir_ancestors(
    dir: &Path,
    daemon: Option<DaemonIdentity>,
) -> Result<StateDirAncestorReview, String> {
    let daemon_user =
        daemon.map_or_else(|| nix::unistd::geteuid().as_raw(), |identity| identity.uid);
    let daemon_group = daemon.map(|identity| identity.gid);
    let absolute = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()
            .map(|cwd| cwd.join(dir))
            .map_err(|error| {
                format!(
                    "failed to resolve runtime state dir {} against the current directory: \
                     {error}",
                    dir.display()
                )
            })?
    };
    let mut review = StateDirAncestorReview::default();
    for ancestor in absolute.ancestors().skip(1) {
        if let Some(finding) = inspect_state_dir_ancestor(ancestor, dir, daemon_user, daemon_group)?
            && record_state_dir_ancestor(&mut review, finding)
        {
            return Ok(review);
        }
    }
    // Startup creates missing components before walking up from the opened
    // directory. Follow the nearest existing prefix even when the leaf is
    // absent: a symlink in that prefix can hide a parent from the walk above.
    for prefix in absolute.ancestors() {
        let canonical = match fs::canonicalize(prefix) {
            Ok(path) => path,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
            Err(error) => {
                return Err(format!(
                    "cannot resolve {} to inspect its ancestors: {error}",
                    prefix.display()
                ));
            }
        };
        for ancestor in canonical.ancestors().skip(1) {
            if let Some(finding) =
                inspect_state_dir_ancestor(ancestor, dir, daemon_user, daemon_group)?
                && record_state_dir_ancestor(&mut review, finding)
            {
                return Ok(review);
            }
        }
        break;
    }
    Ok(review)
}

fn state_dir_ancestor_check(
    dir: &Path,
    finding: &StateDirAncestorFinding,
    daemon: Option<DaemonIdentity>,
) -> Check {
    Check {
        name: "state_dir.writable".to_string(),
        status: CheckStatus::Fail,
        detail: state_dir_ancestor_failure_detail(dir, finding, daemon),
    }
}

fn state_dir_ancestor_failure_detail(
    dir: &Path,
    finding: &StateDirAncestorFinding,
    daemon: Option<DaemonIdentity>,
) -> String {
    let judged_uid =
        daemon.map_or_else(|| nix::unistd::geteuid().as_raw(), |identity| identity.uid);
    let whom = state_dir_whom(daemon, judged_uid);
    let hint = if finding.verdict == RuntimeStateAncestorVerdict::ForeignOwner {
        "correct the owner or choose another directory"
    } else {
        "for a private directory, run chmod go-w on it"
    };
    format!(
        "runtime state dir {} is reachable through ancestor {} (uid={}, gid={}, mode={:o}), \
         which a user other than root or {whom} could replace; it must be owned by root or \
         the daemon user and not writable by others or by a group other than the daemon's \
         unless sticky; {hint}",
        dir.display(),
        finding.path.display(),
        finding.uid,
        finding.gid,
        finding.mode & 0o7777
    )
}

fn state_dir_group_unknown_detail(dir: &Path, finding: &StateDirAncestorFinding) -> String {
    format!(
        "runtime state dir {} has ancestor {} (uid={}, gid={}, mode={:o}), which is \
         group-writable; the daemon's group is not known without a verified local daemon \
         process, so doctor cannot tell whether the daemon accepts it (it accepts only its \
         own group without the sticky bit); if the daemon's group is not gid {}, the daemon \
         refuses to start",
        dir.display(),
        finding.path.display(),
        finding.uid,
        finding.gid,
        finding.mode & 0o7777,
        finding.gid
    )
}

/// `state_dir.writable`: the daemon's runtime state directory rule (shared
/// with the daemon, which refuses to start otherwise) plus the owner write
/// bit, judged for the daemon's user when known, else for the invoking user.
/// A read-only mount fails whoever owns the directory.
fn state_dir_owner_check(
    dir: &Path,
    metadata: Option<&fs::Metadata>,
    read_only: bool,
    daemon: Option<DaemonIdentity>,
) -> Check {
    use crate::credential_file::runtime_state_dir_accepted;
    use std::os::unix::fs::MetadataExt as _;

    let daemon_uid = daemon.map(|identity| identity.uid);
    let uid = daemon_uid.unwrap_or_else(|| nix::unistd::geteuid().as_raw());
    let whom = state_dir_whom(daemon, uid);
    // The startup rule leaves the owner bits alone; a non-root daemon still
    // needs to read, search and create entries in the directory.
    let suits = |metadata: &fs::Metadata, uid: u32| {
        runtime_state_dir_accepted(metadata, uid) && (uid == 0 || metadata.mode() & 0o700 == 0o700)
    };
    let (status, detail) = match metadata {
        None => (
            CheckStatus::Fail,
            format!("cannot inspect runtime state dir {}", dir.display()),
        ),
        Some(_) if read_only => (
            CheckStatus::Fail,
            format!(
                "runtime state dir {} is on a read-only filesystem — the daemon cannot write \
                 its journal and crash reports there; remount it read-write (and check \
                 ReadWritePaths= under systemd)",
                dir.display()
            ),
        ),
        Some(metadata) if suits(metadata, uid) => (
            CheckStatus::Ok,
            format!(
                "runtime state dir {} is owned by and usable (owner read, write and search) \
                 for {whom}, and no other user can write it",
                dir.display()
            ),
        ),
        Some(metadata) if daemon_uid.is_none() && suits(metadata, metadata.uid()) => (
            CheckStatus::Warn,
            format!(
                "runtime state dir {} is owned by uid {}, not {whom}; the daemon accepts it \
                 only when it runs as uid {}",
                dir.display(),
                metadata.uid(),
                metadata.uid()
            ),
        ),
        Some(metadata) => (
            CheckStatus::Fail,
            format!(
                "runtime state dir {} (uid {}, mode {:o}) fails the daemon's rule for {whom}: \
                 it must be a directory, not a symlink, owned by that user with owner read, \
                 write and search permission and not writable by group or others; otherwise \
                 the daemon refuses to start or \
                 cannot write its journal and crash reports there. \
                 Check ownership (and ReadWritePaths= under systemd)",
                dir.display(),
                metadata.uid(),
                metadata.mode() & 0o7777
            ),
        ),
    };
    Check {
        name: "state_dir.writable".to_string(),
        status,
        detail,
    }
}

/// "systemd" / "container" / "unknown" from pid-1 facts. Container wins
/// over systemd-inside-a-container: the remediation surface is the
/// container runtime, not the inner unit.
fn classify_run_context(pid1_comm: &str, in_container: bool) -> &'static str {
    if in_container {
        "container"
    } else if pid1_comm == "systemd" {
        "systemd"
    } else {
        "unknown"
    }
}

fn detect_run_context() -> &'static str {
    let pid1_comm = fs::read_to_string("/proc/1/comm").unwrap_or_default();
    let cgroup = fs::read_to_string("/proc/1/cgroup").unwrap_or_default();
    let in_container = Path::new("/.dockerenv").exists()
        || Path::new("/run/.containerenv").exists()
        || ["docker", "containerd", "kubepods", "lxc"]
            .iter()
            .any(|marker| cgroup.contains(marker));
    classify_run_context(pid1_comm.trim_end(), in_container)
}

/// Judge the gRPC credential files the config names, with the rules the
/// daemon applies on load and reload. A verified local daemon contributes its
/// mount namespace and effective user and group; without one (first deploy)
/// host paths are judged on mode alone.
fn credential_file_checks(document: &toml::Value, process: Option<LocalProcess>) -> Vec<Check> {
    let daemon = process.and_then(|process| {
        let status = process.read_file("status")?;
        parse_proc_status_identity(&status)
    });
    credential_file_checks_resolved(document, daemon, |path| match process {
        Some(process) => {
            let file = open_daemon_path(&process_directory(process.pid), path)?;
            let inspect = descriptor_path(&file);
            Ok((Some(file), inspect))
        }
        None => Ok((None, path.to_path_buf())),
    })
}

fn credential_file_checks_resolved(
    document: &toml::Value,
    daemon: Option<crate::credential_file::DaemonIdentity>,
    resolve: impl Fn(&Path) -> std::io::Result<(Option<fs::File>, PathBuf)>,
) -> Vec<Check> {
    use crate::credential_file::{CredentialKind, Verdict, assess};
    let telemetry = document.get("global").and_then(|g| g.get("telemetry"));
    let mut checks = Vec::new();
    let mut sources = Vec::new();
    for (listener, fields) in [
        (
            "grpc_tcp",
            &[
                ("token_file", "token", CredentialKind::Secret),
                ("tls_cert_file", "certificate", CredentialKind::Public),
                ("tls_key_file", "private key", CredentialKind::Secret),
                ("tls_client_ca_file", "client CA", CredentialKind::Public),
                ("tls_client_crl_file", "client CRL", CredentialKind::Public),
            ][..],
        ),
        (
            "grpc_uds",
            &[("token_file", "token", CredentialKind::Secret)][..],
        ),
    ] {
        let Some(table) = telemetry.and_then(|t| t.get(listener)) else {
            continue;
        };
        if table.get("enabled").and_then(toml::Value::as_bool) == Some(false) {
            continue;
        }
        sources.push((listener.to_string(), table, fields));
    }
    if let Some(targets) = document
        .get("gnmi_dialout")
        .and_then(|v| v.get("targets"))
        .and_then(toml::Value::as_array)
    {
        for (index, target) in targets.iter().enumerate() {
            sources.push((
                format!("gnmi_dialout.targets[{index}]"),
                target,
                &[
                    ("tls_ca_file", "dial-out CA", CredentialKind::Public),
                    (
                        "tls_cert_file",
                        "dial-out certificate",
                        CredentialKind::Public,
                    ),
                    (
                        "tls_key_file",
                        "dial-out private key",
                        CredentialKind::Secret,
                    ),
                ][..],
            ));
        }
    }
    for (listener, table, fields) in sources {
        for &(field, label, kind) in fields {
            let Some(configured) = table.get(field).and_then(toml::Value::as_str) else {
                continue;
            };
            let name = format!("credentials.{listener}.{field}");
            // Metadata and the ACL are both read from the file that the
            // daemon's path leads to. Without a daemon the host path can
            // change between them: doctor is a diagnostic; the daemon judges
            // its opened handle.
            let inspected = resolve(Path::new(configured))
                .and_then(|(file, path)| Ok((fs::metadata(&path)?, file, path)));
            let (status, detail) = match inspected {
                Err(error) => (
                    CheckStatus::Warn,
                    format!("{label} file {configured} could not be inspected: {error}"),
                ),
                Ok((metadata, _file, path)) => {
                    match assess(Path::new(configured), &path, label, kind, &metadata, daemon) {
                        Verdict::Accept => (
                            CheckStatus::Ok,
                            format!("{label} file {configured} passes the daemon's file checks"),
                        ),
                        Verdict::Warn(message) => (CheckStatus::Warn, message),
                        Verdict::Refuse(message) => (
                            CheckStatus::Fail,
                            format!("{message}; the daemon refuses to load it"),
                        ),
                    }
                }
            };
            checks.push(Check {
                name,
                status,
                detail,
            });
        }
    }
    checks
}

/// Effective user and group from `/proc/<pid>/status`.
fn parse_proc_status_identity(status: &str) -> Option<crate::credential_file::DaemonIdentity> {
    let effective = |key: &str| {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))?
            .split_whitespace()
            .nth(1)?
            .parse::<u32>()
            .ok()
    };
    Some(crate::credential_file::DaemonIdentity {
        uid: effective("Uid:")?,
        gid: effective("Gid:")?,
    })
}

/// Config-file path from a daemon's `/proc/<pid>/cmdline`: the first
/// non-flag argument after argv0 that is not the value of a flag, mirroring
/// the daemon's own CLI (`--runtime-state-dir`, `--diff` and `--init-config`
/// each consume the next argument).
fn parse_cmdline_config_path(cmdline: &[u8]) -> Option<String> {
    let mut args = cmdline
        .split(|b| *b == 0)
        .skip(1)
        .filter(|arg| !arg.is_empty());
    while let Some(arg) = args.next() {
        match arg {
            b"--runtime-state-dir" | b"--diff" | b"--init-config" => {
                args.next();
            }
            _ if arg.starts_with(b"-") => {}
            _ => return Some(String::from_utf8_lossy(arg).to_string()),
        }
    }
    None
}

fn proc_cmdline_config_display_path(process: LocalProcess) -> Option<PathBuf> {
    let bytes = process.read_bytes("cmdline")?;
    Some(
        parse_cmdline_config_path(&bytes)
            .map_or_else(|| PathBuf::from(DEFAULT_CONFIG_PATH), PathBuf::from),
    )
}

fn proc_cmdline_config_path(process: LocalProcess) -> Option<PathBuf> {
    let path = proc_cmdline_config_display_path(process)?;
    Some(process_config_path(process.pid, &path))
}

fn process_directory(pid: u32) -> PathBuf {
    PathBuf::from(format!("/proc/{pid}"))
}

/// How reports name a file of the connected process. To open it, use
/// [`open_daemon_path`]: a symlink can lead out of the peer's root directory.
fn process_config_path(pid: u32, path: &Path) -> PathBuf {
    if let Ok(relative) = path.strip_prefix("/") {
        PathBuf::from(format!("/proc/{pid}/root")).join(relative)
    } else {
        PathBuf::from(format!("/proc/{pid}/cwd")).join(path)
    }
}

/// The config file of the daemon behind a local Unix socket: the path that the
/// daemon uses, and a handle to it for [`descriptor_path`]. `None` for a remote daemon, and where
/// this user cannot look into the daemon's file tree.
pub(crate) fn open_local_config(connection: &Connection) -> Option<(PathBuf, fs::File)> {
    let process = connection.local_process()?;
    let path = proc_cmdline_config_display_path(process)?;
    let file = open_daemon_path(&process_directory(process.pid), &path).ok()?;
    (connection.local_process() == Some(process)).then_some((path, file))
}

/// A connected UDS peer may identify its config; an unreachable local UDS
/// may use the packaged file only as first-deploy input. TCP has no local source.
fn local_config_path(connection: Option<&Connection>, daemon_address: &str) -> Option<PathBuf> {
    if !daemon_address.starts_with("unix://") {
        return None;
    }
    let Some(connection) = connection else {
        return Some(PathBuf::from(DEFAULT_CONFIG_PATH));
    };
    let process = connection.local_process()?;
    let path = proc_cmdline_config_path(process)?;
    (connection.local_process() == Some(process)).then_some(path)
}

/// Process start time (unix seconds) from `/proc/<pid>/stat` field 22
/// plus the boot time; `stat` is the raw file contents.
fn parse_proc_start_unix(stat: &str, btime: u64, clk_tck: u64) -> Option<u64> {
    // The comm field (2) may contain spaces; fields 3+ follow the last ')'.
    let starttime = proc_start_ticks(stat)?;
    Some(btime + starttime / clk_tck.max(1))
}

fn proc_start_unix(pid: u32) -> Option<u64> {
    let stat = fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let btime = fs::read_to_string("/proc/stat")
        .ok()?
        .lines()
        .find_map(|line| line.strip_prefix("btime "))?
        .trim()
        .parse::<u64>()
        .ok()?;
    // /proc/<pid>/stat starttime is in USER_HZ ticks, ABI-fixed at 100
    // on Linux regardless of the kernel HZ.
    parse_proc_start_unix(&stat, btime, 100)
}

fn mtime_since_epoch(path: &Path) -> Option<Duration> {
    fs::metadata(path)
        .ok()?
        .modified()
        .ok()?
        .duration_since(UNIX_EPOCH)
        .ok()
}

/// File the daemon writes under `runtime_state_dir` holding the config file's
/// mtime as of its own last read or write of that file. Written by the
/// daemon's `config_persister` — keep the name in step with it.
const LAST_PERSIST_FILE: &str = "config-last-persist";

/// Open a daemon state file without blocking on a named pipe. Panic reports
/// also refuse a final symlink; the freshness marker keeps its historical
/// symlink-following behavior.
#[cfg(unix)]
fn open_state_file(path: &Path, nofollow: bool) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt as _;

    let mut flags = nix::fcntl::OFlag::O_NONBLOCK;
    if nofollow {
        flags |= nix::fcntl::OFlag::O_NOFOLLOW;
    }
    fs::OpenOptions::new()
        .read(true)
        .custom_flags(flags.bits())
        .open(path)
}

#[cfg(not(unix))]
fn open_state_file(path: &Path, nofollow: bool) -> std::io::Result<fs::File> {
    let _ = nofollow;
    fs::File::open(path)
}

fn read_doctor_config(path: &Path) -> std::io::Result<String> {
    use std::io::Read as _;

    let mut file = open_state_file(path, false)?;
    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "expected a regular config file",
        ));
    }
    let mut text = String::new();
    file.read_to_string(&mut text)?;
    Ok(text)
}

/// Read a daemon state file of at most `max_bytes`. Anything other than a
/// regular file is refused: a pipe or device can hold any content, or no end.
fn read_state_file(path: &Path, nofollow: bool, max_bytes: u64) -> Option<String> {
    use std::io::Read as _;

    let file = open_state_file(path, nofollow).ok()?;
    if !file.metadata().ok()?.is_file() {
        return None;
    }
    let mut text = String::new();
    file.take(max_bytes + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= max_bytes).then_some(text)
}

/// What a config-file mtime is judged against.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum FreshnessReference {
    /// The daemon's marker at full mtime resolution: any difference is a
    /// change the daemon has not read.
    Exact(Duration),
    /// A whole-second marker (from an older daemon) or process start: only a
    /// later second shows a change.
    Seconds(u64),
}

/// The daemon's own record of the config file as it last read or wrote it:
/// `<seconds>.<nanoseconds>`, or whole seconds from an older daemon.
fn last_persist_marker(state_dir: &Path) -> Option<FreshnessReference> {
    let text = read_state_file(&state_dir.join(LAST_PERSIST_FILE), false, 64)?;
    let text = text.trim();
    match text.split_once('.') {
        None => text.parse().ok().map(FreshnessReference::Seconds),
        Some((seconds, nanos)) if nanos.len() == 9 => Some(FreshnessReference::Exact(
            Duration::new(seconds.parse().ok()?, nanos.parse().ok()?),
        )),
        Some(_) => None,
    }
}

/// The timestamp a config-file mtime is judged against.
///
/// Process start is the wrong reference: the daemon rewrites its own config
/// file on every runtime mutation (`rbgp neighbor add`, a config transaction,
/// gNMI Set), and a container entrypoint may seed the file after the process
/// has started. Both leave an mtime past process start with nothing pending,
/// so the check warned permanently on every deployment that used the
/// documented runtime-mutation workflow.
///
/// The daemon's own last-persist marker is the honest reference — it advances
/// exactly when the daemon reads or writes the file, and not when an operator
/// edits it. Process start remains the fallback for a daemon that wrote no
/// marker (no writable state dir, or an older build).
fn config_freshness_reference(
    proc_dir: &Path,
    state_dir: &Path,
    pid: u32,
) -> Option<FreshnessReference> {
    open_daemon_path(proc_dir, state_dir)
        .ok()
        .and_then(|directory| last_persist_marker(&descriptor_path(&directory)))
        .or_else(|| proc_start_unix(pid).map(FreshnessReference::Seconds))
}

/// Pure freshness verdict: warn when the config mtime differs from the
/// daemon's exact marker, or is in a later second than a whole-second
/// reference, without claiming that the file contents diverge.
fn config_freshness_check(
    pid: u32,
    config_path: &str,
    config_mtime: Duration,
    reference: FreshnessReference,
) -> Check {
    let changed = match reference {
        FreshnessReference::Exact(marker) => config_mtime != marker,
        FreshnessReference::Seconds(seconds) => config_mtime.as_secs() > seconds,
    };
    let (status, detail) = if changed {
        (
            CheckStatus::Warn,
            format!(
                "config {config_path} has changed since daemon pid {pid}'s last config-file \
                 marker — on-disk changes may be pending; validate with `rustbgpd --check \
                 {}` and apply them with `rbgp reload`",
                super::config::shell_word(config_path)
            ),
        )
    } else {
        (
            CheckStatus::Ok,
            format!(
                "config {config_path} has not changed since daemon pid {pid}'s last config-file \
                 marker; this does not prove effective runtime agreement"
            ),
        )
    };
    Check {
        name: format!("daemon.config_freshness.{pid}"),
        status,
        detail,
    }
}

fn last_sighup_reload_check(response: &GetLastSighupReloadResponse) -> Check {
    let (status, detail) = match response.record.as_ref() {
        None => (
            CheckStatus::Ok,
            "no SIGHUP reload has completed in this process".to_string(),
        ),
        Some(record)
            if matches!(
                record.outcome.as_str(),
                "rejected_no_effect" | "known_partial" | "task_failed"
            ) =>
        {
            (
                CheckStatus::Warn,
                format!(
                    "latest SIGHUP {}: {} at {} {}; inspect `rbgp config last-reload`",
                    record.outcome,
                    record.reason_code,
                    record.failure_bucket,
                    record.failure_target
                ),
            )
        }
        Some(record) => match response.convergence.as_ref() {
            Some(convergence)
                if convergence.state == "converging"
                    && convergence.oldest_pending_seconds >= OUTBOUND_RESYNC_WARN_SECS =>
            {
                (
                    CheckStatus::Warn,
                    format!(
                        "latest SIGHUP {} is still converging: {} peer(s) have a RIB outbound resync pending, oldest for {}s; find them with `rbgp neighbor` (Outbound Resync) and inspect bgp_rib_outbound_dirty_peers",
                        record.outcome,
                        convergence.pending_peers,
                        convergence.oldest_pending_seconds
                    ),
                )
            }
            Some(convergence) => (
                CheckStatus::Ok,
                format!(
                    "latest SIGHUP {}, {}; inspect `rbgp config last-reload`",
                    record.outcome, convergence.state
                ),
            ),
            None => (
                CheckStatus::Ok,
                format!(
                    "latest SIGHUP {}; inspect `rbgp config last-reload`",
                    record.outcome
                ),
            ),
        },
    };
    Check {
        name: "daemon.last_sighup_reload".to_string(),
        status,
        detail,
    }
}

/// Issue `GetHealth`, retrying once after `retry_delay` when the first reply is
/// `UNAVAILABLE` (a core-probe deadline miss or a transient transport error).
/// Returns the final outcome plus the first miss when a retry happened. Every
/// other error, including the client-side read deadline and a daemon-gate
/// fault (shutdown, recovery fence), is returned at once.
async fn get_health_with_retry<T, F, Fut>(
    retry_delay: Duration,
    mut call: F,
) -> (Result<T, tonic::Status>, Option<tonic::Status>)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T, tonic::Status>>,
{
    match call().await {
        Err(miss)
            if miss.code() == tonic::Code::Unavailable
                && crate::commands::control::health_gate_reason(&miss).is_none() =>
        {
            tokio::time::sleep(retry_delay).await;
            (call().await, Some(miss))
        }
        first => (first, None),
    }
}

/// `daemon.healthy` from the final `GetHealth` outcome. A single
/// `UNAVAILABLE` miss followed by a healthy snapshot is yellow and names the
/// miss; a failed retry, any other RPC error, or `healthy=false` is red.
fn daemon_healthy_check(
    outcome: Result<&crate::proto::HealthResponse, &tonic::Status>,
    first_miss: Option<&tonic::Status>,
) -> Check {
    let (status, detail) = match outcome {
        Ok(health) => {
            use std::fmt::Write as _;
            let mut summary = format!(
                "(uptime {}, {} active peers, {} global routes",
                output::format_duration(health.uptime_seconds),
                health.active_peers,
                health.total_routes
            );
            for row in &health.vrf_routes {
                let _ = write!(
                    summary,
                    ", VRF {}: {}",
                    row.name,
                    super::control::vrf_count(row)
                );
            }
            summary.push(')');
            match (health.healthy, first_miss) {
                (false, _) => (
                    CheckStatus::Fail,
                    format!("daemon reports UNHEALTHY {summary}"),
                ),
                (true, Some(miss)) => (
                    CheckStatus::Warn,
                    format!(
                        "running daemon healthy on retry {summary}; the first GetHealth attempt was \
                         unavailable: {}. A single miss is expected while a reload settles; \
                         repeated misses point at a busy or wedged core actor",
                        redact_status(miss)
                    ),
                ),
                (true, None) => (CheckStatus::Ok, format!("running daemon healthy {summary}")),
            }
        }
        Err(error) => (
            CheckStatus::Fail,
            match (
                crate::commands::control::health_gate_reason(error),
                first_miss,
            ) {
                (Some(reason), _) => format!(
                    "daemon not ready ({reason}): {}; readiness stays red until the daemon \
                     exits",
                    redact_status(error)
                ),
                (None, Some(miss)) => format!(
                    "health RPC failed: {} (retried once after the first attempt was \
                     unavailable: {})",
                    redact_status(error),
                    redact_status(miss)
                ),
                (None, None) => format!("health RPC failed: {}", redact_status(error)),
            },
        ),
    };
    Check {
        name: "daemon.healthy".to_string(),
        status,
        detail,
    }
}

/// `daemon.authz.reachable`: the `GetHealth` probe outcome viewed through
/// an authorization lens. `GetHealth` is the least-privileged RPC doctor
/// issues (`sensitive_read`, within every role's ceiling), so a
/// PERMISSION_DENIED there means this connection's identity cannot use the
/// gRPC surface at all, and the check surfaces the daemon's actionable
/// denial message as a first-class FAIL instead of a generic RPC error.
/// Transport/handler failures stay owned by `daemon.healthy` (skip).
fn authz_reachable_check(health_error: Option<&tonic::Status>) -> Option<Check> {
    let name = "daemon.authz.reachable".to_string();
    match health_error {
        None => Some(Check {
            name,
            status: CheckStatus::Ok,
            detail: "GetHealth (sensitive_read) permitted on this connection".to_string(),
        }),
        Some(status) if status.code() == tonic::Code::PermissionDenied => Some(Check {
            name,
            status: CheckStatus::Fail,
            detail: format!(
                "daemon denied GetHealth (sensitive_read): {}",
                status.message()
            ),
        }),
        Some(status) if status.code() == tonic::Code::Unauthenticated => Some(Check {
            name,
            status: CheckStatus::Fail,
            detail: format!(
                "daemon rejected this connection's credentials on GetHealth: {}",
                status.message()
            ),
        }),
        Some(_) => None,
    }
}

/// `daemon.authz.identity`: what this connection looks like from the
/// client side. The daemon does not expose the resolved principal/role
/// over any RPC, so the check reports the transport and credential shape
/// it can prove locally and says so honestly; the daemon's `grpc_authz`
/// log records the authoritative per-request mapping.
fn authz_identity_check(
    daemon_address: &str,
    token_file_configured: bool,
    tls_client_identity: bool,
) -> Check {
    let transport = if daemon_address.starts_with("unix://") {
        "a unix socket"
    } else if daemon_address.starts_with("https://") {
        match (tls_client_identity, token_file_configured) {
            (true, true) => "TLS with a client certificate and a bearer token",
            (true, false) => "TLS with a client certificate",
            (false, true) => "TLS with a bearer token and no client certificate",
            (false, false) => "TLS without a client certificate or bearer token",
        }
    } else if token_file_configured {
        "TCP with a bearer token"
    } else {
        "TCP without a bearer token"
    };
    Check {
        name: "daemon.authz.identity".to_string(),
        status: CheckStatus::Ok,
        detail: format!(
            "connected via {transport}; the daemon assigns the principal from its listener \
             config and does not expose the resolved principal/role over RPC — its \
             grpc_authz log records the authoritative mapping"
        ),
    }
}

/// `daemon.authz.enforcement`: enforcement mode as already exposed by the
/// daemon's own redacted effective-config dump. An older daemon whose dump
/// lacks `[security.grpc]` yields `None` (check skipped), never a FAIL.
fn authz_enforcement_check(value: &toml::Value) -> Option<Check> {
    let grpc = value.get("security")?.get("grpc")?;
    let enforcement = grpc.get("enforcement")?.as_str()?;
    let mapped_roles = grpc
        .get("roles")
        .and_then(toml::Value::as_table)
        .map_or(0, toml::map::Map::len);
    let (status, detail) = match enforcement {
        "tier" => (
            CheckStatus::Ok,
            format!(
                "per-principal tier enforcement is active \
                 ({mapped_roles} principal(s) mapped in [security.grpc.roles])"
            ),
        ),
        other => (
            CheckStatus::Warn,
            format!("unrecognized [security.grpc] enforcement mode \"{other}\""),
        ),
    };
    Some(Check {
        name: "daemon.authz.enforcement".to_string(),
        status,
        detail,
    })
}

/// `mrt.retention`: warn when `[mrt]` is configured without `max_files`,
/// since every periodic and on-demand dump is otherwise retained until
/// removed externally.
fn mrt_retention_check(document: &toml::Value) -> Option<Check> {
    let mrt = document.get("mrt").and_then(toml::Value::as_table)?;
    if mrt.contains_key("max_files") {
        return None;
    }
    Some(Check {
        name: "mrt.retention".to_string(),
        status: CheckStatus::Warn,
        detail: "[mrt] is configured without max_files: every periodic and on-demand dump is \
                 kept until removed externally; set [mrt] max_files (restart-required) or \
                 put output_dir on a separate filesystem to protect the runtime state disk"
            .to_string(),
    })
}

/// RFC 8212 posture resolved from one TOML document with the documented
/// omitted-versus-explicit rules: an omitted `config_epoch` is epoch 1; an
/// omitted `[global] ebgp_requires_policy` resolves to `false` at epoch 1
/// and `true` at epoch 2; an explicit boolean keeps its stated value in every
/// epoch. Resolution only reads; nothing here rewrites a file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rfc8212Posture {
    epoch: u8,
    epoch_source: &'static str,
    policy: bool,
    policy_source: &'static str,
}

impl Rfc8212Posture {
    const fn effective(self) -> (u8, bool) {
        (self.epoch, self.policy)
    }
}

impl std::fmt::Display for Rfc8212Posture {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "config_epoch = {} ({}), ebgp_requires_policy = {} ({})",
            self.epoch, self.epoch_source, self.policy, self.policy_source
        )
    }
}

fn rfc8212_posture(document: &toml::Value) -> Result<Rfc8212Posture, String> {
    let (epoch, epoch_source) = match document.get("config_epoch") {
        None => (1, "omitted"),
        Some(toml::Value::Integer(1)) => (1, "explicit"),
        Some(toml::Value::Integer(2)) => (2, "explicit"),
        Some(_) => return Err("config_epoch must be 1 or 2".to_string()),
    };
    let raw = document
        .get("global")
        .and_then(|global| global.get("ebgp_requires_policy"));
    let (policy, policy_source) = match raw {
        None if epoch == 2 => (true, "epoch_2_default"),
        None => (false, "legacy_omission"),
        Some(toml::Value::Boolean(value)) => (*value, "explicit"),
        Some(_) => {
            return Err("[global] ebgp_requires_policy must be a boolean".to_string());
        }
    };
    Ok(Rfc8212Posture {
        epoch,
        epoch_source,
        policy,
        policy_source,
    })
}

/// Evidence gathered for `--pre-upgrade`. Missing evidence fails closed; the
/// checks never confirm, abort, rewrite, or stop anything.
struct PreUpgradeEvidence<'a> {
    /// `None` when the daemon was unreachable; `Some(Err)` when the status
    /// RPC itself failed (denied, unimplemented, timed out, ...).
    transaction: Option<&'a Result<ConfigTransactionStatusResponse, tonic::Status>>,
    /// The daemon's effective config, or the reason it is unavailable.
    effective_config: Result<&'a toml::Value, &'a str>,
    /// The daemon's metrics scrape, or the reason it is unavailable.
    metrics: Result<&'a str, &'a str>,
}

/// Wording every green pre-upgrade check carries: a live observation is not
/// quiescence and grants no permission to mutate later.
const PRE_UPGRADE_NOT_A_FENCE: &str =
    "separate samples, not a fence: a transaction can start during or after collection";
const INCOMPLETE_EVIDENCE: &str = "evidence incomplete, never a green upgrade verdict";
const SETTLEMENT_ACTIVE_METRIC: &str = "bgp_runtime_config_settlement_active";

fn pre_upgrade_checks(candidate_path: &Path, evidence: &PreUpgradeEvidence<'_>) -> Vec<Check> {
    vec![
        upgrade_transaction_check(evidence.transaction),
        upgrade_settlement_check(evidence.metrics),
        upgrade_posture_check(candidate_path, evidence.effective_config),
    ]
}

fn clock_check(loaded: i64, now: u64) -> Option<Check> {
    let loaded = u64::try_from(loaded).ok()?;
    (loaded > now.saturating_add(300)).then(|| Check {
        name: "daemon.clock".into(),
        status: CheckStatus::Warn,
        detail: format!("policy load timestamp {loaded} is over five minutes ahead of the CLI clock; compare `date -u` on both hosts"),
    })
}

/// Plain doctor reports an open window but does not block a deployment.
/// Only --pre-upgrade requires affirmative evidence of a terminal state.
fn transaction_check(
    status: &Result<ConfigTransactionStatusResponse, tonic::Status>,
    now: u64,
) -> Option<Check> {
    use ConfigTransactionConfirmationStatus as S;

    let confirmation = match status {
        Ok(response) => response.confirmation.as_ref()?,
        Err(error) if error.code() == tonic::Code::Unimplemented => return None,
        Err(error) => {
            return Some(collection_check(
                "transaction",
                "GetConfigTransactionStatus",
                false,
                "confirmation deadline and rollback outcome",
                error,
            ));
        }
    };
    let id = redact_text(&confirmation.confirm_id);
    let deadline = confirmation.deadline_unix_seconds;
    let deadline_label = crate::commands::config::format_unix_utc(deadline).map_or_else(
        || format!("unix {deadline}"),
        |utc| format!("unix {deadline} ({utc})"),
    );
    let outcome = match S::try_from(confirmation.status).ok()? {
        S::Pending if deadline == 0 => "is still applying; wait for commit".to_owned(),
        S::Pending if deadline <= now => format!(
            "is still pending at or past its deadline ({deadline_label}); check rollback progress"
        ),
        S::Pending => format!(
            "is pending until {deadline_label}; verify the change before confirming or aborting"
        ),
        S::AutoReverted
            if deadline != 0 && now.checked_sub(deadline).is_some_and(|age| age <= 3600) =>
        {
            format!(
                "automatically rolled back after its deadline ({deadline_label}); verify the restored configuration"
            )
        }
        S::AutoRevertFailed | S::AbortFailed => format!(
            "rollback failed ({}); resolve the pending change",
            confirmation_status_label(confirmation.status)
        ),
        S::None if !id.is_empty() => {
            "has an ambiguous outcome; config changes are blocked".to_owned()
        }
        _ => return None,
    };
    Some(Check {
        name: "config.transaction".into(),
        status: CheckStatus::Warn,
        detail: format!("config transaction {id} {outcome}: `rbgp config status`"),
    })
}

/// `upgrade.transaction`: the same RPC as `rbgp config status`. Only an
/// empty "none" record or a terminal outcome is green; pending, applying,
/// rollback-failed, ambiguous, unrecognized, and unavailable states are red
/// with the confirm/abort/wait action spelled out.
fn upgrade_transaction_check(
    status: Option<&Result<ConfigTransactionStatusResponse, tonic::Status>>,
) -> Check {
    let name = "upgrade.transaction";
    let fail = |detail: String| Check {
        name: name.to_string(),
        status: CheckStatus::Fail,
        detail,
    };
    let response = match status {
        None => {
            return fail(format!(
                "config transaction status unavailable: daemon unreachable — {INCOMPLETE_EVIDENCE}"
            ));
        }
        Some(Err(error)) => {
            return fail(match error.code() {
                tonic::Code::PermissionDenied => format!(
                    "daemon denied GetConfigTransactionStatus (sensitive_read): {} — \
                     {INCOMPLETE_EVIDENCE}; rerun with a principal permitted to read \
                     transaction status",
                    error.message()
                ),
                tonic::Code::Unauthenticated => format!(
                    "daemon rejected this connection's credentials on \
                     GetConfigTransactionStatus: {} — {INCOMPLETE_EVIDENCE}; rerun with valid \
                     credentials",
                    error.message()
                ),
                tonic::Code::Unimplemented => format!(
                    "daemon does not implement GetConfigTransactionStatus — \
                     {INCOMPLETE_EVIDENCE}; that release predates transaction status, so \
                     follow its own documented upgrade procedure"
                ),
                _ => format!(
                    "GetConfigTransactionStatus failed: {} — {INCOMPLETE_EVIDENCE}; rerun \
                     once the daemon answers",
                    redact_status(error)
                ),
            });
        }
        Some(Ok(response)) => response,
    };
    let Some(confirmation) = response.confirmation.as_ref() else {
        return fail(format!(
            "daemon returned no confirmation record — {INCOMPLETE_EVIDENCE}"
        ));
    };
    let id = confirmation.confirm_id.as_str();
    let argument = super::config::name_argument(id);
    let label = confirmation_status_label(confirmation.status);
    let human = confirmation.human_text.trim();
    let never_mutates = "this check never confirms, aborts, or rewrites anything";
    use ConfigTransactionConfirmationStatus as Confirmation;
    let (status, detail) = match Confirmation::try_from(confirmation.status)
        .unwrap_or(Confirmation::Unspecified)
    {
        Confirmation::None if id.is_empty() => (
            CheckStatus::Ok,
            format!(
                "status reported no pending confirmed config transaction; {PRE_UPGRADE_NOT_A_FENCE}"
            ),
        ),
        Confirmation::None => (
            CheckStatus::Fail,
            format!(
                "confirmed transaction {id} has an ambiguous outcome and config mutations are \
                 fenced: {human} Restart rustbgpd to boot-revert, then rerun this check"
            ),
        ),
        Confirmation::Pending if confirmation.deadline_unix_seconds == 0 => (
            CheckStatus::Fail,
            format!(
                "confirmed transaction {id} is still applying: {human} Wait for the apply to \
                 finish, then confirm it (`rbgp config confirm {argument}`) or abort it (`rbgp \
                 config abort {argument}`) before the coordinated stop; {never_mutates}"
            ),
        ),
        Confirmation::Pending if confirmation.deadline_unix_seconds <= now_unix_seconds() => (
            CheckStatus::Fail,
            format!(
                "confirmed transaction {id} is at or past its deadline (unix {}) by the CLI clock: \
                 {human} Wait for rollback and check progress with `rbgp config status` before \
                 the coordinated stop; {never_mutates}",
                confirmation.deadline_unix_seconds
            ),
        ),
        Confirmation::Pending => (
            CheckStatus::Fail,
            format!(
                "confirmed transaction {id} is pending until unix {}: {human} Confirm it (`rbgp \
                 config confirm {argument}`) or abort it (`rbgp config abort {argument}`) before the \
                 coordinated stop; {never_mutates}",
                confirmation.deadline_unix_seconds
            ),
        ),
        Confirmation::AbortFailed | Confirmation::AutoRevertFailed => {
            // The status alone does not say whether mutations are fenced.
            let advice = if human.is_empty() {
                "Check `rbgp config status` before proceeding."
            } else {
                human
            };
            (
                CheckStatus::Fail,
                format!("confirmed transaction {id} is {label}: {advice}"),
            )
        }
        Confirmation::Confirmed | Confirmation::Aborted | Confirmation::AutoReverted => (
            CheckStatus::Ok,
            format!(
                "status reported last confirmed transaction {id} terminal ({label}); \
                 nothing pending; {PRE_UPGRADE_NOT_A_FENCE}"
            ),
        ),
        Confirmation::Unspecified => (
            CheckStatus::Fail,
            format!(
                "unrecognized confirmation status {} — evidence ambiguous, never a green \
                 upgrade verdict",
                confirmation.status
            ),
        ),
    };
    Check {
        name: name.to_string(),
        status,
        detail,
    }
}

type SettlementLabels = HashMap<String, String>;

/// Read one `bgp_runtime_config_settlement_active` series line: `None` for
/// another metric whose name only shares this prefix, `Some` with its labels
/// and value when readable, and `Err(())` for a line of this metric whose
/// labels or value cannot be parsed.
fn parse_settlement_active_line(line: &str) -> Result<Option<(SettlementLabels, f64)>, ()> {
    let Some(rest) = line
        .trim_start_matches([' ', '\t'])
        .strip_prefix(SETTLEMENT_ACTIVE_METRIC)
    else {
        return Ok(None);
    };
    if rest.starts_with(|c: char| c.is_ascii_alphanumeric() || matches!(c, '_' | ':')) {
        return Ok(None); // A different metric, e.g. the _total counter.
    }
    let (labels, sample) = if let Some(after_brace) = rest.strip_prefix('{') {
        let (labels, after) = after_brace.split_once('}').ok_or(())?;
        (parse_metric_labels(labels).ok_or(())?, after)
    } else {
        (HashMap::new(), rest)
    };
    if !sample.starts_with([' ', '\t']) {
        return Err(());
    }
    let mut fields = sample.split_ascii_whitespace();
    let value = fields.next().ok_or(())?.parse::<f64>().map_err(|_| ())?;
    // Prometheus text permits one optional millisecond timestamp.
    if let Some(timestamp) = fields.next() {
        timestamp.parse::<i64>().map_err(|_| ())?;
    }
    if fields.next().is_some() || !value.is_finite() {
        return Err(());
    }
    Ok(Some((labels, value)))
}

/// `upgrade.settlement`: the settlement watchdog's gauge from the metrics
/// scrape doctor already collects. The daemon emits the gauge only while an
/// owner is live or recovery-fenced, so an absent series on a successful
/// scrape is the idle state; a failed scrape or a malformed settlement line
/// is missing evidence.
fn upgrade_settlement_check(metrics: Result<&str, &str>) -> Check {
    let name = "upgrade.settlement".to_string();
    let text = match metrics {
        Ok(text) => text,
        Err(reason) => {
            return Check {
                name,
                status: CheckStatus::Fail,
                detail: format!(
                    "runtime-config settlement evidence unavailable: {reason} — \
                     {INCOMPLETE_EVIDENCE}"
                ),
            };
        }
    };
    let mut active = None;
    let mut malformed = false;
    for line in text.lines() {
        match parse_settlement_active_line(line) {
            Ok(Some((labels, value))) if value != 0.0 => {
                if active.is_none() {
                    active = Some(labels);
                }
            }
            Ok(_) => {}
            Err(()) => malformed = true,
        }
    }
    if malformed {
        return Check {
            name,
            status: CheckStatus::Fail,
            detail: format!(
                "malformed settlement metric: a {SETTLEMENT_ACTIVE_METRIC} line could not be \
                 read — {INCOMPLETE_EVIDENCE}"
            ),
        };
    }
    let (status, detail) = match active {
        Some(labels) => {
            let label = |key: &str| labels.get(key).map_or("unknown", String::as_str);
            (
                CheckStatus::Fail,
                format!(
                    "metrics showed an active runtime-config settlement owner \
                     (kind={}, phase={}, fence_reason={}): a config transaction, neighbor or \
                     FIB change, or SIGHUP reload has not settled; wait until \
                     {SETTLEMENT_ACTIVE_METRIC} clears and rerun this check — a fence_reason \
                     other than none means the daemon is fencing and will exit 70 for a \
                     supervised restart",
                    label("kind"),
                    label("phase"),
                    label("fence_reason")
                ),
            )
        }
        None => (
            CheckStatus::Ok,
            format!(
                "metrics showed no active runtime-config settlement owner (the \
                 daemon emits {SETTLEMENT_ACTIVE_METRIC} only while an owner is live or \
                 fenced); {PRE_UPGRADE_NOT_A_FENCE}"
            ),
        ),
    };
    Check {
        name,
        status,
        detail,
    }
}

/// `upgrade.posture`: the candidate file's resolved RFC 8212 posture against
/// the live effective posture. A mismatch means the restart changes
/// behavior; the check names the offline migration but performs none.
fn upgrade_posture_check(
    candidate_path: &Path,
    effective_config: Result<&toml::Value, &str>,
) -> Check {
    let name = "upgrade.posture".to_string();
    let path = candidate_path.display();
    let argument = || super::config::shell_word(&candidate_path.to_string_lossy());
    let fail = |detail: String| Check {
        name: name.clone(),
        status: CheckStatus::Fail,
        detail,
    };
    let parse = |text: &str| {
        toml::from_str::<toml::Value>(text)
            .map_err(|_| "invalid TOML; source text omitted".to_string())
            .and_then(|document| rfc8212_posture(&document))
    };
    let live = match effective_config {
        Ok(text) => text,
        Err(reason) => {
            return fail(format!(
                "live RFC 8212 posture unavailable: {reason} — {INCOMPLETE_EVIDENCE}"
            ));
        }
    };
    let live = match rfc8212_posture(live) {
        Ok(posture) => posture,
        Err(error) => {
            return fail(format!(
                "live effective config posture unreadable: {error} — {INCOMPLETE_EVIDENCE}"
            ));
        }
    };
    // Unlike a discovered config, an explicit candidate can be a pipe.
    let candidate = match fs::read_to_string(candidate_path) {
        Ok(text) => text,
        Err(error) => {
            return fail(format!(
                "cannot read candidate config {path}: {error} — {INCOMPLETE_EVIDENCE}; pass \
                 the file the upgraded daemon will boot to --pre-upgrade and run as a user \
                 that can read it"
            ));
        }
    };
    let candidate = match parse(&candidate) {
        Ok(posture) => posture,
        Err(error) => {
            return fail(format!(
                "candidate config {path} posture unreadable: {error}; fix the file, then \
                 repeat the candidate `rustbgpd --check --strict {}`",
                argument()
            ));
        }
    };
    if candidate.effective() == live.effective() {
        Check {
            name,
            status: CheckStatus::Ok,
            detail: format!(
                "candidate {path} resolves to {candidate}; the daemon reported {live} — \
                 effective posture matches the sample; nothing was rewritten"
            ),
        }
    } else {
        let file = argument();
        let restore = match live.effective() {
            (1, false) => format!("run `rustbgpd --migrate-config pin-legacy --offline {file}`"),
            (2, true) => format!("run `rustbgpd --migrate-config prepare-secure --offline {file}`"),
            (epoch, policy) => format!(
                "set top-level `config_epoch = {epoch}` and `[global] ebgp_requires_policy = {policy}` explicitly in {path}"
            ),
        };
        fail(format!(
            "candidate {path} resolves to {candidate} but the live daemon runs {live} — \
             restarting on this file changes the RFC 8212 posture. Decide before the \
             coordinated stop: keep the change only if every eBGP direction has explicit \
             policy (the candidate `rustbgpd --check --strict {file}` names unpoliced \
             directions), or restore the live posture in the file after the stop: \
             {restore}; repeat the candidate `rustbgpd --check --strict {file}` after \
             any rewrite. This check rewrote nothing"
        ))
    }
}

/// The interval covering the separate evidence samples, not an atomic snapshot.
#[derive(Serialize)]
struct PreUpgradeSummary {
    candidate_config: String,
    observation_started_at_unix_seconds: u64,
    observed_at_unix_seconds: u64,
    ok: bool,
}

impl PreUpgradeSummary {
    fn human_text(&self) -> String {
        let next = if self.ok {
            format!(
                "next: coordinated stop, verify the service is inactive, then repeat the \
                 candidate `rustbgpd --check --strict {}` and any offline authority checks \
                 before install",
                super::config::shell_word(&self.candidate_config)
            )
        } else {
            format!(
                "next: resolve the FAIL checks above, then rerun `rbgp doctor --pre-upgrade {}`",
                super::config::shell_word(&self.candidate_config)
            )
        };
        format!(
            "Pre-upgrade samples from unix {} through unix {}: {}; {PRE_UPGRADE_NOT_A_FENCE}.\n  {next}",
            self.observation_started_at_unix_seconds,
            self.observed_at_unix_seconds,
            if self.ok { "no red checks" } else { "FAIL" }
        )
    }
}

fn json_report(
    bundle_path: &Path,
    failed: bool,
    checks: &[Check],
    sections: &BTreeMap<&'static str, String>,
    pre_upgrade: Option<&PreUpgradeSummary>,
) -> Result<serde_json::Value, CliError> {
    let mut report = serde_json::json!({
        "bundle": bundle_path.display().to_string(),
        "ok": !failed,
        "checks": serde_json::to_value(checks)?,
        "sections": serde_json::to_value(sections)?,
    });
    if let Some(summary) = pre_upgrade {
        report["pre_upgrade"] = serde_json::to_value(summary)?;
    }
    Ok(report)
}

pub(crate) async fn run(
    connection: Result<Connection, CliError>,
    opts: &DoctorOptions<'_>,
) -> Result<i32, CliError> {
    run_with_deadlines(
        connection,
        opts,
        READ_RPC_TIMEOUT,
        EFFECTIVE_CONFIG_RPC_TIMEOUT,
        HEALTH_RETRY_DELAY,
        now_unix_seconds(),
    )
    .await
}

async fn run_with_deadlines(
    connection: Result<Connection, CliError>,
    opts: &DoctorOptions<'_>,
    read_budget: Duration,
    effective_config_budget: Duration,
    health_retry_delay: Duration,
    started_at: u64,
) -> Result<i32, CliError> {
    let mut reporter = Reporter {
        json: opts.json,
        checks: Vec::new(),
        lost_output: None,
    };
    let mut bundle = Bundle { files: Vec::new() };
    let mut sections: BTreeMap<&'static str, String> = BTreeMap::new();
    let daemon_local = local_daemon(opts.daemon_address);
    let mut daemon_version: Option<String> = None;
    let mut local_asn = None;
    let mut bound_listeners = Vec::new();
    let mut state_dir: Option<String> = None;
    let mut effective_toml: Option<String> = None;
    let mut effective_config: Option<toml::Value> = None;
    let mut metrics_text: Option<String> = None;
    let mut daemon_started_unix = None;
    let mut earliest_start_ms = 0;
    let mut metrics_error: Option<String> = None;
    let mut effective_config_error: Option<String> = None;
    let mut transaction_status: Option<Result<ConfigTransactionStatusResponse, tonic::Status>> =
        None;
    let mut tcp_ao_support = crate::proto::TcpAoSupport::Unspecified.into();
    let daemon_reachable = connection.is_ok();
    let local_connection = connection.as_ref().ok().cloned();

    // A queued UDS connection would otherwise wait through every RPC deadline
    // before reporting the limit. Doctor itself may have taken the last slot,
    // so keep collecting if the daemon replies (even with a gRPC error).
    let mut connection = connection;
    if let Ok(peer) = &connection
        && let Some((pid, soft)) = full_descriptor_table(peer)
    {
        reporter.record(
            format!("daemon.open_files.{pid}"),
            CheckStatus::Fail,
            format!(
                "daemon pid {pid} has no free file descriptors below the soft limit of {soft}; \
                 free connections or raise the nofile limit"
            ),
        )?;
        let mut client = ControlServiceClient::with_interceptor(peer.channel(), peer.interceptor());
        let budget = read_budget.min(Duration::from_secs(PROBE_TIMEOUT_SECS));
        if tokio::time::timeout(
            budget,
            client.check_liveness(crate::proto::CheckLivenessRequest {}),
        )
        .await
        .is_err()
        {
            connection = Err(CliError::Rpc(format!(
                "CheckLiveness timed out after {budget:?} with no free file descriptors"
            )));
        }
    }
    let collect_rpcs = connection.is_ok();

    // ---- daemon-backed sections -------------------------------------
    match connection {
        Ok(connection) => {
            reporter.record(
                "daemon.reachable",
                CheckStatus::Ok,
                format!("daemon reachable at {}", opts.daemon_address),
            )?;
            let control = ControlServiceClient::with_interceptor(
                connection.channel(),
                connection.interceptor(),
            );
            let mut global = GlobalServiceClient::with_interceptor(
                connection.channel(),
                connection.interceptor(),
            );
            let mut neighbor = connection.neighbor_listing_client();
            let mut bfd = connection.bfd_listing_client();
            let mut events = connection.event_listing_client();
            let mut policy = PolicyServiceClient::with_interceptor(
                connection.channel(),
                connection.interceptor(),
            );

            // system/health.json + the healthy check. The same probe outcome
            // feeds the daemon.authz.* triage: a PERMISSION_DENIED here is an
            // authorization finding, not a health one.
            let (health_result, health_first_miss) =
                get_health_with_retry(health_retry_delay, || {
                    let mut control = control.clone();
                    async move {
                        rpc_with_timeout(
                            "GetHealth",
                            read_budget,
                            control.get_health(HealthRequest {}),
                        )
                        .await
                    }
                })
                .await;
            if let Some(check) = authz_reachable_check(health_result.as_ref().err()) {
                reporter.record(check.name, check.status, check.detail)?;
            }
            let identity = authz_identity_check(
                opts.daemon_address,
                opts.token_file_configured,
                connection.tls_client_identity,
            );
            reporter.record(identity.name, identity.status, identity.detail)?;
            match health_result {
                Ok(resp) => {
                    let health = resp.into_inner();
                    if !health.daemon_version.is_empty() {
                        daemon_version = Some(health.daemon_version.clone());
                    }
                    daemon_started_unix = now_unix_seconds().checked_sub(health.uptime_seconds);
                    // Uptime is rounded down and sampled during the RPC. Bound
                    // startup from below using collection start, not reply time.
                    let earliest = started_at
                        .saturating_sub(health.uptime_seconds)
                        .saturating_sub(1);
                    earliest_start_ms =
                        i64::try_from(earliest.saturating_mul(1000)).unwrap_or(i64::MAX);
                    let check = daemon_healthy_check(Ok(&health), health_first_miss.as_ref());
                    reporter.record(check.name, check.status, check.detail)?;
                    bundle.add_json(
                        "system/health.json",
                        &HealthSnapshot {
                            healthy: health.healthy,
                            uptime_seconds: health.uptime_seconds,
                            active_peers: health.active_peers,
                            total_routes: health.total_routes,
                            vrf_routes: super::control::vrf_routes(&health),
                            daemon_version: health.daemon_version,
                            fib_tables_error: health.fib_tables_error.clone(),
                        },
                    )?;
                    if !health.fib_tables_error.is_empty() {
                        reporter.record(
                            "fib.startup",
                            CheckStatus::Fail,
                            format!(
                                "no route in [[fib_tables]] can be installed: {}",
                                health.fib_tables_error
                            ),
                        )?;
                    }
                }
                Err(e) => {
                    let check = daemon_healthy_check(Err(&e), health_first_miss.as_ref());
                    reporter.record(check.name, check.status, check.detail)?;
                    sections.insert(
                        "system",
                        format!("partial: health RPC failed: {}", redact_status(&e)),
                    );
                }
            }

            // system/global.json.
            match rpc_with_timeout(
                "GetGlobal",
                read_budget,
                global.get_global(GetGlobalRequest {}),
            )
            .await
            {
                Ok(resp) => {
                    let global_state = resp.into_inner();
                    local_asn = Some(global_state.asn);
                    if let Some(check) = clock_check(
                        global_state.policy_generation_loaded_timestamp_seconds,
                        now_unix_seconds(),
                    ) {
                        reporter.record(check.name, check.status, check.detail)?;
                    }
                    bound_listeners = global_state
                        .bound_listeners
                        .iter()
                        .filter_map(|addr| addr.parse::<SocketAddr>().ok())
                        .collect();
                    tcp_ao_support = global_state.tcp_ao_support;
                    bundle.add_json(
                        "system/global.json",
                        &GlobalSnapshot {
                            asn: global_state.asn,
                            router_id: global_state.router_id,
                            listen_port: global_state.listen_port,
                            bound_listeners: &global_state.bound_listeners,
                            tcp_ao_support: tcp_ao_support_label(global_state.tcp_ao_support)
                                .to_string(),
                            tcp_ao_detail: redact_text(&global_state.tcp_ao_detail),
                        },
                    )?;
                }
                Err(e) => {
                    let check = collection_check(
                        "global",
                        "GetGlobal",
                        true,
                        "local ASN, router ID, listen port and TCP-AO support \
                         (system/global.json); the per-peer inbound prefix-bound check is skipped",
                        &e,
                    );
                    reporter.record(check.name, check.status, check.detail)?;
                    sections.insert(
                        "system",
                        format!("partial: global RPC failed: {}", redact_status(&e)),
                    );
                }
            }

            // system/metrics.prom.
            let mut metrics = connection.control_listing_client();
            match rpc_with_timeout(
                "GetMetrics",
                read_budget,
                metrics.get_metrics(MetricsRequest {}),
            )
            .await
            {
                Ok(resp) => {
                    let text = resp.into_inner().prometheus_text;
                    bundle.add("system/metrics.prom", redact_text(&text).into_bytes());
                    for check in [
                        fib_kernel_check(&text),
                        fib_next_hop_lookup_check(&text),
                        update_group_recovery_check(Some(&text)),
                        bmp_switch_pending_check(Some(&text)),
                        retained_dynamic_neighbors_check(Some(&text), now_unix_seconds()),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        reporter.record(check.name, check.status, check.detail)?;
                    }
                    for check in events::checks(&connection, &text, read_budget).await {
                        reporter.record(check.name, check.status, check.detail)?;
                    }
                    metrics_text = Some(text);
                }
                Err(e) => {
                    let check = collection_check(
                        "metrics",
                        "GetMetrics",
                        false,
                        "daemon metrics (system/metrics.prom) for the checks that read them",
                        &e,
                    );
                    reporter.record(check.name, check.status, check.detail)?;
                    sections.insert(
                        "system",
                        format!("partial: metrics RPC failed: {}", redact_status(&e)),
                    );
                    metrics_error = Some(format!("metrics RPC failed: {}", redact_status(&e)));
                }
            }

            match fib_table_checks(&connection, read_budget).await {
                Ok(checks) => {
                    for check in checks {
                        reporter.record(check.name, check.status, check.detail)?;
                    }
                }
                Err(error) => {
                    let check = collection_check(
                        "fib",
                        "ListFibTables",
                        false,
                        "whether traffic uses the FIB tables, and BGP routes missing from Linux",
                        &error,
                    );
                    reporter.record(check.name, check.status, check.detail)?;
                }
            }

            // config/effective.toml: the daemon's own redacted, normalized
            // dump (same RPC as `rbgp config effective`). Never the raw file.
            let mut config_client = connection.effective_config_client();
            match rpc_with_timeout(
                "GetLastSighupReload",
                read_budget,
                config_client.get_last_sighup_reload(GetLastSighupReloadRequest {}),
            )
            .await
            {
                Ok(response) => {
                    let response = response.into_inner();
                    if let Some(record) = &response.record {
                        bundle
                            .add_json("config/last-reload.json", &evidence::Reload::from(record))?;
                    }
                    let check = last_sighup_reload_check(&response);
                    reporter.record(check.name, check.status, check.detail)?;
                }
                Err(error) => reporter.record(
                    "daemon.last_sighup_reload",
                    CheckStatus::Warn,
                    format!("last SIGHUP receipt unavailable: {}", redact_status(&error)),
                )?,
            }
            match rpc_with_timeout(
                "GetEffectiveConfig",
                effective_config_budget,
                config_client.get_effective_config(GetEffectiveConfigRequest {}),
            )
            .await
            {
                Ok(resp) => {
                    let toml_text = resp.into_inner().toml;
                    match toml::from_str::<toml::Value>(&toml_text) {
                        Ok(document) => {
                            for check in tcp_ao_capability_checks(&document, tcp_ao_support) {
                                reporter.record(check.name, check.status, check.detail)?;
                            }
                            let rpki_caches =
                                config_addresses(&document, &["rpki", "cache_servers"]);
                            if let Some(check) =
                                rpki_vrp_table_check(&rpki_caches, metrics_text.as_deref())
                            {
                                reporter.record(check.name, check.status, check.detail)?;
                            }
                            if !rpki_caches.is_empty() {
                                let mut rpki = RpkiServiceClient::with_interceptor(
                                    connection.channel(),
                                    connection.interceptor(),
                                );
                                let inventory = rpc_with_timeout(
                                    "ListCaches",
                                    read_budget,
                                    rpki.list_caches(ListRpkiCachesRequest {}),
                                )
                                .await
                                .map(tonic::Response::into_inner)
                                .map_err(|e| {
                                    format!("ListCaches RPC failed: {}", redact_status(&e))
                                });
                                for check in rpki_cache_session_checks(
                                    &rpki_caches,
                                    inventory.as_ref().map_err(String::as_str),
                                ) {
                                    reporter.record(check.name, check.status, check.detail)?;
                                }
                                for check in
                                    rpki_cache_record_checks(&rpki_caches, metrics_text.as_deref())
                                {
                                    reporter.record(check.name, check.status, check.detail)?;
                                }
                                for check in rpki_cache_record_limit_checks(
                                    &rpki_caches,
                                    metrics_text.as_deref(),
                                ) {
                                    reporter.record(check.name, check.status, check.detail)?;
                                }
                            }
                            for check in evpn_auto_esi_checks(&document, metrics_text.as_deref()) {
                                reporter.record(check.name, check.status, check.detail)?;
                            }
                            if let Some(check) = authz_enforcement_check(&document) {
                                reporter.record(check.name, check.status, check.detail)?;
                            }
                            state_dir = config_state_dir(&document);
                            effective_config = Some(document);
                        }
                        Err(_) => {
                            let reason = "invalid effective-config TOML; source text omitted";
                            effective_config_error = Some(reason.to_string());
                            reporter.record(
                                "deploy.config_parse",
                                CheckStatus::Fail,
                                reason.to_string(),
                            )?;
                        }
                    }
                    effective_toml = Some(toml_text);
                    sections.insert(
                        "config",
                        "collected (daemon-redacted effective config)".to_string(),
                    );
                }
                Err(e) => {
                    let check = collection_check(
                        "effective_config",
                        "GetEffectiveConfig",
                        false,
                        "the daemon's effective config (config/effective.toml) for the \
                         config-driven checks; first-deploy probes use a local config file \
                         only for a verified local daemon",
                        &e,
                    );
                    reporter.record(check.name, check.status, check.detail)?;
                    sections.insert(
                        "config",
                        format!(
                            "unavailable: effective-config RPC failed: {}",
                            redact_status(&e)
                        ),
                    );
                    effective_config_error = Some(format!(
                        "effective-config RPC failed: {}",
                        redact_status(&e)
                    ));
                }
            }

            // Release failures remain actionable even without a current binding.
            for check in
                evpn_core_isolation_checks(effective_config.as_ref(), metrics_text.as_deref())
            {
                reporter.record(check.name, check.status, check.detail)?;
            }

            let mut config = connection.config_listing_client();
            let status = rpc_with_timeout(
                "GetConfigTransactionStatus",
                read_budget,
                config.get_config_transaction_status(GetConfigTransactionStatusRequest {}),
            )
            .await
            .map(tonic::Response::into_inner);
            if opts.pre_upgrade.is_some() {
                transaction_status = Some(status);
            } else if let Some(check) = transaction_check(&status, now_unix_seconds()) {
                reporter.record(check.name, check.status, check.detail)?;
            }

            // peers/bfd.json: presence-aware BFD cause snapshot plus per-peer
            // red/yellow/green checks. The RPC is bounded by the same tonic
            // request path as the other daemon snapshots; no packet probing is
            // performed by doctor.
            let bfd_collected = match rpc_with_timeout(
                "GetBfdSessions",
                read_budget,
                bfd.get_bfd_sessions(GetBfdSessionsRequest {
                    peer_address: String::new(),
                }),
            )
            .await
            {
                Ok(resp) => {
                    let snapshots: Vec<BfdSnapshot> = resp
                        .into_inner()
                        .sessions
                        .iter()
                        .map(BfdSnapshot::from)
                        .collect();
                    for snapshot in &snapshots {
                        let check = bfd_check(snapshot);
                        reporter.record(check.name, check.status, check.detail)?;
                    }
                    bundle.add_json("peers/bfd.json", &snapshots)?;
                    true
                }
                Err(e) => {
                    let check = collection_check(
                        "bfd",
                        "GetBfdSessions",
                        false,
                        "BFD session state (peers/bfd.json)",
                        &e,
                    );
                    reporter.record(check.name, check.status, check.detail)?;
                    sections.insert(
                        "peers",
                        format!("partial: BFD RPC failed: {}", redact_status(&e)),
                    );
                    false
                }
            };

            // peers/: snapshot neighbors before querying event history. If an
            // operator disables a peer between these RPCs, the older snapshot
            // remains harmless; if the snapshot already shows the resulting
            // non-Established state, the later history query includes the
            // disable evidence.
            let neighbor_snapshot: Result<
                (Vec<crate::proto::NeighborState>, &'static str),
                tonic::Status,
            > = async {
                let mut neighbors = Vec::new();
                let mut seen_tokens = std::collections::HashSet::new();
                let mut page_token = String::new();
                let mut rib_status = "available";
                loop {
                    let page = rpc_with_timeout(
                        "ListNeighbors",
                        read_budget,
                        neighbor.list_neighbors(ListNeighborsRequest {
                            page_size: crate::commands::rib::ROUTE_PAGE_SIZE,
                            page_token,
                        }),
                    )
                    .await?
                    .into_inner();
                    if !page.next_page_token.is_empty()
                        && !seen_tokens.insert(page.next_page_token.clone())
                    {
                        return Err(tonic::Status::internal(
                            "daemon repeated a ListNeighbors page cursor",
                        ));
                    }
                    rib_status =
                        crate::neighbor_observation::merge_rib_status(rib_status, page.rib_status);
                    neighbors.extend(page.neighbors);
                    if page.next_page_token.is_empty() {
                        break;
                    }
                    page_token = page.next_page_token;
                }
                Ok((neighbors, rib_status))
            }
            .await;
            if effective_config
                .as_ref()
                .is_some_and(|document| !config_has_validation_audience(document))
                && neighbor_snapshot
                    .as_ref()
                    .is_ok_and(|(neighbors, rib_status)| {
                        !rib_status_incomplete(rib_status)
                            && !neighbors
                                .iter()
                                .any(|neighbor| in_validation_audience(neighbor, local_asn))
                    })
            {
                for name in ["rpki.invalid_route_policy", "aspa.invalid_route_policy"] {
                    reporter.record(
                        name,
                        CheckStatus::Ok,
                        "not applicable: no eBGP neighbor or route-server client is configured \
                         or connected",
                    )?;
                }
            } else {
                let posture = rpc_with_timeout(
                    "GetValidationPolicyPosture",
                    read_budget,
                    policy.get_validation_policy_posture(GetValidationPolicyPostureRequest {}),
                )
                .await
                .map(tonic::Response::into_inner);
                for check in validation_policy_posture_checks(posture) {
                    reporter.record(check.name, check.status, check.detail)?;
                }
            }
            let dynamic_neighbor_snapshot = match async {
                let mut ranges = Vec::new();
                let mut seen_tokens = std::collections::HashSet::new();
                let mut page_token = String::new();
                loop {
                    let page = rpc_with_timeout(
                        "ListDynamicNeighbors",
                        read_budget,
                        neighbor.list_dynamic_neighbors(ListDynamicNeighborsRequest {
                            page_size: crate::commands::rib::ROUTE_PAGE_SIZE,
                            page_token,
                        }),
                    )
                    .await?
                    .into_inner();
                    if !page.next_page_token.is_empty()
                        && !seen_tokens.insert(page.next_page_token.clone())
                    {
                        return Err(tonic::Status::internal(
                            "daemon repeated a ListDynamicNeighbors page cursor",
                        ));
                    }
                    ranges.extend(page.ranges);
                    if page.next_page_token.is_empty() {
                        break;
                    }
                    page_token = page.next_page_token;
                }
                Ok::<_, tonic::Status>(ranges)
            }
            .await
            {
                Ok(ranges) => {
                    let snapshots: Vec<DynamicNeighborSnapshot> =
                        ranges.iter().map(DynamicNeighborSnapshot::from).collect();
                    bundle.add_json("peers/dynamic-neighbors.json", &snapshots)?;
                    sections.insert("dynamic_neighbors", "collected".to_string());
                    Some(snapshots)
                }
                Err(e) => {
                    let check = collection_check(
                        "dynamic_neighbors",
                        "ListDynamicNeighbors",
                        false,
                        "dynamic-neighbor ranges (peers/dynamic-neighbors.json)",
                        &e,
                    );
                    reporter.record(check.name, check.status, check.detail)?;
                    sections.insert(
                        "dynamic_neighbors",
                        format!(
                            "unavailable: ListDynamicNeighbors RPC failed: {}",
                            redact_status(&e)
                        ),
                    );
                    None
                }
            };
            let (session_events, session_evictions, timed_from) = match rpc_with_timeout(
                "ListSessionEvents",
                read_budget,
                events.list_session_events(ListSessionEventsRequest {
                    neighbor_address: String::new(),
                    event_types: Vec::new(),
                    limit: EVENT_HISTORY_LIMIT,
                }),
            )
            .await
            {
                Ok(resp) => {
                    let history = resp.into_inner();
                    // The peer manager stamps one ordered ring for all peers. A
                    // backward step makes ages ambiguous throughout this window.
                    // Otherwise only the prefix predating startup is impossible.
                    // Keep the whole ring for admin intent and the bundle.
                    let timed_from = if history.events.is_sorted_by_key(|e| e.timestamp_unix_ms) {
                        history
                            .events
                            .partition_point(|e| e.timestamp_unix_ms < earliest_start_ms)
                    } else {
                        history.events.len()
                    };
                    // Scoped as `rbgp events` prints them, so a link-local
                    // neighbor's events match its scoped identity.
                    (
                        history
                            .events
                            .into_iter()
                            .map(|mut e| {
                                super::watch::scope_bgp_event(&mut e);
                                bgp_event_json_value(&e).map(redact_event)
                            })
                            .collect::<Result<Vec<_>, _>>()?,
                        Some(history.evicted_total),
                        timed_from,
                    )
                }
                Err(e) => {
                    let check = collection_check(
                        "session_events",
                        "ListSessionEvents",
                        false,
                        "session-event history (peers/events.json); how long a peer has been \
                         down and whether it flapped recently are unknown",
                        &e,
                    );
                    reporter.record(check.name, check.status, check.detail)?;
                    sections.insert(
                        "session_events",
                        format!(
                            "partial: ListSessionEvents RPC failed: {}",
                            redact_status(&e)
                        ),
                    );
                    (Vec::new(), None, 0)
                }
            };
            // Earlier RPCs can take minutes. Date the history at its read,
            // before any further collection delays can age a recent loss.
            let now = now_unix_seconds();
            let evicted = session_evictions.is_some_and(|count| count > 0);
            sections.entry("session_events").or_insert_with(|| {
                if evicted {
                    "collected (retry transitions may have been evicted)".to_string()
                } else {
                    "collected".to_string()
                }
            });
            let policy_events = match rpc_with_timeout(
                "ListPolicyEvents",
                read_budget,
                events.list_policy_events(ListPolicyEventsRequest {
                    neighbor_address: String::new(),
                    event_types: Vec::new(),
                    limit: EVENT_HISTORY_LIMIT,
                }),
            )
            .await
            {
                Ok(resp) => resp
                    .into_inner()
                    .events
                    .into_iter()
                    .map(|mut event| {
                        super::watch::scope_bgp_event(&mut event);
                        bgp_event_json_value(&event).map(redact_event)
                    })
                    .collect::<Result<Vec<_>, _>>()?,
                Err(e) => {
                    let check = collection_check(
                        "policy_events",
                        "ListPolicyEvents",
                        false,
                        "policy-event history (peers/events.json)",
                        &e,
                    );
                    reporter.record(check.name, check.status, check.detail)?;
                    sections.insert(
                        "policy_events",
                        format!(
                            "partial: ListPolicyEvents RPC failed: {}",
                            redact_status(&e)
                        ),
                    );
                    Vec::new()
                }
            };
            sections
                .entry("policy_events")
                .or_insert_with(|| "collected".to_string());
            match neighbor_snapshot {
                Ok((neighbors, page_rib_status)) => {
                    let partial_status =
                        rib_status_incomplete(page_rib_status).then_some(page_rib_status);
                    if let Some(status) = partial_status {
                        reporter.record(
                            "collect.neighbors",
                            CheckStatus::Fail,
                            format!(
                                "ListNeighbors returned a partial result (RIB summary {status}); missing evidence: retention-only neighbors and RIB-derived peer state"
                            ),
                        )?;
                        sections.insert(
                            "peers",
                            if bfd_collected {
                                format!(
                                    "partial: RIB summary {status}; retention-only neighbors may be missing"
                                )
                            } else {
                                format!(
                                    "partial: BFD RPC failed; RIB summary {status}; retention-only neighbors may be missing"
                                )
                            },
                        );
                    }
                    if partial_status.is_none() {
                        if let Some(waiters) = evidence::waiters(&neighbors) {
                            bundle.add_json("peers/selection-deferral.json", &waiters)?;
                        }
                        if let Some(check) =
                            reflector_check(effective_config.as_ref(), &neighbors, local_asn)
                        {
                            reporter.record(check.name, check.status, check.detail)?;
                        }
                        for check in flowspec::checks(
                            &connection,
                            &neighbors,
                            metrics_text.as_deref(),
                            read_budget,
                        )
                        .await
                        {
                            reporter.record(check.name, check.status, check.detail)?;
                        }
                    }
                    let admin_enabled = metrics_text.as_deref().and_then(admin_enabled_inventory);
                    let registration_wait = registration_wait_evidence(metrics_text.as_deref());
                    let gtsm = admin_enabled
                        .as_ref()
                        .and(effective_config.as_ref())
                        .map(gtsm_inventory);
                    let md5_peers = effective_config.as_ref().map(md5_configured_peers);
                    let timed_events = &session_events[timed_from..];
                    let transitions = last_transition_by_peer(timed_events, evicted);
                    let crash_holds = crash_holds_by_peer(timed_events);
                    let max_prefix_holds = max_prefix_holds_by_peer(timed_events);
                    let losses = last_loss_by_peer(timed_events);
                    let admin_states = latest_admin_state_by_peer(&session_events);
                    let mut records = Vec::with_capacity(neighbors.len());
                    let unnumbered = UnnumberedEvidence::new(
                        effective_config.as_ref(),
                        daemon_started_unix.filter(|_| timed_from == 0),
                        metrics_text.as_deref(),
                    );
                    let mut interface_only = false;
                    for n in &neighbors {
                        let cfg = n.config.as_ref();
                        let rib_status = n.rib_status_label();
                        let rib_partial = rib_status_incomplete(rib_status);
                        // An interface-only neighbor (ADR-0142) has no
                        // address of its own: its session is its learned
                        // endpoint, and an unbound one has none to check.
                        let discovery = output::discovery_state_label(n);
                        let identity = cfg.map_or_else(String::new, |config| {
                            neighbor_identity(config, &n.learned_peer_address)
                        });
                        if let (Some(discovery), Some(config)) = (discovery, cfg) {
                            interface_only = true;
                            for check in interface_only_checks(
                                &config.interface,
                                discovery,
                                &n.last_error,
                                output::admin_state_label(n),
                                n.max_prefix_restart_remaining_millis,
                                last_event_on_interface(timed_events, &config.interface),
                                &unnumbered,
                                now,
                            ) {
                                reporter.record(check.name, check.status, check.detail)?;
                            }
                        }
                        // A down dynamic neighbor whose routes are still
                        // retained has no session or configuration to check:
                        // only its retention is diagnosed, but it stays in
                        // the roster and the support bundle.
                        let retention_only = n.retention_only == Some(true);
                        if !retention_only {
                            let policy_check = rfc8212_policy_check(
                                &identity,
                                n.rfc8212_import_policy,
                                n.rfc8212_export_policy,
                            );
                            reporter.record(
                                policy_check.name,
                                policy_check.status,
                                policy_check.detail,
                            )?;
                            for check in outbound_prefix_limit_checks(
                                &identity,
                                if rib_partial {
                                    &[][..]
                                } else {
                                    &n.outbound_prefix_limits
                                },
                            )
                            .into_iter()
                            .chain(inbound_prefix_limit_checks(
                                &identity,
                                &n.inbound_prefix_limits,
                            ))
                            .chain(ipv6_export_check(&identity, n))
                            .chain(inbound_prefix_bound_check(&identity, n, local_asn))
                            .chain(evpn_inbound_prefix_bound_check(
                                &identity,
                                n,
                                local_asn,
                                effective_config.as_ref(),
                            ))
                            .chain(if rib_partial {
                                None
                            } else {
                                outbound_resync_check(&identity, n)
                            })
                            .chain(bmp_identity_exclusion_check(
                                match (discovery, cfg) {
                                    (Some(_), Some(config)) => {
                                        format!("interface_only.{}.bmp", config.interface)
                                    }
                                    _ => format!("peer.{identity}.bmp"),
                                },
                                &identity,
                                n,
                            )) {
                                reporter.record(check.name, check.status, check.detail)?;
                            }
                        }
                        if !rib_partial {
                            for check in llgr_retention_checks(&identity, &n.gr_retention) {
                                reporter.record(check.name, check.status, check.detail)?;
                            }
                        }
                        let sent_count = n.observed_prefixes_sent();
                        records.push(NeighborDoctorRecord {
                            support: JsonNeighbor {
                                vrf: cfg.and_then(|c| c.vrf.clone()),
                                address: cfg.map(|c| c.address.clone()).unwrap_or_default(),
                                interface: cfg.map(|c| c.interface.clone()).unwrap_or_default(),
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
                                state: output::format_state_with_stale(n.state, n.stale)
                                    .to_string(),
                                admin_state: output::admin_state_label(n),
                                stale: n.stale,
                                slow_peer: n.slow_peer,
                                uptime_seconds: n.uptime_seconds,
                                prefixes_received: n.prefixes_received,
                                prefixes_sent: sent_count,
                                prefixes_sent_pending: sent_count.is_some()
                                    && n.prefixes_sent_pending == Some(true),
                                rib_status,
                                messages_received: n.messages_received,
                                messages_sent: n.messages_sent,
                                flap_count: n.flap_count,
                                last_error: redact_text(&n.last_error),
                                last_error_unix_ms: (n.last_error_unix_ms != 0)
                                    .then_some(n.last_error_unix_ms),
                                is_dynamic: n.is_dynamic,
                                retention_only: n.retention_only,
                                accepted_dynamic_range: output::json_accepted_dynamic_range(
                                    n.accepted_dynamic_range.as_ref(),
                                ),
                                route_reflector_client: n.route_reflector_client,
                                description: redact_text(
                                    &cfg.map(|c| c.description.clone()).unwrap_or_default(),
                                ),
                                gr_retention: if rib_partial {
                                    Vec::new()
                                } else {
                                    super::neighbor::json_gr_retention(&n.gr_retention)
                                },
                                gr_retention_available: if rib_partial {
                                    Some(false)
                                } else {
                                    n.gr_retention_available
                                },
                            },
                            identity,
                            update_group: n.update_group.clone(),
                            max_prefix_restart_remaining_millis: n
                                .max_prefix_restart_remaining_millis,
                            rib_partial,
                        });
                    }
                    if let Some(detail) = super::prefix_limits::high_limit_detail(&neighbors) {
                        reporter.record("peers.high_prefix_limits", CheckStatus::Warn, detail)?;
                    }
                    if interface_only && let Some(check) = ra_socket_check(&unnumbered) {
                        reporter.record(check.name, check.status, check.detail)?;
                    }
                    if records.is_empty() {
                        if let Some(status) = partial_status {
                            reporter.record(
                                "peers.configured",
                                CheckStatus::Warn,
                                format!(
                                    "neighbor inventory partial (RIB summary {status}); retention-only neighbors may be missing"
                                ),
                            )?;
                        } else {
                            match dynamic_neighbor_snapshot.as_ref() {
                                Some(ranges) if ranges.is_empty() => reporter.record(
                                    "peers.configured",
                                    CheckStatus::Warn,
                                    "no active neighbor sessions and no dynamic-neighbor ranges configured",
                                )?,
                                Some(ranges) => reporter.record(
                                    "peers.configured",
                                    CheckStatus::Ok,
                                    format!(
                                        "no active neighbor sessions; {} dynamic-neighbor range{} configured for future acceptance; dynamic ranges only listen, so check that the remote peer initiates TCP rather than waiting in passive mode",
                                        ranges.len(),
                                        if ranges.len() == 1 { "" } else { "s" }
                                    ),
                                )?,
                                None => reporter.record(
                                    "peers.configured",
                                    CheckStatus::Warn,
                                    "no active neighbor sessions; dynamic-neighbor range inventory unavailable",
                                )?,
                            }
                        }
                    }
                    // An unbound interface-only neighbor has no session to
                    // check (ADR-0142); it is listed for its discovery state.
                    for record in records.iter().filter(|record| {
                        record.support.retention_only != Some(true)
                            && record
                                .support
                                .discovery_state
                                .is_none_or(|discovery| discovery == "bound")
                    }) {
                        let session_evidence = if session_evictions.is_some() {
                            let peer = record.identity.as_str();
                            let since_unix = match record.support.admin_state {
                                Some("session_crash_latched") => {
                                    crash_holds.get(peer).and_then(|&(reason, time)| {
                                        (reason == record.support.last_error).then_some(time)
                                    })
                                }
                                Some("max_prefix_latched") => max_prefix_holds.get(peer).copied(),
                                _ => state_entry_time(transitions.get(peer), &record.support.state),
                            };
                            SessionHistoryEvidence::Retained {
                                since_unix,
                                last_loss_unix: losses.get(&record.identity).copied(),
                                latest_admin_state: admin_states.get(&record.identity).copied(),
                                clock_gap: timed_from != 0,
                            }
                        } else {
                            SessionHistoryEvidence::Unavailable
                        };
                        for check in peer_checks(
                            &record.identity,
                            &metric_peer_label(&record.identity, &record.support),
                            &record.support.state,
                            record.support.stale,
                            record.max_prefix_restart_remaining_millis,
                            record.support.slow_peer,
                            &record.update_group,
                            record.support.uptime_seconds,
                            record.support.flap_count,
                            session_evidence,
                            now,
                            &record.support.last_error,
                            record.support.admin_state,
                        )
                        .into_iter()
                        .chain(if record.rib_partial {
                            None
                        } else {
                            outbound_registration_check(
                                &record.identity,
                                &record.support.state,
                                record.support.stale,
                                &record.update_group,
                                record.support.uptime_seconds,
                                daemon_version.as_deref(),
                                registration_wait,
                            )
                        }) {
                            reporter.record(check.name, check.status, check.detail)?;
                        }
                        if let Some(check) = gtsm_advisory_check(
                            record,
                            session_evidence,
                            gtsm.as_ref(),
                            admin_enabled.as_ref(),
                        ) {
                            reporter.record(check.name, check.status, check.detail)?;
                        }
                        if let Some(check) = md5_connect_check(
                            &record.identity,
                            &record.support.state,
                            record.support.stale,
                            md5_peers
                                .as_ref()
                                .is_some_and(|peers| peers.contains(&record.identity)),
                        ) {
                            reporter.record(check.name, check.status, check.detail)?;
                        }
                    }
                    bundle.add_json(
                        "peers/neighbors.json",
                        &records
                            .iter()
                            .map(|record| &record.support)
                            .collect::<Vec<_>>(),
                    )?;
                    if bfd_collected && partial_status.is_none() {
                        sections.insert("peers", "collected".to_string());
                    }
                }
                Err(e) => {
                    let check = collection_check(
                        "neighbors",
                        "ListNeighbors",
                        true,
                        "neighbor sessions (peers/neighbors.json) and every per-peer check",
                        &e,
                    );
                    reporter.record(check.name, check.status, check.detail)?;
                    sections.insert(
                        "peers",
                        if bfd_collected {
                            format!(
                                "partial: BFD collected; neighbor RPC failed: {}",
                                redact_status(&e)
                            )
                        } else {
                            format!(
                                "unavailable: BFD and neighbor RPCs failed: {}",
                                redact_status(&e)
                            )
                        },
                    );
                }
            }
            // Event history was collected independently of the neighbor snapshot.
            // Keep it even when that snapshot failed or timed out.
            bundle.add_json(
                "peers/events.json",
                &EventsSnapshot {
                    session: session_events,
                    policy: policy_events,
                },
            )?;
            sections
                .entry("system")
                .or_insert_with(|| "collected".to_string());
        }
        Err(e) => {
            reporter.record(
                "daemon.reachable",
                CheckStatus::Fail,
                format!("daemon unreachable: {e}"),
            )?;
            sections.insert("config", "unavailable: daemon unreachable".to_string());
            sections.insert("peers", "unavailable: daemon unreachable".to_string());
            sections.insert(
                "dynamic_neighbors",
                "unavailable: daemon unreachable".to_string(),
            );
            sections.insert(
                "system",
                "partial: daemon unreachable (host facts only)".to_string(),
            );
        }
    }

    // ---- system/environment.json (always available) ------------------
    bundle.add_json(
        "system/environment.json",
        &EnvironmentSnapshot {
            os: std::env::consts::OS,
            arch: std::env::consts::ARCH,
            kernel_release: fs::read_to_string("/proc/sys/kernel/osrelease")
                .map(|s| s.trim_end().to_string())
                .unwrap_or_default(),
            current_dir: std::env::current_dir()
                .map(|d| d.display().to_string())
                .unwrap_or_default(),
            daemon_address: opts.daemon_address,
            token_file_configured: opts.token_file_configured,
        },
    )?;

    // ---- run context (informs remediation advice) ---------------------
    let run_context = detect_run_context();
    reporter.record(
        "host.run_context",
        CheckStatus::Ok,
        format!("run context: {run_context}"),
    )?;

    if let Some(snapshot) = local_connection.as_ref().and_then(evidence::local_snapshot) {
        bundle.add_json("system/local.json", &snapshot)?;
    }

    // ---- daemon rlimits (local processes only) ------------------------
    if let Some((pid, limits)) = local_daemon_limits(local_connection.as_ref()) {
        match parse_max_open_files(&limits) {
            Some((soft, hard)) => {
                let check = nofile_check(pid, soft, hard, run_context);
                reporter.record(check.name, check.status, check.detail)?;
            }
            None => reporter.record(
                format!("daemon.rlimit.nofile.{pid}"),
                CheckStatus::Warn,
                format!("daemon pid {pid}: could not parse Max open files from /proc limits"),
            )?,
        }
        bundle.add(
            &format!("system/daemon-limits-{pid}.txt"),
            limits.into_bytes(),
        );
        sections.insert("rlimits", "collected".to_string());
    } else {
        sections.insert(
            "rlimits",
            "unavailable: connected daemon has no verified local UDS process limits".to_string(),
        );
    }

    // ---- first-deploy probes (LAN-482) --------------------------------
    // Effective config is authoritative. Local fallback files are used only
    // for a verified UDS peer, or first-deploy input when that UDS is down.
    let local_config_source: Option<(String, String)> = if effective_toml.is_none() {
        let process = local_connection
            .as_ref()
            .and_then(Connection::local_process);
        local_config_path(local_connection.as_ref(), opts.daemon_address).and_then(|path| {
            let text = match process {
                Some(process) => {
                    let config = proc_cmdline_config_display_path(process)?;
                    let file = open_daemon_path(&process_directory(process.pid), &config).ok()?;
                    read_doctor_config(&descriptor_path(&file)).ok()?
                }
                None => read_doctor_config(&path).ok()?,
            };
            (local_connection
                .as_ref()
                .and_then(Connection::local_process)
                == process)
                .then(|| (text, path.display().to_string()))
        })
    } else {
        None
    };
    let config_source =
        deploy_config_source(effective_toml.as_deref(), local_config_source.as_ref());
    let local_document = local_config_source
        .as_ref()
        .map(|(text, _)| toml::from_str::<toml::Value>(text));
    let document = effective_config.as_ref().or_else(|| {
        local_document
            .as_ref()
            .and_then(|result| result.as_ref().ok())
    });
    match config_source {
        Some((_, source)) => {
            if let Some(document) = document {
                #[cfg(target_os = "linux")]
                let same_netns = host_ipv6_is_local(local_connection.as_ref(), opts.daemon_address);
                #[cfg(not(target_os = "linux"))]
                let same_netns = false;
                #[cfg(target_os = "linux")]
                for check in host_ipv6_checks(document, same_netns) {
                    reporter.record(check.name, check.status, check.detail)?;
                }
                if !daemon_reachable && let Some(port) = config_listen_port(document) {
                    let check = listener_bind_check(document, port);
                    reporter.record(check.name, check.status, check.detail)?;
                }
                if let Some(check) = mrt_retention_check(document) {
                    reporter.record(check.name, check.status, check.detail)?;
                }
                for check in reachability_checks(
                    daemon_reachable,
                    opts.daemon_address,
                    same_netns,
                    document,
                    &bound_listeners,
                )
                .await
                {
                    reporter.record(check.name, check.status, check.detail)?;
                }
                if state_dir.is_none() {
                    state_dir = config_state_dir(document);
                }
                // A daemon this host cannot read is reported with the crash
                // checks below.
                let mut state_disk_dir: Option<PathBuf> = None;
                if daemon_local
                    && let (daemon_identity, Ok(dir)) =
                        local_state_dir(local_connection.as_ref(), state_dir.as_deref())
                {
                    let state_checks = state_dir_checks(&dir, daemon_identity);
                    if collect_rpcs
                        && let (Some(connection), Some(identity)) =
                            (local_connection.as_ref(), daemon_identity)
                        && state_checks.iter().any(|check| {
                            check.name == "state_dir.writable" && check.status == CheckStatus::Ok
                        })
                    {
                        for check in
                            history::checks(connection, &dir, identity.uid, read_budget).await
                        {
                            reporter.record(check.name, check.status, check.detail)?;
                        }
                    }
                    for check in state_checks {
                        if check.name == "state_dir.disk" {
                            state_disk_dir = Some(dir.clone());
                        }
                        reporter.record(check.name, check.status, check.detail)?;
                    }
                }
                let config_for_disk = local_connection
                    .as_ref()
                    .and_then(Connection::local_process)
                    .and_then(|process| {
                        Some((
                            process_directory(process.pid),
                            proc_cmdline_config_display_path(process)?,
                        ))
                    })
                    .or_else(|| {
                        local_config_source
                            .as_ref()
                            .map(|(_, source)| (PathBuf::from("/proc/self"), PathBuf::from(source)))
                    });
                if let Some(connection) = local_connection.as_ref()
                    && let Some(process) = connection.local_process()
                    && let Some(config_file) = proc_cmdline_config_display_path(process)
                    && let Some(check) = local_config_dir_write_check(process, &config_file)
                    && connection.local_process() == Some(process)
                {
                    reporter.record(check.name, check.status, check.detail)?;
                }
                if let Some(connection) = local_connection.as_ref()
                    && let Some(process) = connection.local_process()
                    && let Some(metrics) = metrics_text.as_deref()
                    && let Some(effective) = effective_config.as_ref()
                {
                    let checks =
                        inputs::checks(&process_directory(process.pid), effective, metrics);
                    if connection.local_process() == Some(process) {
                        for check in checks {
                            reporter.record(check.name, check.status, check.detail)?;
                        }
                    }
                }
                if let Some((proc_dir, config_file)) = config_for_disk {
                    for check in
                        config_dir_disk_checks(&proc_dir, &config_file, state_disk_dir.as_deref())
                    {
                        reporter.record(check.name, check.status, check.detail)?;
                    }
                }
                if opts.daemon_address.starts_with("unix://") {
                    let process = local_connection
                        .as_ref()
                        .and_then(Connection::local_process);
                    for check in credential_file_checks(document, process) {
                        reporter.record(check.name, check.status, check.detail)?;
                    }
                }
                sections.insert("probes", format!("collected (targets from {source})"));
            } else {
                if local_document.is_some() {
                    reporter.record(
                        "deploy.config_parse",
                        CheckStatus::Fail,
                        "invalid local config TOML; source text omitted".to_string(),
                    )?;
                }
                sections.insert("probes", "skipped: invalid config document".to_string());
            }
        }
        None => {
            reporter.record(
                "deploy.config_source",
                CheckStatus::Warn,
                format!(
                    "first-deploy probes skipped: daemon config unavailable and \
                     {DEFAULT_CONFIG_PATH} is not readable"
                ),
            )?;
            sections.insert("probes", "skipped: no config source".to_string());
        }
    }

    // ---- pre-upgrade diagnostics (opt-in, read-only) --------------------
    let upgrade_checks = opts.pre_upgrade.map(|candidate| {
        let unreachable = "daemon unreachable";
        let evidence = PreUpgradeEvidence {
            transaction: transaction_status.as_ref(),
            effective_config: effective_config
                .as_ref()
                .ok_or(effective_config_error.as_deref().unwrap_or(unreachable)),
            metrics: metrics_text
                .as_deref()
                .ok_or(metrics_error.as_deref().unwrap_or(unreachable)),
        };
        pre_upgrade_checks(candidate, &evidence)
    });

    // Checks and probes above only borrow the potentially large document;
    // transfer its allocation directly into the bundle after the last read.
    if let Some(toml_text) = effective_toml.take() {
        bundle.add("config/effective.toml", toml_text.into_bytes());
    }

    // ---- config freshness (local daemon processes only) ---------------
    let freshness_state_dir = PathBuf::from(state_dir.as_deref().unwrap_or(DEFAULT_STATE_DIR));
    if let Some(connection) = local_connection.as_ref()
        && let Some(process) = connection.local_process()
        && let Some(config) = proc_cmdline_config_display_path(process)
        && let proc_dir = process_directory(process.pid)
        && let Ok(file) = open_daemon_path(&proc_dir, &config)
        && let (Some(mtime), Some(reference)) = (
            mtime_since_epoch(&descriptor_path(&file)),
            config_freshness_reference(&proc_dir, &freshness_state_dir, process.pid),
        )
        && connection.local_process() == Some(process)
    {
        let check = config_freshness_check(
            process.pid,
            &process_config_path(process.pid, &config)
                .display()
                .to_string(),
            mtime,
            reference,
        );
        reporter.record(check.name, check.status, check.detail)?;
    }

    // ---- crashes/ ------------------------------------------------------
    // The state dir lives on the daemon host; a remote daemon's crash reports
    // and state-dir health cannot be read from this one.
    let local_dir =
        daemon_local.then(|| local_state_dir(local_connection.as_ref(), state_dir.as_deref()).1);
    let crash_dir = match &local_dir {
        Some(Ok(dir)) => dir.clone(),
        _ => PathBuf::from(state_dir.as_deref().unwrap_or(DEFAULT_STATE_DIR)),
    }
    .join("crash");
    if let Some(Err(reason)) = &local_dir {
        reporter.line(&format!("skip  state-dir and crash checks: {reason}"));
        sections.insert("crashes", format!("skipped: {reason}"));
    } else if !daemon_local {
        reporter.line(
            "skip  state-dir and crash checks: the daemon is remote; run doctor on the daemon host",
        );
        sections.insert(
            "crashes",
            "skipped: remote daemon; run doctor on the daemon host for state-dir and crash \
             checks"
                .to_string(),
        );
    } else {
        let (status, detail) = sweep_crash_reports(&crash_dir, &mut bundle);
        #[cfg(test)]
        let _ = INVENTORY_CLOCK.try_with(|clock| clock.set(clock.get() + 1));
        let section = match status {
            CheckStatus::Ok => "collected",
            CheckStatus::Warn => "unavailable",
            CheckStatus::Fail => "detected",
        };
        sections.insert("crashes", format!("{section}: {detail}"));
        reporter.record("crashes.recent", status, detail)?;
    }

    // ---- logs/ -----------------------------------------------------------
    match opts.log_file {
        Some(log_file) => match tail_file(log_file, LOG_TAIL_LINES, LOG_TAIL_MAX_BYTES) {
            Ok((contents, short)) => {
                let lines = contents.lines().count();
                bundle.add("logs/tail-1000.jsonl", redact_text(&contents).into_bytes());
                sections.insert(
                    "logs",
                    if short {
                        format!(
                            "collected ({lines} lines of {}; a {LOG_TAIL_LINES}-line tail \
                             needs more than {} MiB)",
                            log_file.display(),
                            LOG_TAIL_MAX_BYTES / (1024 * 1024)
                        )
                    } else {
                        format!(
                            "collected (last {LOG_TAIL_LINES} lines of {})",
                            log_file.display()
                        )
                    },
                );
            }
            Err(e) => {
                sections.insert(
                    "logs",
                    format!("unavailable: cannot read {}: {e}", log_file.display()),
                );
            }
        },
        None => {
            sections.insert(
                "logs",
                "unavailable: daemon logs to stdout/journald; pass --log-file if stdout \
                 is redirected to a file"
                    .to_string(),
            );
        }
    }

    // Local checks, including the crash inventory, also contribute to the verdict.
    let mut pre_upgrade_observed_at = None;
    if let Some(checks) = upgrade_checks {
        let observed_at = now_unix_seconds();
        let window = format!("samples from unix {started_at} through unix {observed_at}");
        for check in checks {
            reporter.record(
                check.name,
                check.status,
                format!("{}; {window}", check.detail),
            )?;
        }
        sections.insert(
            "pre_upgrade",
            format!("collected ({window}; {PRE_UPGRADE_NOT_A_FENCE})"),
        );
        pre_upgrade_observed_at = Some(observed_at);
    }

    // ---- manifest.json + tarball ------------------------------------
    let mut files: Vec<String> = bundle.files.iter().map(|(p, _)| p.clone()).collect();
    files.push("manifest.json".to_string());
    files.sort();
    let sections_summary = sections.clone();
    bundle.add_json(
        "manifest.json",
        &ManifestV2 {
            format: 2,
            generated_at_unix_seconds: started_at,
            cli_version: env!("CARGO_PKG_VERSION"),
            daemon_version,
            daemon_address: opts.daemon_address,
            token_file_configured: opts.token_file_configured,
            redaction: "config is the daemon's secret-redacted effective dump; metrics, \
                        event free text, descriptions, crash reports, and log lines are \
                        scrubbed client-side for password/secret/token/bearer material",
            sections,
            files,
            checks: &reporter.checks,
            note: "No daemon config file or bearer token material is copied. Route \
                   contents are not collected; when route-level divergence against an \
                   incumbent is suspected, run `rbgp diff advertised` separately and \
                   attach its report if appropriate. Review before sharing: policy names, \
                   communities, configured prefixes, peer identities and free text may be sensitive.",
        },
    )?;
    let bundle_path = bundle.save(
        opts.output,
        Path::new("."),
        Path::new(state_dir.as_deref().unwrap_or(DEFAULT_STATE_DIR)),
        &std::env::temp_dir(),
        started_at,
    )?;

    let failed = reporter.any_fail();
    let pre_upgrade =
        opts.pre_upgrade
            .zip(pre_upgrade_observed_at)
            .map(|(candidate, observed_at)| PreUpgradeSummary {
                candidate_config: candidate.display().to_string(),
                observation_started_at_unix_seconds: started_at,
                observed_at_unix_seconds: observed_at,
                ok: !failed,
            });
    let written = format!("Support bundle written: {}", bundle_path.display());
    let printed = if let Some(error) = reporter.lost_output {
        Err(error)
    } else if opts.json {
        json_report(
            &bundle_path,
            failed,
            &reporter.checks,
            &sections_summary,
            pre_upgrade.as_ref(),
        )
        .and_then(|report| output::print_json_line(&report))
    } else {
        outln!("{written}").and_then(|()| {
            pre_upgrade
                .as_ref()
                .map_or(Ok(()), |summary| outln!("{}", summary.human_text()))
        })
    };
    if printed.is_err() {
        rustbgpctl::report_err!("{written}");
    }
    printed?;
    Ok(if failed { 2 } else { 0 })
}

#[cfg(test)]
mod tests {
    use std::io::Read;
    use std::sync::atomic::Ordering;

    use super::*;
    use crate::connection::connect;
    use crate::test_support::spawn_mock_server;
    use tonic::Code;

    /// A temporary directory with mode 0700 whatever the umask, so one used as
    /// a runtime state dir meets the daemon's rule for `state_dir.writable`.
    fn private_tempdir() -> tempfile::TempDir {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn test_identity(uid: u32) -> DaemonIdentity {
        DaemonIdentity {
            uid,
            gid: nix::unistd::getegid().as_raw(),
        }
    }

    #[test]
    fn last_sighup_reload_warns_on_failed_outcomes() {
        for (outcome, reason_code) in [
            ("rejected_no_effect", "unsupported_compound"),
            ("known_partial", "step_rejected"),
            ("task_failed", "task_failed"),
        ] {
            let check = last_sighup_reload_check(&GetLastSighupReloadResponse {
                record: Some(crate::proto::SighupReloadRecord {
                    outcome: outcome.to_string(),
                    reason_code: reason_code.to_string(),
                    failure_bucket: "reload.preflight".to_string(),
                    failure_target: "[[dynamic_neighbors]]".to_string(),
                    ..Default::default()
                }),
                convergence: None,
            });
            assert_eq!(check.status, CheckStatus::Warn);
            assert!(check.detail.contains(reason_code));
            assert!(check.detail.contains("rbgp config last-reload"));
        }
        let complete = last_sighup_reload_check(&GetLastSighupReloadResponse {
            record: Some(crate::proto::SighupReloadRecord {
                outcome: "complete".to_string(),
                ..Default::default()
            }),
            convergence: None,
        });
        assert_eq!(complete.status, CheckStatus::Ok);
    }

    /// A completed reload whose export view is still not on the wire for some
    /// peer past the dirty-resync threshold warns; a fresh or finished
    /// convergence does not.
    #[test]
    fn last_sighup_reload_warns_on_stalled_convergence() {
        let check = |state: &str, pending_peers, oldest_pending_seconds| {
            last_sighup_reload_check(&GetLastSighupReloadResponse {
                record: Some(crate::proto::SighupReloadRecord {
                    outcome: "complete".to_string(),
                    ..Default::default()
                }),
                convergence: Some(crate::proto::SighupReloadConvergence {
                    state: state.to_string(),
                    pending_peers,
                    oldest_pending_seconds,
                }),
            })
        };
        let stalled = check("converging", 3, OUTBOUND_RESYNC_WARN_SECS);
        assert_eq!(stalled.status, CheckStatus::Warn);
        assert!(
            stalled
                .detail
                .contains("3 peer(s) have a RIB outbound resync pending")
        );
        assert!(stalled.detail.contains("bgp_rib_outbound_dirty_peers"));
        let fresh = check("converging", 3, OUTBOUND_RESYNC_WARN_SECS - 1);
        assert_eq!(fresh.status, CheckStatus::Ok);
        assert!(fresh.detail.contains("complete, converging"));
        for state in ["converged", "applied"] {
            let settled = check(state, 0, 0);
            assert_eq!(settled.status, CheckStatus::Ok);
            assert!(settled.detail.contains(state));
        }
    }
    fn gtsm_record(address: &str, interface: &str) -> NeighborDoctorRecord {
        NeighborDoctorRecord {
            support: JsonNeighbor {
                vrf: None,
                address: address.to_string(),
                interface: interface.to_string(),
                local_address: None,
                local_asn: None,
                local_asn_mode: None,
                remote_asn: 65001,
                remote_asn_mode: "numeric",
                learned_peer_address: String::new(),
                discovery_state: None,
                state: "Active".to_string(),
                admin_state: None,
                stale: false,
                slow_peer: false,
                uptime_seconds: 0,
                prefixes_received: 0,
                prefixes_sent: Some(0),
                prefixes_sent_pending: false,
                rib_status: "available",
                messages_received: 0,
                messages_sent: 0,
                flap_count: 0,
                last_error: String::new(),
                last_error_unix_ms: None,
                is_dynamic: false,
                retention_only: None,
                accepted_dynamic_range: None,
                route_reflector_client: false,
                description: String::new(),
                gr_retention: Vec::new(),
                gr_retention_available: None,
            },
            identity: peer_identity(address, interface),
            update_group: String::new(),
            max_prefix_restart_remaining_millis: None,
            rib_partial: false,
        }
    }

    fn gtsm_config() -> &'static str {
        r#"
[peer_groups.dynamic]
ttl_security = true
ttl_security_hops = 9

[[neighbors]]
address = "192.0.2.1"
ttl_security = true

[[neighbors]]
address = "fe80::1"
interface = "eth0"
ttl_security = true
ttl_security_hops = 3
"#
    }

    fn admin_metric(peer: &str, interface: &str, value: u8) -> String {
        format!("bgp_peer_admin_enabled{{interface=\"{interface}\",peer=\"{peer}\"}} {value}")
    }

    fn gtsm_check(
        record: &NeighborDoctorRecord,
        history: SessionHistoryEvidence,
        config: Option<&str>,
        metrics: Option<&str>,
    ) -> Option<Check> {
        let inventory = config
            .and_then(|text| toml::from_str(text).ok())
            .as_ref()
            .map(gtsm_inventory);
        let admin_enabled = metrics.and_then(admin_enabled_inventory);
        gtsm_advisory_check(record, history, inventory.as_ref(), admin_enabled.as_ref())
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn host_ipv6_doctor_scopes_findings_and_never_probes_a_remote_host() {
        let config: toml::Value = toml::from_str(
            r#"
[[neighbors]]
interface = "swp1"
[[neighbors]]
interface = "swp2"
address = "fe80::1"
[[neighbors]]
interface = "swp3"
address = "192.0.2.1"
[[neighbors]]
interface = "swp4"
address = "2001:db8::1"
[[neighbors]]
address = "192.0.2.1"
"#,
        )
        .unwrap();
        let checks = host_ipv6_checks(
            &config,
            host_ipv6_is_local(None, "unix:///run/rustbgpd.sock"),
        );
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].name, "interface.swp1.ipv6_state_unavailable");
        assert_eq!(checks[1].name, "interface.swp2.ipv6_state_unavailable");
        assert!(
            checks
                .iter()
                .all(|check| !check.name.starts_with("interface.swp3.")
                    && !check.name.starts_with("interface.swp4.")),
            "non-link-local global addresses must not add IPv6 checks: {checks:?}"
        );
        assert!(
            checks.iter().all(|check| check.status == CheckStatus::Warn
                && check.detail.contains("network namespace"))
        );
        assert!(!host_ipv6_is_local(None, "http://127.0.0.1:50051"));
        assert!(!host_ipv6_is_local(None, "unix:///run/rustbgpd.sock"));
    }

    #[test]
    fn gtsm_advisory_static_and_dynamic_identity_and_detail_are_exact() {
        let static_record = gtsm_record("fe80::1", "eth0");
        let metric = admin_metric("fe80::1%eth0", "eth0", 1);
        let check = gtsm_check(
            &static_record,
            SessionHistoryEvidence::Unavailable,
            Some(gtsm_config()),
            Some(&metric),
        )
        .unwrap();
        assert_eq!(check.name, "peer.fe80::1%eth0.ttl_security");
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(
            check.detail,
            "peer fe80::1%eth0 has ttl_security enabled (ttl_security_hops=3) and has not established during the current session-task lifetime; GTSM drops occur in the kernel before BGP and produce no NOTIFICATION. Confirm the peer transmits TTL/Hop Limit 255 and that ttl_security_hops covers the actual path; this is an advisory, not a diagnosis."
        );

        let mut dynamic = gtsm_record("198.51.100.8", "");
        dynamic.support.is_dynamic = true;
        dynamic.support.accepted_dynamic_range = Some(output::JsonAcceptedDynamicRange {
            prefix: "198.51.100.0/24".to_string(),
            peer_group: "dynamic".to_string(),
        });
        let metric = admin_metric("198.51.100.8", "", 1);
        let check = gtsm_check(
            &dynamic,
            SessionHistoryEvidence::Unavailable,
            Some(gtsm_config()),
            Some(&metric),
        )
        .unwrap();
        assert!(check.detail.contains("ttl_security_hops=9"));
    }

    #[test]
    fn gtsm_advisory_keeps_scoped_metric_safeguards() {
        let record = gtsm_record("fe80::1", "eth0");
        let enabled = admin_metric("fe80::1%eth0", "eth0", 1);
        for metric in [
            admin_metric("fe80::1%eth0", "eth0", 0),
            admin_metric("fe80::1%eth0", "", 1),
            admin_metric("fe80::1%eth0", "eth1", 1),
            format!("{enabled}\n{enabled}"),
        ] {
            assert!(
                gtsm_check(
                    &record,
                    SessionHistoryEvidence::Unavailable,
                    Some(gtsm_config()),
                    Some(&metric),
                )
                .is_none(),
                "metric evidence must suppress: {metric}"
            );
        }
        let mut established = record;
        established.support.state = "Established".into();
        assert!(
            gtsm_check(
                &established,
                SessionHistoryEvidence::Unavailable,
                Some(gtsm_config()),
                Some(&enabled),
            )
            .is_none()
        );
    }

    #[test]
    fn gtsm_advisory_joins_bound_interface_only_config_and_metrics() {
        let mut record = gtsm_record("", "swp1");
        record.support.learned_peer_address = "fe80::1".into();
        record.support.discovery_state = Some("bound");
        record.identity = "fe80::1%swp1".into();
        let metric = admin_metric("interface:swp1", "swp1", 1);
        for (settings, hops) in [
            ("ttl_security = true\nttl_security_hops = 9", Some(9)),
            ("peer_group = \"fabric\"", Some(9)),
            ("peer_group = \"fabric\"\nttl_security_hops = 5", Some(5)),
            ("peer_group = \"fabric\"\nttl_security = false", None),
        ] {
            let config = format!(
                "[peer_groups.fabric]\nttl_security = true\nttl_security_hops = 9\n\
                 [[neighbors]]\ninterface = \"swp1\"\n{settings}\n"
            );
            let check = gtsm_check(
                &record,
                SessionHistoryEvidence::Unavailable,
                Some(&config),
                Some(&metric),
            );
            let Some(hops) = hops else {
                assert!(check.is_none(), "explicit disable overrides the group");
                continue;
            };
            let check = check.expect("bound interface-only neighbor has configured GTSM advice");
            assert_eq!(check.name, "peer.fe80::1%swp1.ttl_security");
            assert!(check.detail.contains(&format!("ttl_security_hops={hops}")));
            for bad_metric in [
                admin_metric("interface:swp1", "", 1),
                admin_metric("interface:swp1", "swp2", 1),
                admin_metric("interface:swp1", "swp1", 0),
                format!("{metric}\n{metric}"),
            ] {
                assert!(
                    gtsm_check(
                        &record,
                        SessionHistoryEvidence::Unavailable,
                        Some(&config),
                        Some(&bad_metric),
                    )
                    .is_none()
                );
            }
            let mut unbound = gtsm_record("", "swp1");
            unbound.support.discovery_state = Some("awaiting_discovery");
            unbound.identity = "swp1".into();
            assert!(
                gtsm_check(
                    &unbound,
                    SessionHistoryEvidence::Unavailable,
                    Some(&config),
                    Some(&metric),
                )
                .is_none()
            );
        }
    }

    /// The VRF's neighbor is judged by its own configuration.
    #[test]
    fn gtsm_advisory_tells_the_neighbors_of_vrfs_apart() {
        let config = "[[neighbors]]\naddress = \"192.0.2.1\"\nttl_security = true\n\
                      [[neighbors]]\naddress = \"192.0.2.1\"\nvrf = \"blue\"\n";
        let history =
            retained_session_evidence_with_admin(None, None, Some(RetainedAdminState::Enabled));
        let global = gtsm_record("192.0.2.1", "");
        let mut blue = gtsm_record("192.0.2.1", "");
        blue.support.vrf = Some("blue".into());
        blue.identity = "vrf=blue/192.0.2.1".into();
        let metrics = format!(
            "{}\n{}",
            admin_metric("192.0.2.1", "", 1),
            admin_metric("vrf=blue/192.0.2.1", "", 1)
        );
        let advised = |record: &NeighborDoctorRecord, config: &str| {
            gtsm_check(record, history, Some(config), Some(&metrics)).is_some()
        };
        assert!(advised(&global, config));
        assert!(!advised(&blue, config));
        let other = config.replace("ttl_security = true\n", "");
        let other = format!("{other}ttl_security = true\n");
        assert!(!advised(&global, &other));
        assert!(advised(&blue, &other));
    }

    #[test]
    fn gtsm_advisory_suppresses_ineligible_session_states() {
        let metric = admin_metric("192.0.2.1", "", 1);
        let inventory = gtsm_inventory(&toml::from_str(gtsm_config()).unwrap());
        let history =
            retained_session_evidence_with_admin(None, None, Some(RetainedAdminState::Enabled));
        let eligible = gtsm_record("192.0.2.1", "");
        let admin_enabled = admin_enabled_inventory(&metric).unwrap();
        assert!(
            gtsm_advisory_check(&eligible, history, Some(&inventory), Some(&admin_enabled))
                .is_some()
        );

        for variant in 0..5 {
            let mut record = gtsm_record("192.0.2.1", "");
            match variant {
                0 => record.support.state = "Established".to_string(),
                1 => record.support.stale = true,
                2 => record.support.flap_count = 1,
                3 => record.max_prefix_restart_remaining_millis = Some(0),
                4 => record.max_prefix_restart_remaining_millis = Some(10),
                _ => unreachable!(),
            }
            assert!(
                gtsm_advisory_check(&record, history, Some(&inventory), Some(&admin_enabled))
                    .is_none(),
                "variant {variant} must be absent"
            );
        }
        let disabled =
            retained_session_evidence_with_admin(None, None, Some(RetainedAdminState::Disabled));
        assert!(
            gtsm_advisory_check(&eligible, disabled, Some(&inventory), Some(&admin_enabled))
                .is_none()
        );
    }

    #[test]
    fn gtsm_advisory_trusts_reported_enabled_over_retained_disable() {
        let metric = admin_metric("192.0.2.1", "", 1);
        let inventory = gtsm_inventory(&toml::from_str(gtsm_config()).unwrap());
        let admin_enabled = admin_enabled_inventory(&metric).unwrap();
        let disabled =
            retained_session_evidence_with_admin(None, None, Some(RetainedAdminState::Disabled));
        let mut record = gtsm_record("192.0.2.1", "");
        record.support.admin_state = Some("enabled");
        let check = gtsm_advisory_check(&record, disabled, Some(&inventory), Some(&admin_enabled))
            .expect("reported enabled must not be masked by an old peer_disabled event");
        assert_eq!(check.name, "peer.192.0.2.1.ttl_security");

        let mut unspecified = gtsm_record("192.0.2.1", "");
        unspecified.support.admin_state = None;
        assert!(
            gtsm_advisory_check(
                &unspecified,
                disabled,
                Some(&inventory),
                Some(&admin_enabled),
            )
            .is_none()
        );
    }

    #[test]
    fn gtsm_advisory_requires_unique_authoritative_admin_metric() {
        let record = gtsm_record("192.0.2.1", "");
        let history = SessionHistoryEvidence::Unavailable;
        for metrics in [
            None,
            Some("unrelated 1"),
            Some("bgp_peer_admin_enabled{interface=\"\",peer=\"192.0.2.1\"} 0"),
            Some("bgp_peer_admin_enabled{interface=\"\",peer=\"192.0.2.1\"} nope"),
            Some("bgp_peer_admin_enabled{peer=\"192.0.2.1\"} 1"),
            Some("bgp_peer_admin_enabled{interface=\"\",peer=\"192.0.2.1\" 1"),
            Some("bgp_peer_admin_enabled{interface=\"eth0\",peer=\"192.0.2.1\"} 1"),
            Some(
                "bgp_peer_admin_enabled{interface=\"\",peer=\"192.0.2.1\"} 1\nbgp_peer_admin_enabled{interface=\"\",peer=\"192.0.2.1\"} 1",
            ),
        ] {
            assert!(
                gtsm_check(&record, history, Some(gtsm_config()), metrics).is_none(),
                "metric evidence must suppress: {metrics:?}"
            );
        }
        assert!(admin_enabled_inventory("unrelated 1").is_none());
    }

    #[test]
    fn gtsm_advisory_suppresses_unconfigured_ambiguous_and_unattributed_dynamic_peers() {
        let metric = admin_metric("192.0.2.9", "", 1);
        let record = gtsm_record("192.0.2.9", "");
        assert!(
            gtsm_check(
                &record,
                SessionHistoryEvidence::Unavailable,
                Some(gtsm_config()),
                Some(&metric)
            )
            .is_none()
        );

        let duplicate = format!(
            "{}\n[[neighbors]]\naddress = \"192.0.2.1\"\nttl_security = true\n",
            gtsm_config()
        );
        let duplicate_record = gtsm_record("192.0.2.1", "");
        let duplicate_metric = admin_metric("192.0.2.1", "", 1);
        assert!(
            gtsm_check(
                &duplicate_record,
                SessionHistoryEvidence::Unavailable,
                Some(&duplicate),
                Some(&duplicate_metric)
            )
            .is_none()
        );

        let mut dynamic = gtsm_record("198.51.100.8", "");
        dynamic.support.is_dynamic = true;
        let dynamic_metric = admin_metric("198.51.100.8", "", 1);
        assert!(
            gtsm_check(
                &dynamic,
                SessionHistoryEvidence::Unavailable,
                Some(gtsm_config()),
                Some(&dynamic_metric)
            )
            .is_none()
        );

        let malformed_then_valid = format!("[[neighbors]]\nttl_security = true\n{}", gtsm_config());
        let valid_record = gtsm_record("192.0.2.1", "");
        let valid_metric = admin_metric("192.0.2.1", "", 1);
        assert!(
            gtsm_check(
                &valid_record,
                SessionHistoryEvidence::Unavailable,
                Some(&malformed_then_valid),
                Some(&valid_metric)
            )
            .is_some()
        );
    }

    fn production_source() -> &'static str {
        include_str!("doctor.rs")
            .split_once("\nmod tests {")
            .unwrap()
            .0
    }

    #[test]
    fn gtsm_admin_metric_inventory_is_built_once_outside_the_peer_loop() {
        let production = production_source();
        assert_eq!(
            production
                .matches(".and_then(admin_enabled_inventory)")
                .count(),
            1
        );
        let collection = production
            .split("let admin_enabled =")
            .nth(1)
            .unwrap()
            .split("let transitions =")
            .next()
            .unwrap();
        assert!(
            collection.find("admin_enabled_inventory").unwrap()
                < collection.find("gtsm_inventory").unwrap()
        );
        let advisory = production
            .split("fn gtsm_advisory_check")
            .nth(1)
            .unwrap()
            .split("fn last_event_by_peer")
            .next()
            .unwrap();
        assert!(!advisory.contains("metrics.lines()"));
    }

    /// Every failed RPC is printed through [`redact_status`], here and in the
    /// submodules. An inline `failed: {error}` placeholder prints it unchecked.
    #[test]
    fn failed_rpcs_are_never_printed_unchecked() {
        let submodules = Path::new(env!("CARGO_MANIFEST_DIR")).join("src/commands/doctor");
        let mut sources = vec![production_source().to_string()];
        for entry in fs::read_dir(submodules).unwrap() {
            let source = fs::read_to_string(entry.unwrap().path()).unwrap();
            sources.push(source.split("\nmod tests {").next().unwrap().to_string());
        }
        assert!(sources.len() > 1);
        let unchecked: Vec<&str> = sources
            .iter()
            .flat_map(|source| source.lines())
            .filter(|line| line.contains("failed: {e"))
            .collect();
        assert!(unchecked.is_empty(), "{unchecked:#?}");
        // Besides `redact_status` itself, only the four refusals of this
        // connection's credentials or role print the bare message: it says
        // what to fix, for example `invalid bearer token`.
        let bare: usize = sources
            .iter()
            .map(|source| source.matches(".message()").count())
            .sum();
        assert_eq!(bare, 2 + 4);

        let status = tonic::Status::internal("bearer abc123");
        let detail = daemon_healthy_check(Err(&status), None).detail;
        assert!(!detail.contains("abc123"), "{detail}");
        assert!(detail.contains("health RPC failed: code: "), "{detail}");
    }

    /// The effective config can approach 384 MiB. Reintroducing either the
    /// bundle copy or the probe-source copy adds `toml_text.clone()` to the
    /// production half and makes this structural allocation fence red.
    #[test]
    fn effective_config_is_borrowed_for_probes_then_moved_into_bundle() {
        let production = production_source();

        assert_eq!(production.matches("toml_text.clone()").count(), 0);
        assert_eq!(production.matches("effective_toml.clone()").count(), 0);
        assert_eq!(
            production
                .matches(
                    "deploy_config_source(effective_toml.as_deref(), local_config_source.as_ref())"
                )
                .count(),
            1
        );
        assert_eq!(production.matches("effective_toml.take()").count(), 1);
        assert_eq!(production.matches("toml_text.into_bytes()").count(), 1);
    }

    #[test]
    fn deploy_probe_config_prefers_effective_and_preserves_local_fallback() {
        // Removing the local fallback makes the second assertion red;
        // reversing precedence makes the first assertion red.
        let local = ("local".to_string(), "/etc/rustbgpd/config.toml".to_string());
        assert_eq!(
            deploy_config_source(Some("effective"), Some(&local)),
            Some(("effective", "effective config"))
        );
        assert_eq!(
            deploy_config_source(None, Some(&local)),
            Some(("local", "/etc/rustbgpd/config.toml"))
        );
        assert_eq!(deploy_config_source(None, None), None);
    }

    /// Load-bearing proof: removing the remote-AdminDown branch makes the
    /// permitted warning red; defaulting absent presence to false makes the
    /// unknown-cause Down assertion red; requiring field presence while Up
    /// makes the healthy assertion red.
    #[test]
    fn bfd_checks_distinguish_remote_admin_down_and_unknown_presence() {
        assert_eq!(
            bfd_state_label(BfdSessionState::AdminDown as i32),
            "admin-down"
        );
        assert_eq!(
            bfd_state_label(BfdSessionState::Unspecified as i32),
            "unspecified"
        );

        let remote_disabled = BfdSnapshot {
            peer_address: "192.0.2.1".to_string(),
            peer_interface: String::new(),
            state: "down".to_string(),
            diagnostic: "none".to_string(),
            strict: true,
            remote_administrative_down: Some(true),
            multihop: false,
        };
        let check = bfd_check(&remote_disabled);
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("BGP is permitted"));

        let unknown_cause = BfdSnapshot {
            remote_administrative_down: None,
            ..remote_disabled
        };
        let check = bfd_check(&unknown_cause);
        assert_eq!(check.status, CheckStatus::Fail);
        assert_eq!(
            check.detail,
            "neighbor 192.0.2.1: BFD session is Down (none) and the remote AdminDown cause is unknown"
        );

        let unknown_healthy = BfdSnapshot {
            state: "up".to_string(),
            diagnostic: "none".to_string(),
            ..unknown_cause
        };
        assert_eq!(bfd_check(&unknown_healthy).status, CheckStatus::Ok);

        let impossible_healthy = BfdSnapshot {
            remote_administrative_down: Some(true),
            ..unknown_healthy
        };
        assert_eq!(bfd_check(&impossible_healthy).status, CheckStatus::Warn);
    }

    /// A link-local BFD check is named like its session check; a global
    /// address keeps the exact unscoped name.
    #[test]
    fn bfd_checks_scope_link_local_peers() {
        let link_local = BfdSnapshot {
            peer_address: "fe80::1".to_string(),
            peer_interface: "eth0".to_string(),
            state: "up".to_string(),
            diagnostic: "none".to_string(),
            strict: false,
            remote_administrative_down: Some(false),
            multihop: false,
        };
        let check = bfd_check(&link_local);
        assert_eq!(check.name, "peer.fe80::1%eth0.bfd");
        assert!(check.detail.starts_with("neighbor fe80::1%eth0:"));
        let value = serde_json::to_value(&link_local).unwrap();
        assert_eq!(value["peer_interface"], "eth0");
        assert_eq!(value["multihop"], false);

        let global = BfdSnapshot {
            peer_address: "192.0.2.1".to_string(),
            peer_interface: String::new(),
            ..link_local
        };
        assert_eq!(bfd_check(&global).name, "peer.192.0.2.1.bfd");
    }

    fn json_type(value: &serde_json::Value) -> &'static str {
        match value {
            serde_json::Value::Null => "null",
            serde_json::Value::Bool(_) => "boolean",
            serde_json::Value::Number(_) => "number",
            serde_json::Value::String(_) => "string",
            serde_json::Value::Array(_) => "array",
            serde_json::Value::Object(_) => "object",
        }
    }

    fn assert_json_type(
        value: &serde_json::Value,
        expected: &serde_json::Value,
        contract_id: &str,
        key: &str,
    ) {
        let allowed: Vec<&str> = match expected {
            serde_json::Value::String(value) => vec![value.as_str()],
            serde_json::Value::Array(values) => {
                values.iter().map(|value| value.as_str().unwrap()).collect()
            }
            _ => panic!("invalid {contract_id} type floor for {key:?}"),
        };
        assert!(
            allowed.contains(&json_type(value)),
            "{contract_id} field {key:?} changed JSON type: expected {allowed:?}, got {}",
            json_type(value)
        );
    }

    fn assert_json_shape(value: &serde_json::Value, shape: &serde_json::Value, contract_id: &str) {
        let object = value.as_object().expect("representative JSON is an object");
        for (key, expected) in shape["required_json_types"].as_object().unwrap() {
            let field = object
                .get(key)
                .unwrap_or_else(|| panic!("required {contract_id} field {key:?} is absent"));
            assert_json_type(field, expected, contract_id, key);
        }
        for (key, expected) in shape["optional_json_types"].as_object().unwrap() {
            if let Some(field) = object.get(key) {
                assert_json_type(field, expected, contract_id, key);
            }
        }
    }

    fn assert_inventory_json_contract(value: &serde_json::Value, contract_id: &str) {
        let inventory_path = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/reference/v1-stable-surface.json"
        );
        let inventory: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(inventory_path).unwrap()).unwrap();
        let contract = inventory["cli"]["test_pinned_json_contracts"]
            .as_array()
            .unwrap()
            .iter()
            .find(|contract| contract["id"] == contract_id)
            .unwrap_or_else(|| panic!("missing JSON contract {contract_id}"));
        assert_json_shape(value, contract, contract_id);
        for nested in contract["nested_json_contracts"].as_array().unwrap() {
            match nested["path"].as_str().unwrap() {
                "checks[]" => {
                    for check in value["checks"].as_array().unwrap() {
                        assert_json_shape(check, nested, contract_id);
                    }
                }
                path => panic!("unhandled {contract_id} nested contract path {path}"),
            }
        }
    }

    // ---- pure-logic checks -------------------------------------------

    #[test]
    fn redact_text_replaces_sensitive_lines() {
        let redacted = redact_text("ok 1\napi_token=secret\npassword = nope\nok 2");
        assert_eq!(redacted, "ok 1\n[REDACTED]\n[REDACTED]\nok 2");
    }

    /// A log tail or crash report can hold a PEM private key, whose body
    /// lines name nothing, or an HTTP authorization header.
    #[test]
    fn redact_text_hides_private_key_blocks_and_authorization_headers() {
        let input = "before\n-----BEGIN EC PRIVATE KEY-----\nMHcCAQEEIK1\nAoGCCqGSM49\n\
                     -----END EC PRIVATE KEY-----\nAuthorization: Basic dXNlcjpwYXNz\n\
                     Proxy-Authorization: Bearer abc123\ntls passphrase=hunter2\nafter";
        let redacted = redact_text(input);
        assert_eq!(
            redacted,
            "before\n[REDACTED]\n[REDACTED]\n[REDACTED]\n[REDACTED]\n[REDACTED]\n[REDACTED]\n[REDACTED]\nafter"
        );
        // Metric names and real diagnostics that name these words stay readable.
        let readable = "bgp_grpc_credential_reloads_total{outcome=\"success\"} 1\n\
                        missing authorization metadata\n\
                        private key file /etc/rustbgpd/server.key could not be inspected: Permission denied (os error 13)";
        assert_eq!(redact_text(readable), readable);
        // A tail that starts inside a PEM block hides the lines before END.
        let tail = "MHcCAQEEIK1\nAoGCCqGSM49\n-----END EC PRIVATE KEY-----\nafter";
        assert_eq!(
            redact_text(tail),
            "[REDACTED]\n[REDACTED]\n[REDACTED]\nafter"
        );
    }

    #[test]
    fn redact_text_hides_json_escaped_auth_and_private_key_fields() {
        let input = "log line {\"message\":\"{\\\"authorization\\\": \\\"Basic dXNlcjpwYXNz\\\"}\"}\n\
                     log line {\"message\":\"{\\\"private_key\\\": \\\"S3CR3T\\\"}\"}\n\
                     log line {\"message\":\"{\\\"note\\\": \\\"missing authorization metadata and private_key explanation\\\"}\"}";
        assert_eq!(
            redact_text(input),
            "[REDACTED]\n[REDACTED]\n\
             log line {\"message\":\"{\\\"note\\\": \\\"missing authorization metadata and private_key explanation\\\"}\"}"
        );
    }

    #[test]
    fn redact_status_keeps_the_reason_or_at_least_the_code() {
        for message in [
            "invalid page_token",
            "page_token belongs to a different list or scope",
            "range inventory offline",
        ] {
            let text = redact_status(&tonic::Status::invalid_argument(message));
            assert!(text.contains(message), "{text}");
        }
        for message in ["token abc123 refused", "page_token bad, password=hunter2"] {
            let text = redact_status(&tonic::Status::unauthenticated(message));
            assert!(text.contains(&Code::Unauthenticated.to_string()), "{text}");
            assert!(text.ends_with("message: [REDACTED]"), "{text}");
        }
        // The printed form also names the cause of a client-side error.
        let mut status = tonic::Status::unknown("transport error");
        status.set_source(std::sync::Arc::new(std::io::Error::other("reset by peer")));
        let text = redact_status(&status);
        assert!(text.contains("reset by peer"), "{text}");
        status.set_source(std::sync::Arc::new(std::io::Error::other("Bearer abc123")));
        let text = redact_status(&status);
        assert!(!text.contains("abc123"), "{text}");
        assert!(text.contains("transport error"), "{text}");
    }

    #[test]
    fn tcp_ao_capability_lint_fails_each_protected_target_when_unsupported() {
        let config = r#"
[[neighbors]]
address = "192.0.2.1"
tcp_ao = { key = "<redacted>", send_id = 1, recv_id = 2, algorithm = "hmac(sha256)" }
[[dynamic_neighbors]]
prefix = "198.51.100.0/24"
tcp_ao = { key = "<redacted>", send_id = 3, recv_id = 4, algorithm = "hmac(sha256)" }
"#;
        let checks = tcp_ao_capability_checks(
            &toml::from_str(config).unwrap(),
            crate::proto::TcpAoSupport::Unsupported.into(),
        );
        assert_eq!(checks.len(), 2);
        assert!(checks.iter().all(|check| check.status == CheckStatus::Fail));
        assert_eq!(checks[0].name, "peer.192.0.2.1.tcp_ao_capability");
        assert_eq!(checks[1].name, "peer.198.51.100.0/24.tcp_ao_capability");
    }

    #[test]
    fn tcp_ao_capability_lint_distinguishes_supported_and_unknown() {
        let config = r#"[[neighbors]]
address = "192.0.2.1"
tcp_ao = { key = "<redacted>", send_id = 1, recv_id = 2, algorithm = "hmac(sha256)" }
"#;
        let supported = tcp_ao_capability_checks(
            &toml::from_str(config).unwrap(),
            crate::proto::TcpAoSupport::Supported.into(),
        );
        assert_eq!(supported[0].status, CheckStatus::Ok);
        let unknown = tcp_ao_capability_checks(
            &toml::from_str(config).unwrap(),
            crate::proto::TcpAoSupport::ProbeFailed.into(),
        );
        assert_eq!(unknown[0].status, CheckStatus::Warn);
    }

    #[test]
    fn redact_event_scrubs_free_text_but_keeps_structured_fields() {
        let event = serde_json::json!({
            "event_type": "session_lost",
            "new_state": "Idle",
            "reason": "shutdown bearer token leaked here",
            "summary": "peer down",
        });
        let redacted = redact_event(event);
        assert_eq!(redacted["reason"], "[REDACTED]");
        assert_eq!(redacted["summary"], "peer down");
        assert_eq!(redacted["event_type"], "session_lost");
        assert_eq!(redacted["new_state"], "Idle");
    }

    fn retained_session_evidence(
        since_unix: Option<u64>,
        last_loss_unix: Option<u64>,
    ) -> SessionHistoryEvidence {
        retained_session_evidence_with_admin(since_unix, last_loss_unix, None)
    }

    fn retained_session_evidence_with_admin(
        since_unix: Option<u64>,
        last_loss_unix: Option<u64>,
        latest_admin_state: Option<RetainedAdminState>,
    ) -> SessionHistoryEvidence {
        SessionHistoryEvidence::Retained {
            since_unix,
            last_loss_unix,
            latest_admin_state,
            clock_gap: false,
        }
    }

    #[test]
    fn established_peer_is_green() {
        let checks = peer_checks(
            "10.0.0.2",
            "10.0.0.2",
            "Established",
            false,
            None,
            false,
            "group:0",
            3600,
            0,
            retained_session_evidence(None, None),
            1_000_000,
            "",
            None,
        );
        assert_eq!(checks.len(), 1);
        assert!(checks[0].status == CheckStatus::Ok);
        assert!(checks[0].detail.contains("Established"));
    }

    #[test]
    fn md5_connect_check_names_password_and_kernel_failure_without_secret() {
        let document: toml::Value = toml::from_str(
            r#"
[peer_groups.edge]
md5_password = "<redacted>"
[[neighbors]]
address = "192.0.2.2"
remote_asn = 65002
peer_group = "edge"
[[neighbors]]
address = "192.0.2.3"
remote_asn = 65003
"#,
        )
        .unwrap();
        let peers = md5_configured_peers(&document);
        assert!(peers.contains("192.0.2.2"));
        assert!(!peers.contains("192.0.2.3"));

        let check = md5_connect_check("192.0.2.2", "Connect", false, true)
            .expect("MD5 peer in Connect gets an advisory");
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("both sides"), "{}", check.detail);
        assert!(
            check
                .detail
                .contains("nstat -az TcpExtTCPMD5Failure TcpExtTCPMD5NotFound")
                && check.detail.contains("/proc/net/netstat"),
            "{}",
            check.detail
        );
        assert!(!check.detail.contains("<redacted>"), "{}", check.detail);
        assert!(md5_connect_check("192.0.2.2", "Connect", true, true).is_none());
        assert!(md5_connect_check("192.0.2.2", "Established", false, true).is_none());
        assert!(md5_connect_check("192.0.2.2", "Connect", false, false).is_none());
    }

    /// Load-bearing max-prefix hold-down proof: deleting the countdown branch
    /// turns both intentional warnings back into the identical fixture's
    /// retained-age failure. Matching only positive values makes the zero
    /// assertion red. The stale and disabled assertions pin their precedence.
    #[test]
    fn max_prefix_restart_countdown_is_intentional_at_zero_and_nonzero() {
        let evidence = || {
            retained_session_evidence_with_admin(Some(1), None, Some(RetainedAdminState::Enabled))
        };
        let diagnose = |stale, countdown, evidence| {
            peer_checks(
                "10.0.0.2", "10.0.0.2", "Connect", stale, countdown, false, "", 0, 0, evidence,
                1_000_000, "", None,
            )
        };

        let running = diagnose(false, Some(30_000), evidence());
        assert_eq!(running[0].status, CheckStatus::Warn);
        assert!(running[0].detail.contains("intentionally held down"));
        assert!(running[0].detail.contains("30000ms remaining"));

        let expired = diagnose(false, Some(0), evidence());
        assert_eq!(expired[0].status, CheckStatus::Warn);
        assert!(expired[0].detail.contains("0ms remaining"));

        let absent = diagnose(false, None, evidence());
        assert_eq!(absent[0].status, CheckStatus::Fail);
        assert!(absent[0].detail.contains("in Connect"));

        let stale = diagnose(true, Some(30_000), evidence());
        assert_eq!(stale[0].status, CheckStatus::Warn);
        assert!(stale[0].detail.contains("state read timed out (stale)"));

        let disabled = diagnose(
            false,
            None,
            retained_session_evidence_with_admin(Some(1), None, Some(RetainedAdminState::Disabled)),
        );
        assert_eq!(disabled[0].status, CheckStatus::Ok);
        assert!(disabled[0].detail.contains("administratively disabled"));
    }

    /// A latched neighbor is stuck until an explicit enable, even when its
    /// latch (or a later disable) left a retained `peer_disabled` event.
    /// Load-bearing: dropping the latch guard reports both as green
    /// "administratively disabled"; dropping the label loses the latch name.
    #[test]
    fn latched_peers_are_not_reported_as_administratively_disabled() {
        let error = "session task crashed at unix time 1 (panicked), 3 times in 10 minutes";
        for (admin_state, latch) in [
            (
                "session_crash_latched",
                "latched down after repeated session task crashes",
            ),
            (
                "max_prefix_latched",
                "latched down after max-prefix shutdown",
            ),
        ] {
            let checks = peer_checks(
                "10.0.0.2",
                "10.0.0.2",
                "Idle",
                false,
                None,
                false,
                "",
                0,
                0,
                retained_session_evidence_with_admin(
                    Some(1),
                    None,
                    Some(RetainedAdminState::Disabled),
                ),
                1_000_000,
                error,
                Some(admin_state),
            );
            assert_eq!(checks[0].status, CheckStatus::Fail, "{admin_state}");
            let duration = output::format_duration(1_000_000 - 1);
            let expected = if admin_state == "session_crash_latched" {
                format!("peer 10.0.0.2 {latch} for {duration} (state Idle); last error: {error}")
            } else {
                format!(
                    "peer 10.0.0.2 in Idle ({latch}) for {duration}; last error: {error}; after removing excess prefixes, run `rbgp neighbor 10.0.0.2 enable`"
                )
            };
            assert_eq!(checks[0].detail, expected);
        }
        // An armed max-prefix countdown cannot lift a crash latch, so it does
        // not turn the peer into an intentional hold that restarts itself.
        // Mutation-red: without the crash-latch filter the countdown Warn
        // wins and the crash error is gone.
        let countdown = |admin_state| {
            peer_checks(
                "10.0.0.2",
                "10.0.0.2",
                "Idle",
                false,
                Some(30_000),
                false,
                "",
                0,
                0,
                retained_session_evidence_with_admin(
                    Some(1),
                    None,
                    Some(RetainedAdminState::Disabled),
                ),
                1_000_000,
                error,
                Some(admin_state),
            )
        };
        let crashed = countdown("session_crash_latched");
        assert_eq!(crashed[0].status, CheckStatus::Fail);
        assert!(
            crashed[0]
                .detail
                .contains("latched down after repeated session task crashes"),
            "{}",
            crashed[0].detail
        );
        assert!(crashed[0].detail.contains(error), "{}", crashed[0].detail);
        assert!(!crashed[0].detail.contains("automatic restart"));
        let restarting = countdown("max_prefix_latched");
        assert_eq!(restarting[0].status, CheckStatus::Warn);
        assert!(restarting[0].detail.contains("30000ms remaining"));
        // An operator or config hold stays green.
        for admin_state in ["operator_disabled", "config_admin_down"] {
            let checks = peer_checks(
                "10.0.0.2",
                "10.0.0.2",
                "Idle",
                false,
                None,
                false,
                "",
                0,
                0,
                retained_session_evidence_with_admin(
                    Some(1),
                    None,
                    Some(RetainedAdminState::Disabled),
                ),
                1_000_000,
                error,
                Some(admin_state),
            );
            assert_eq!(checks[0].status, CheckStatus::Ok, "{admin_state}");
        }
    }

    #[test]
    fn reported_holds_outrank_a_stale_session_read() {
        let now = 1_000_000;
        let error = "session task crashed at unix time 1, 3 times in 10 minutes";
        let diagnose = |admin_state, countdown, evidence| {
            peer_checks(
                "10.0.0.2",
                "10.0.0.2",
                "Idle",
                true,
                countdown,
                false,
                "",
                0,
                0,
                evidence,
                now,
                error,
                Some(admin_state),
            )
        };

        let restart = diagnose(
            "max_prefix_latched",
            Some(30_000),
            retained_session_evidence_with_admin(Some(now - 5), None, None),
        );
        assert_eq!(restart.len(), 1, "{restart:?}");
        assert_eq!(restart[0].status, CheckStatus::Warn);
        assert!(
            restart[0].detail.contains("intentionally held down"),
            "{}",
            restart[0].detail
        );
        assert!(
            restart[0].detail.contains("30000ms remaining"),
            "{}",
            restart[0].detail
        );

        let max_prefix = diagnose(
            "max_prefix_latched",
            None,
            retained_session_evidence_with_admin(Some(now - 5), None, None),
        );
        assert_eq!(max_prefix.len(), 1, "{max_prefix:?}");
        assert_eq!(max_prefix[0].status, CheckStatus::Warn);
        assert!(
            max_prefix[0]
                .detail
                .contains("latched down after max-prefix shutdown"),
            "{}",
            max_prefix[0].detail
        );

        let crash = diagnose(
            "session_crash_latched",
            None,
            retained_session_evidence_with_admin(Some(1), None, None),
        );
        assert_eq!(crash.len(), 1, "{crash:?}");
        assert_eq!(crash[0].status, CheckStatus::Fail);
        assert!(
            crash[0]
                .detail
                .contains("latched down after repeated session task crashes"),
            "{}",
            crash[0].detail
        );
        assert!(crash[0].detail.contains(error), "{}", crash[0].detail);

        for (admin_state, want) in [
            ("operator_disabled", "administratively disabled by operator"),
            (
                "config_admin_down",
                "administratively disabled by config admin_down",
            ),
        ] {
            let checks = diagnose(
                admin_state,
                None,
                retained_session_evidence_with_admin(Some(1), None, None),
            );
            assert_eq!(checks.len(), 1, "{admin_state}: {checks:?}");
            assert_eq!(checks[0].status, CheckStatus::Warn, "{admin_state}");
            assert!(
                checks[0].detail.contains(want) && checks[0].detail.ends_with("may still be up"),
                "{admin_state}: {}",
                checks[0].detail
            );
        }

        for (admin_state, countdown) in [
            ("max_prefix_latched", Some(30_000)),
            ("max_prefix_latched", None),
            ("session_crash_latched", None),
            ("operator_disabled", None),
            ("config_admin_down", None),
        ] {
            let checks = diagnose(
                admin_state,
                countdown,
                retained_session_evidence_with_admin(Some(1), None, None),
            );
            assert_eq!(checks.len(), 1, "{admin_state}: {checks:?}");
            assert!(
                !checks[0].detail.contains(" state read timed out (stale)"),
                "{admin_state}: {}",
                checks[0].detail
            );
            assert!(
                !checks[0].detail.contains("Idle"),
                "{admin_state}: stale placeholder state printed: {}",
                checks[0].detail
            );
        }

        let enabled = diagnose(
            "enabled",
            None,
            retained_session_evidence_with_admin(Some(1), None, None),
        );
        assert_eq!(enabled.len(), 1);
        assert_eq!(enabled[0].status, CheckStatus::Warn);
        assert!(
            enabled[0]
                .detail
                .contains("state read timed out (stale) — session task busy"),
            "{}",
            enabled[0].detail
        );

        for (admin_state, countdown) in [(None, None), (None, Some(30_000))] {
            let checks = peer_checks(
                "10.0.0.2",
                "10.0.0.2",
                "Idle",
                true,
                countdown,
                false,
                "",
                0,
                0,
                retained_session_evidence_with_admin(
                    Some(1),
                    None,
                    Some(RetainedAdminState::Disabled),
                ),
                now,
                error,
                admin_state,
            );
            assert_eq!(checks.len(), 1);
            assert_eq!(checks[0].status, CheckStatus::Warn);
            assert!(
                checks[0]
                    .detail
                    .contains("state read timed out (stale) — session task busy"),
                "{admin_state:?} {countdown:?}: {}",
                checks[0].detail
            );
        }
    }

    /// A disabled peer whose session is still up needs the operator's eye.
    #[test]
    fn disabled_peer_with_a_running_session_warns() {
        for (admin_state, owner) in [
            ("operator_disabled", "operator"),
            ("config_admin_down", "config admin_down"),
        ] {
            let checks = peer_checks(
                "10.0.0.2",
                "10.0.0.2",
                "Established",
                false,
                None,
                false,
                "",
                60,
                0,
                SessionHistoryEvidence::Unavailable,
                1_000_000,
                "",
                Some(admin_state),
            );
            assert_eq!(checks.len(), 1, "{checks:?}");
            assert_eq!(checks[0].status, CheckStatus::Warn);
            assert_eq!(
                checks[0].detail,
                format!(
                    "peer 10.0.0.2 is administratively disabled by {owner} (state Established), \
                     but its session has not taken the stop yet and stays up until it does"
                )
            );
        }
    }

    #[test]
    fn reported_admin_state_owns_every_hold_without_history() {
        let histories = [
            SessionHistoryEvidence::Unavailable,
            retained_session_evidence_with_admin(None, None, None),
            retained_session_evidence_with_admin(Some(1), None, Some(RetainedAdminState::Enabled)),
        ];
        let latch_details = [
            (
                "operator_disabled",
                Some("administratively disabled by operator"),
                None,
            ),
            (
                "config_admin_down",
                Some("administratively disabled by config admin_down"),
                None,
            ),
            (
                "max_prefix_latched",
                None,
                Some("latched down after max-prefix shutdown"),
            ),
            (
                "session_crash_latched",
                None,
                Some("latched down after repeated session task crashes"),
            ),
        ];
        for (admin_state, disabled_detail, latch_detail) in latch_details {
            for (index, evidence) in histories.into_iter().enumerate() {
                let checks = peer_checks(
                    "10.0.0.2",
                    "10.0.0.2",
                    "Idle",
                    false,
                    None,
                    false,
                    "",
                    0,
                    0,
                    evidence,
                    1_000_000,
                    "last error",
                    Some(admin_state),
                );
                let session = &checks[0];
                assert_eq!(session.name, "peer.10.0.0.2.session");
                if let Some(detail) = disabled_detail {
                    assert_eq!(session.status, CheckStatus::Ok, "{admin_state} #{index}");
                    assert!(
                        session.detail.contains(detail),
                        "{admin_state} #{index}: {}",
                        session.detail
                    );
                } else {
                    let latch = latch_detail.unwrap();
                    assert_ne!(session.status, CheckStatus::Ok, "{admin_state} #{index}");
                    assert!(
                        session.detail.contains(latch),
                        "{admin_state} #{index}: {}",
                        session.detail
                    );
                    assert!(
                        !session.detail.contains("administratively disabled"),
                        "{admin_state} #{index}: {}",
                        session.detail
                    );
                }
            }
        }

        for (evidence, want_status, want_detail) in [
            (
                SessionHistoryEvidence::Unavailable,
                CheckStatus::Warn,
                "session-event history unavailable",
            ),
            (
                retained_session_evidence_with_admin(
                    Some(1),
                    None,
                    Some(RetainedAdminState::Disabled),
                ),
                CheckStatus::Fail,
                "peer 10.0.0.2 in Idle for 11d 13h",
            ),
        ] {
            let checks = peer_checks(
                "10.0.0.2",
                "10.0.0.2",
                "Idle",
                false,
                None,
                false,
                "",
                0,
                0,
                evidence,
                1_000_000,
                "",
                Some("enabled"),
            );
            assert_eq!(checks[0].status, want_status);
            assert!(
                checks[0].detail.contains(want_detail),
                "{}",
                checks[0].detail
            );
            assert!(!checks[0].detail.contains("administratively disabled"));
        }
    }

    #[test]
    fn unspecified_admin_state_falls_back_to_history() {
        let disabled = peer_checks(
            "10.0.0.2",
            "10.0.0.2",
            "Idle",
            false,
            None,
            false,
            "",
            0,
            0,
            retained_session_evidence_with_admin(Some(1), None, Some(RetainedAdminState::Disabled)),
            1_000_000,
            "",
            None,
        );
        assert_eq!(disabled[0].status, CheckStatus::Ok);
        assert_eq!(
            disabled[0].detail,
            "peer 10.0.0.2 administratively disabled (state Idle)"
        );

        let enabled = peer_checks(
            "10.0.0.2",
            "10.0.0.2",
            "Idle",
            false,
            None,
            false,
            "",
            0,
            0,
            retained_session_evidence_with_admin(Some(1), None, Some(RetainedAdminState::Enabled)),
            1_000_000,
            "",
            None,
        );
        assert_eq!(enabled[0].status, CheckStatus::Fail);
        assert!(!enabled[0].detail.contains("administratively disabled"));
    }

    /// Load-bearing blocking predicate and scope proof: removing the
    /// `blocking` filter drops the first check; broadening it to every row
    /// creates checks for eth1. Replacing the scoped identity with the bare
    /// address makes the exact name assertions red.
    #[test]
    fn outbound_prefix_checks_report_only_blocking_scoped_families() {
        let blocking = crate::proto::OutboundPrefixLimitState {
            family: "ipv4_unicast".to_string(),
            usage: 100,
            limit: Some(100),
            headroom: Some(0),
            blocking: true,
            reason: Some("outbound_prefix_limit_reached".to_string()),
        };
        let mut nonblocking = blocking.clone();
        nonblocking.blocking = false;
        nonblocking.reason = None;
        let unlimited = crate::proto::OutboundPrefixLimitState {
            family: "ipv6_unicast".to_string(),
            usage: 7,
            limit: None,
            headroom: None,
            blocking: false,
            reason: None,
        };

        let eth0 = outbound_prefix_limit_checks("fe80::1%eth0", std::slice::from_ref(&blocking));
        assert_eq!(eth0.len(), 1);
        assert_eq!(
            eth0[0].name,
            "peer.fe80::1%eth0.outbound_prefix_limit.ipv4_unicast"
        );
        assert_eq!(eth0[0].status, CheckStatus::Fail);
        assert!(eth0[0].detail.contains("usage 100, limit 100"));
        assert!(
            eth0[0]
                .detail
                .contains("reason outbound_prefix_limit_reached")
        );
        let mut recovering = blocking.clone();
        recovering.usage = 0;
        recovering.headroom = Some(100);
        let pending = outbound_prefix_limit_checks("fe80::1%eth0", &[recovering]);
        assert_eq!(pending[0].status, CheckStatus::Fail);
        assert_detail_mentions(
            &pending[0],
            &[
                "open outbound prefix-limit blocking episode",
                "usage 0",
                "rbgp neighbor fe80::1%eth0",
            ],
        );

        let mut missing_reason = blocking.clone();
        missing_reason.reason = None;
        let unknown = outbound_prefix_limit_checks("fe80::1%eth0", &[missing_reason]);
        assert!(
            unknown[0]
                .detail
                .contains("reason unknown (daemon omitted reason)")
        );
        assert!(
            !unknown[0]
                .detail
                .contains("reason outbound_prefix_limit_reached")
        );

        let mut unknown_usage = blocking;
        unknown_usage.usage = u64::MAX;
        unknown_usage.headroom = None;
        let unknown = outbound_prefix_limit_checks("fe80::1%eth0", &[unknown_usage.clone()]);
        assert!(unknown[0].detail.contains("usage unknown, limit 100"));
        assert!(!unknown[0].detail.contains(&u64::MAX.to_string()));
        unknown_usage.blocking = false;
        assert!(outbound_prefix_limit_checks("fe80::1%eth0", &[unknown_usage]).is_empty());
        assert!(outbound_prefix_limit_checks("fe80::1%eth1", &[nonblocking, unlimited]).is_empty());
        assert!(outbound_prefix_limit_checks("fe80::1%eth1", &[]).is_empty());
    }

    /// Load-bearing inbound blocking predicate: removing the `blocking` filter
    /// adds a check for the finite nonblocking scope. Dropping the call from
    /// the neighbor loop is caught by the bundle test. The scoped identity and
    /// scope name are exact.
    #[test]
    fn inbound_prefix_checks_warn_only_for_blocking_scopes() {
        let blocking = crate::proto::InboundPrefixLimitState {
            family: "ipv4_unicast".to_string(),
            stage: "accepted".to_string(),
            usage: 3,
            limit: 3,
            headroom: 0,
            blocking: true,
            reason: Some("inbound_prefix_limit_reached".to_string()),
        };
        let nonblocking = crate::proto::InboundPrefixLimitState {
            family: "ipv6_unicast".to_string(),
            stage: "accepted".to_string(),
            usage: 2,
            limit: 3,
            headroom: 1,
            blocking: false,
            reason: None,
        };

        let checks =
            inbound_prefix_limit_checks("fe80::1%eth0", &[blocking.clone(), nonblocking.clone()]);
        assert_eq!(checks.len(), 1);
        assert_eq!(
            checks[0].name,
            "peer.fe80::1%eth0.inbound_prefix_limit.ipv4_unicast.accepted"
        );
        assert_eq!(checks[0].status, CheckStatus::Warn);
        assert!(
            checks[0]
                .detail
                .contains("usage 3, limit 3, reason inbound_prefix_limit_reached")
        );

        let mut missing_reason = blocking;
        missing_reason.reason = None;
        assert!(
            inbound_prefix_limit_checks("fe80::1%eth0", &[missing_reason])[0]
                .detail
                .contains("reason unknown (daemon omitted reason)")
        );
        assert!(inbound_prefix_limit_checks("fe80::1%eth1", &[nonblocking]).is_empty());
        assert!(inbound_prefix_limit_checks("fe80::1%eth1", &[]).is_empty());
    }

    #[test]
    fn ipv6_export_warning_needs_current_session_evidence() {
        let mut peer = bound_peer(&["ipv6_unicast"], &[]);
        let name = "vrf=green/fe80::2%p31";
        for withheld in [None, Some(false), Some(true)] {
            peer.negotiated_session
                .as_mut()
                .unwrap()
                .ipv6_unicast_withheld = withheld;
            let check = ipv6_export_check(name, &peer);
            assert_eq!(check.is_some(), withheld == Some(true));
            if let Some(check) = check {
                assert_eq!(check.status, CheckStatus::Warn);
                assert!(check.detail.contains(name) && check.detail.contains("local_ipv6_nexthop"));
            }
        }
        peer.stale = true;
        assert!(ipv6_export_check(name, &peer).is_none());
        peer.stale = false;
        peer.state = crate::proto::SessionState::Idle as i32;
        assert!(ipv6_export_check(name, &peer).is_none());
    }

    #[test]
    fn inbound_prefix_bound_requires_fresh_established_ebgp_evidence() {
        let peer = bound_peer(&DUAL_STACK_PEER, &[]);
        let check = inbound_prefix_bound_check("fe80::1%eth0", &peer, Some(65001)).unwrap();
        assert_eq!(check.name, "peer.fe80::1%eth0.inbound_prefix_bound");
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(
            check.detail,
            "peer fe80::1%eth0 is Established eBGP with no effective inbound prefix bound for \
             negotiated families ipv4_unicast (max_prefixes_ipv4_unicast or \
             max_prefixes_received_ipv4_unicast), ipv6_unicast (max_prefixes_ipv6_unicast or \
             max_prefixes_received_ipv6_unicast); configure the listed keys on the neighbor or \
             its peer group. The aggregate max_prefixes is an alternative only outside block mode"
        );
        // An Established session always negotiates a family; a row with none
        // has no family to bound.
        let mut no_families = peer.clone();
        no_families.negotiated_session = None;
        assert!(inbound_prefix_bound_check("fe80::1%eth0", &no_families, Some(65001)).is_none());
        let json = json_report(
            Path::new("bundle.tar.gz"),
            false,
            &[check],
            &BTreeMap::new(),
            None,
        )
        .unwrap();
        assert_eq!(
            json["checks"][0]["name"],
            "peer.fe80::1%eth0.inbound_prefix_bound"
        );
        assert_eq!(json["checks"][0]["status"], "warn");
        assert_eq!(json["ok"], true);

        assert!(inbound_prefix_bound_check("fe80::1%eth0", &peer, None).is_none());
        for case in 0..5 {
            let mut skipped = peer.clone();
            match case {
                0 => skipped.config.as_mut().unwrap().remote_asn = 65001,
                1 => skipped.route_reflector_client = true,
                2 => skipped.stale = true,
                3 => skipped.state = crate::proto::SessionState::Idle as i32,
                4 => skipped.config = None,
                _ => unreachable!(),
            }
            assert!(
                inbound_prefix_bound_check("fe80::1%eth0", &skipped, Some(65001)).is_none(),
                "case {case}"
            );
        }

        // `remote_asn = "internal"` reads remote_asn 0 with its mode: iBGP,
        // not an unbounded eBGP session. Mutation-red: deciding iBGP from the
        // number alone warns here.
        let mut internal = peer.clone();
        let config = internal.config.as_mut().unwrap();
        config.remote_asn = 0;
        config.remote_asn_mode = crate::proto::RemoteAsnMode::Internal as i32;
        assert!(inbound_prefix_bound_check("fe80::1%eth0", &internal, Some(65001)).is_none());
        let mut external = internal.clone();
        external.config.as_mut().unwrap().remote_asn_mode =
            crate::proto::RemoteAsnMode::External as i32;
        assert!(inbound_prefix_bound_check("fe80::1%eth0", &external, Some(65001)).is_some());
    }

    #[test]
    fn inbound_prefix_bound_accepts_every_effective_limit() {
        for (negotiated, family, stage) in [
            ("ipv4_unicast", "aggregate", "accepted"),
            ("ipv4_unicast", "ipv4_unicast", "accepted"),
            ("ipv6_unicast", "ipv6_unicast", "accepted"),
            ("ipv4_unicast", "ipv4_unicast", "received"),
            ("ipv6_unicast", "ipv6_unicast", "received"),
        ] {
            let bounded = bound_peer(&[negotiated], &[(family, stage)]);
            assert!(inbound_prefix_bound_check("10.0.0.2", &bounded, Some(65001)).is_none());
        }
        // A bound on a family the session did not negotiate (for example
        // `max_prefixes_rtc`) leaves the unicast feed unbounded.
        let family_only = bound_peer(&["ipv4_unicast"], &[("rtc", "accepted")]);
        let check = inbound_prefix_bound_check("10.0.0.2", &family_only, Some(65001))
            .expect("a family-only bound must not satisfy the unicast check");
        assert_eq!(check.status, CheckStatus::Warn);
        let mut configured = bound_peer(&DUAL_STACK_PEER, &[]);
        for limit in [0, 100] {
            configured.config.as_mut().unwrap().max_prefixes = Some(limit);
            assert!(inbound_prefix_bound_check("10.0.0.2", &configured, Some(65001)).is_none());
        }
    }

    fn bound_peer(families: &[&str], bounds: &[(&str, &str)]) -> crate::proto::NeighborState {
        crate::proto::NeighborState {
            config: Some(crate::proto::NeighborConfig {
                remote_asn: 65002,
                ..Default::default()
            }),
            reconnect_in_seconds: Some(0),
            state: crate::proto::SessionState::Established as i32,
            negotiated_session: Some(crate::proto::NegotiatedSessionState {
                families: families.iter().map(ToString::to_string).collect(),
                ..Default::default()
            }),
            inbound_prefix_limits: bounds
                .iter()
                .map(|(family, stage)| crate::proto::InboundPrefixLimitState {
                    family: (*family).to_string(),
                    stage: (*stage).to_string(),
                    limit: 100,
                    ..Default::default()
                })
                .collect(),
            ..Default::default()
        }
    }

    /// A daemon too old to report limits by family is not told it has none.
    #[test]
    fn prefix_bound_checks_need_a_daemon_that_reports_limits() {
        let mut ebgp = bound_peer(&["l2vpn_evpn"], &[]);
        let mut ibgp = ebgp.clone();
        ibgp.config.as_mut().unwrap().remote_asn = 65001;
        assert!(inbound_prefix_bound_check("10.0.0.2", &ebgp, Some(65001)).is_some());
        assert!(evpn_inbound_prefix_bound_check("10.0.0.3", &ibgp, Some(65001), None).is_some());
        ebgp.reconnect_in_seconds = None;
        ibgp.reconnect_in_seconds = None;
        assert!(inbound_prefix_bound_check("10.0.0.2", &ebgp, Some(65001)).is_none());
        assert!(evpn_inbound_prefix_bound_check("10.0.0.3", &ibgp, Some(65001), None).is_none());
    }

    /// The warning detail for an eBGP peer, or `None` when it passes.
    fn bound_warning(neighbor: &crate::proto::NeighborState) -> Option<String> {
        inbound_prefix_bound_check("10.0.0.2", neighbor, Some(65001)).map(|check| {
            assert_eq!(check.name, "peer.10.0.0.2.inbound_prefix_bound");
            assert_eq!(check.status, CheckStatus::Warn);
            check.detail
        })
    }

    const VPN_PEER: [&str; 2] = ["ipv4_unicast", "l3vpn_ipv4_unicast"];
    const DUAL_STACK_PEER: [&str; 2] = ["ipv4_unicast", "ipv6_unicast"];

    #[test]
    fn inbound_prefix_bound_warns_on_vpn_only_bound_for_dual_family_peer() {
        let detail = bound_warning(&bound_peer(
            &VPN_PEER,
            &[("l3vpn_ipv4_unicast", "accepted")],
        ))
        .expect("the negotiated IPv4 unicast feed is unbounded");
        assert!(
            detail.contains(
                "negotiated families ipv4_unicast (max_prefixes_ipv4_unicast or max_prefixes_received_ipv4_unicast);"
            ),
            "{detail}"
        );
        assert!(detail.contains("aggregate max_prefixes"), "{detail}");
    }

    #[test]
    fn inbound_prefix_bound_warns_on_unicast_only_bound_for_vpn_peer() {
        let detail = bound_warning(&bound_peer(&VPN_PEER, &[("ipv4_unicast", "accepted")]))
            .expect("the negotiated VPN family is unbounded");
        assert!(
            detail.contains(
                "negotiated families l3vpn_ipv4_unicast (max_prefixes_l3vpn_ipv4_unicast);"
            ),
            "{detail}"
        );
    }

    #[test]
    fn inbound_prefix_bound_warns_on_ipv4_only_row_for_dual_stack_peer() {
        let detail = bound_warning(&bound_peer(
            &DUAL_STACK_PEER,
            &[("ipv4_unicast", "accepted")],
        ))
        .expect("the negotiated IPv6 unicast feed is unbounded");
        assert!(
            detail.contains(
                "negotiated families ipv6_unicast (max_prefixes_ipv6_unicast or max_prefixes_received_ipv6_unicast);"
            ),
            "{detail}"
        );
    }

    #[test]
    fn inbound_prefix_bound_ignores_discard_only_vpn_flowspec() {
        // Received VPN FlowSpec is discarded (ADR-0146): no bound applies.
        for (vpn, global) in [
            ("l3vpn_ipv4_flowspec", "ipv4_flowspec"),
            ("l3vpn_ipv6_flowspec", "ipv6_flowspec"),
        ] {
            let mut peer = bound_peer(
                &["ipv4_unicast", global, vpn],
                &[("ipv4_unicast", "accepted"), (global, "accepted")],
            );
            assert_eq!(bound_warning(&peer), None, "{vpn}");
            assert_eq!(bound_warning(&bound_peer(&[vpn], &[])), None, "{vpn}");

            peer.inbound_prefix_limits.pop();
            let detail =
                bound_warning(&peer).expect("retained global FlowSpec still needs a bound");
            assert!(detail.contains(global), "{detail}");
            assert!(!detail.contains(vpn), "{detail}");
        }
    }

    #[test]
    fn inbound_prefix_bound_names_the_unbounded_linkstate_safi() {
        let families = ["linkstate", "linkstate_vpn"];
        for (missing, bounded) in [(families[0], families[1]), (families[1], families[0])] {
            let detail = bound_warning(&bound_peer(&families, &[(bounded, "accepted")]))
                .expect("each SAFI needs its own bound in block mode");
            assert!(
                detail.contains(&format!(
                    "negotiated families {missing} (max_prefixes_{missing});"
                )),
                "{detail}"
            );
            assert!(detail.contains("only outside block mode"), "{detail}");
        }
        assert_eq!(
            bound_warning(&bound_peer(
                &families,
                &[("linkstate", "accepted"), ("linkstate_vpn", "accepted")]
            )),
            None
        );
    }

    #[test]
    fn inbound_prefix_bound_passes_with_aggregate_or_every_family_bound() {
        // The aggregate covers every negotiated family.
        assert_eq!(
            bound_warning(&bound_peer(&VPN_PEER, &[("aggregate", "accepted")])),
            None
        );
        assert_eq!(
            bound_warning(&bound_peer(&["linkstate"], &[("aggregate", "accepted")])),
            None
        );
        assert_eq!(
            bound_warning(&bound_peer(&DUAL_STACK_PEER, &[("aggregate", "accepted")])),
            None
        );
        // A per-family bound on every negotiated family passes, through
        // accepted rows or received-only rows.
        assert_eq!(
            bound_warning(&bound_peer(
                &VPN_PEER,
                &[
                    ("ipv4_unicast", "accepted"),
                    ("l3vpn_ipv4_unicast", "accepted")
                ]
            )),
            None
        );
        assert_eq!(
            bound_warning(&bound_peer(
                &DUAL_STACK_PEER,
                &[("ipv4_unicast", "received"), ("ipv6_unicast", "received")]
            )),
            None
        );
        assert_eq!(
            bound_warning(&bound_peer(
                &DUAL_STACK_PEER,
                &[("ipv4_unicast", "accepted"), ("ipv6_unicast", "accepted")]
            )),
            None
        );
        // With every family unbounded, the detail still names each key.
        let detail = bound_warning(&bound_peer(&DUAL_STACK_PEER, &[])).unwrap();
        for key in [
            "max_prefixes",
            "max_prefixes_ipv4_unicast",
            "max_prefixes_ipv6_unicast",
            "max_prefixes_received_ipv4_unicast",
            "max_prefixes_received_ipv6_unicast",
        ] {
            assert!(detail.contains(key), "{detail}");
        }
    }

    fn unnumbered_evidence(metrics: Option<&str>) -> UnnumberedEvidence<'_> {
        UnnumberedEvidence {
            ra_interval_secs: 10,
            router_advertisements: true,
            daemon_started_unix: Some(1_000),
            metrics,
        }
    }

    /// ADR-0142 doctor findings: a missing interface fails, a down link
    /// warns, discovery warns with the FRR hints only after three RA
    /// intervals, a bound neighbor gets no discovery finding, and a second
    /// router on the link warns.
    #[test]
    fn interface_only_checks_report_discovery_and_conflicts() {
        let checks = |discovery, last_event, evidence: &UnnumberedEvidence<'_>, now| {
            interface_only_checks("swp1", discovery, "", None, None, last_event, evidence, now)
                .into_iter()
                .map(|check| (check.name, check.status, check.detail))
                .collect::<Vec<_>>()
        };
        let quiet = unnumbered_evidence(None);
        let missing = checks("interface_missing", None, &quiet, 2_000);
        assert_eq!(missing[0].1, CheckStatus::Fail);
        assert_eq!(missing[0].0, "interface_only.swp1.discovery");
        assert_eq!(
            checks("link_down", None, &quiet, 2_000)[0].1,
            CheckStatus::Warn
        );
        // Mutation-red: warning at once flags every link that just came up.
        let early = checks("awaiting_discovery", Some(1_995), &quiet, 2_000);
        assert_eq!(early[0].1, CheckStatus::Ok, "{early:?}");
        let undated = UnnumberedEvidence {
            daemon_started_unix: None,
            ..unnumbered_evidence(None)
        };
        for event in [None, Some(2_001)] {
            let unknown = checks("awaiting_discovery", event, &undated, 2_000);
            assert_eq!(unknown[0].1, CheckStatus::Warn);
            assert!(unknown[0].2.contains("unknown duration"));
            assert!(!unknown[0].2.contains("three RA intervals"), "{unknown:?}");
        }
        let late = checks("awaiting_discovery", Some(1_900), &quiet, 2_000);
        assert_eq!(late[0].1, CheckStatus::Warn);
        assert!(late[0].2.contains("no bgp ipv6-auto-ra"), "{late:?}");
        assert!(late[0].2.contains("v6only"), "{late:?}");
        assert!(!late[0].2.contains("router_advertisements = false"));
        let silent = UnnumberedEvidence {
            router_advertisements: false,
            ..unnumbered_evidence(None)
        };
        assert!(
            checks("awaiting_discovery", None, &silent, 2_000)[0]
                .2
                .contains("router_advertisements = false")
        );
        assert_eq!(checks("bound", None, &quiet, 2_000), []);
        let refused = |last_error| {
            interface_only_checks(
                "swp1",
                "awaiting_discovery",
                last_error,
                None,
                None,
                Some(1_900),
                &quiet,
                2_000,
            )
        };
        let bmp = refused("bmp_identity_conflict: learned address fe80::2 refused, held by swp2");
        assert_eq!(bmp.len(), 1, "the refusal replaces the discovery hints");
        assert_eq!(
            (bmp[0].name.as_str(), bmp[0].status),
            ("interface_only.swp1.bmp", CheckStatus::Warn)
        );
        assert!(bmp[0].detail.contains("on_identity_conflict"));
        let feature = refused("shared_address_feature: learned address fe80::2 refused, BFD");
        assert_eq!(feature[0].name, "interface_only.swp1.admission");
        // Another last error (a held max-prefix shutdown) is not a refusal.
        assert_eq!(
            refused("max prefix exceeded")[0].name,
            "interface_only.swp1.discovery"
        );

        let metrics = "bgp_unnumbered_ra_conflicts_total{peer=\"interface:swp1\"} 2\n\
                       bgp_unnumbered_ra_socket_open_failures_total 3\n";
        let conflicted = unnumbered_evidence(Some(metrics));
        let bound = checks("bound", None, &conflicted, 2_000);
        assert_eq!(bound.len(), 1);
        assert_eq!(bound[0].0, "interface_only.swp1.multiple_routers");
        assert!(bound[0].2.contains("2 times"), "{bound:?}");
        assert_eq!(
            interface_only_checks("swp2", "bound", "", None, None, None, &conflicted, 2_000).len(),
            0
        );
        let socket = ra_socket_check(&conflicted).unwrap();
        assert_eq!(
            (socket.name.as_str(), socket.status),
            ("unnumbered.ra_socket", CheckStatus::Warn)
        );
        assert!(ra_socket_check(&quiet).is_none());
    }

    /// An unbound interface-only neighbor held by a latch names the latch and
    /// the enable command instead of promising the session starts with the
    /// link; a bound one is left to the peer checks.
    #[test]
    fn interface_only_checks_name_a_held_latch() {
        let quiet = unnumbered_evidence(None);
        let latched = |discovery, admin_state, last_event| {
            interface_only_checks(
                "swp1",
                discovery,
                "max prefix exceeded",
                Some(admin_state),
                None,
                last_event,
                &quiet,
                2_000,
            )
        };
        let down = latched("link_down", "max_prefix_latched", Some(1_000));
        let session = down
            .iter()
            .find(|check| check.name == "interface_only.swp1.session")
            .unwrap_or_else(|| panic!("no latch check: {down:?}"));
        assert_eq!(session.status, CheckStatus::Fail, "{session:?}");
        assert!(
            session
                .detail
                .contains("latched down after max-prefix shutdown")
        );
        assert!(
            session
                .detail
                .contains("Once a peer address is bound on the link"),
            "{session:?}"
        );
        assert!(session.detail.contains("`rbgp neighbor swp1 enable`"));
        assert!(
            down.iter()
                .all(|check| !check.detail.contains("the session starts when it comes up")),
            "{down:?}"
        );
        let waiting = latched("awaiting_discovery", "session_crash_latched", Some(1_995));
        assert_eq!(waiting[0].name, "interface_only.swp1.session");
        assert_eq!(waiting[0].status, CheckStatus::Warn, "{waiting:?}");
        assert!(waiting[0].detail.contains("repeated session task crashes"));
        let secret = interface_only_checks(
            "swp1",
            "awaiting_discovery",
            "token=must-not-escape",
            Some("session_crash_latched"),
            None,
            Some(1_000),
            &quiet,
            2_000,
        );
        let session = secret
            .iter()
            .find(|check| check.name == "interface_only.swp1.session")
            .unwrap_or_else(|| panic!("no latch check: {secret:?}"));
        assert!(session.detail.contains("[REDACTED]"), "{session:?}");
        assert!(!session.detail.contains("must-not-escape"), "{session:?}");
        assert!(
            latched("bound", "max_prefix_latched", Some(1_000))
                .iter()
                .all(|check| check.name != "interface_only.swp1.session")
        );
        // An enabled neighbor keeps the link-down promise.
        let enabled = latched("link_down", "enabled", Some(1_000));
        assert_eq!(enabled.len(), 1, "{enabled:?}");
        assert!(
            enabled[0]
                .detail
                .contains("the session starts when it comes up")
        );
    }

    #[test]
    fn interface_only_admin_holds_name_the_state_and_suppress_the_link_promise() {
        let quiet = unnumbered_evidence(None);
        for (admin_state, error, want_status, want_text) in [
            (
                "operator_disabled",
                "",
                CheckStatus::Ok,
                "administratively disabled by operator",
            ),
            (
                "config_admin_down",
                "",
                CheckStatus::Ok,
                "administratively disabled by config admin_down",
            ),
            (
                "max_prefix_latched",
                "max prefix exceeded",
                CheckStatus::Fail,
                "latched down after max-prefix shutdown",
            ),
            (
                "session_crash_latched",
                "session task crashed",
                CheckStatus::Fail,
                "latched down after repeated session task crashes",
            ),
        ] {
            for discovery in ["link_down", "awaiting_discovery"] {
                let checks = interface_only_checks(
                    "swp1",
                    discovery,
                    error,
                    Some(admin_state),
                    None,
                    Some(1_000),
                    &quiet,
                    2_000,
                );
                let session = checks
                    .iter()
                    .find(|check| check.name == "interface_only.swp1.session")
                    .unwrap_or_else(|| {
                        panic!("{admin_state} {discovery}: no session check: {checks:?}")
                    });
                assert_eq!(
                    session.status, want_status,
                    "{admin_state} {discovery}: {session:?}"
                );
                assert!(
                    session.detail.contains(want_text),
                    "{admin_state} {discovery}: {}",
                    session.detail
                );
                assert!(
                    checks
                        .iter()
                        .all(|check| !check.detail.contains("the session starts when it comes up")),
                    "{admin_state} {discovery}: {checks:?}"
                );
            }
        }

        // An older daemon or an unknown reported state does not promise a
        // start on link-up; only reported `enabled` does.
        for admin_state in [None, Some("some_future_state")] {
            let unspecified = interface_only_checks(
                "swp1",
                "link_down",
                "",
                admin_state,
                None,
                Some(1_000),
                &quiet,
                2_000,
            );
            let discovery = unspecified
                .iter()
                .find(|check| check.name == "interface_only.swp1.discovery")
                .unwrap_or_else(|| panic!("{admin_state:?}: {unspecified:?}"));
            assert_eq!(discovery.status, CheckStatus::Warn);
            assert!(
                discovery
                    .detail
                    .contains("the link is down (carrier or admin)"),
                "{admin_state:?}: {}",
                discovery.detail
            );
            assert!(
                !discovery
                    .detail
                    .contains("the session starts when it comes up"),
                "{admin_state:?}: {}",
                discovery.detail
            );
        }

        // A bound interface-only neighbor is checked as a peer: the
        // interface-only session check must not duplicate that hold.
        for admin_state in ["operator_disabled", "config_admin_down"] {
            let bound = interface_only_checks(
                "swp1",
                "bound",
                "",
                Some(admin_state),
                None,
                Some(1_000),
                &quiet,
                2_000,
            );
            assert!(
                bound
                    .iter()
                    .all(|check| check.name != "interface_only.swp1.session"),
                "{admin_state}: {bound:?}"
            );
        }
    }

    /// A max-prefix restart countdown is a timed hold, as for any peer: it
    /// stays yellow however long the countdown and never asks for an enable,
    /// while a session-crash latch still wins over a countdown.
    #[test]
    fn interface_only_timed_max_prefix_restart_stays_yellow() {
        let quiet = unnumbered_evidence(None);
        let held = |admin_state, remaining| {
            interface_only_checks(
                "swp1",
                "link_down",
                "max prefix exceeded",
                Some(admin_state),
                Some(remaining),
                Some(1_000),
                &quiet,
                2_000,
            )
        };
        let timed = held("max_prefix_latched", 600_000);
        let session = timed
            .iter()
            .find(|check| check.name == "interface_only.swp1.session")
            .unwrap_or_else(|| panic!("no hold check: {timed:?}"));
        assert_eq!(session.status, CheckStatus::Warn, "{session:?}");
        assert!(session.detail.contains("600000ms remaining"), "{session:?}");
        assert!(!session.detail.contains("enable"), "{session:?}");
        assert!(
            timed
                .iter()
                .all(|check| !check.detail.contains("the session starts when it comes up")),
            "{timed:?}"
        );
        let crashed = held("session_crash_latched", 600_000);
        assert_eq!(crashed[0].name, "interface_only.swp1.session");
        assert_eq!(crashed[0].status, CheckStatus::Fail, "{crashed:?}");
        assert!(crashed[0].detail.contains("`rbgp neighbor swp1 enable`"));
    }

    #[test]
    fn last_event_on_interface_takes_the_latest_retained_event() {
        let events = [
            serde_json::json!({"peer_address": "fe80::2%swp1", "timestamp": "100"}),
            serde_json::json!({"peer_address": "fe80::3%swp1", "timestamp": "300"}),
            serde_json::json!({"peer_address": "fe80::2%swp2", "timestamp": "900"}),
            serde_json::json!({"peer_address": "10.0.0.1", "timestamp": "999"}),
        ];
        assert_eq!(last_event_on_interface(&events, "swp1"), Some(300));
        assert_eq!(last_event_on_interface(&events, "swp3"), None);
    }

    /// ADR-0112 doctor contract, all four dispositions in one place.
    ///
    /// Load-bearing three ways: warning on the compatibility default would
    /// turn every current deployment yellow; passing an enabled missing
    /// direction would hide the exact configuration error this feature
    /// exists to surface; and passing `unknown` would report "no problem"
    /// from a daemon that reported nothing at all.
    #[test]
    fn rfc8212_policy_check_separates_default_missing_and_unknown() {
        use crate::proto::Rfc8212PolicyStatus as S;

        let not_required =
            rfc8212_policy_check("10.0.0.1", S::NotRequired as i32, S::NotRequired as i32);
        assert_eq!(not_required.name, "peer.10.0.0.1.rfc8212_policy");
        assert_eq!(not_required.status, CheckStatus::Ok);
        assert!(not_required.detail.contains("not required"));

        let present = rfc8212_policy_check("10.0.0.1", S::Present as i32, S::Present as i32);
        assert_eq!(present.status, CheckStatus::Ok);

        let missing_export = rfc8212_policy_check("10.0.0.2", S::Present as i32, S::Missing as i32);
        assert_eq!(missing_export.status, CheckStatus::Fail);
        assert!(
            missing_export.detail.contains("export")
                && !missing_export.detail.contains("import and export"),
            "the failing direction must be named: {}",
            missing_export.detail
        );

        let missing_both = rfc8212_policy_check("10.0.0.3", S::Missing as i32, S::Missing as i32);
        assert_eq!(missing_both.status, CheckStatus::Fail);
        assert!(missing_both.detail.contains("import and export"));

        // Zero is what a daemon that predates the field sends.
        let unknown = rfc8212_policy_check("10.0.0.4", 0, 0);
        assert_eq!(unknown.status, CheckStatus::Warn);
        assert!(unknown.detail.contains("unknown"));
    }

    /// Load-bearing mutation proof: weakening the retained-age threshold,
    /// or treating every retained timestamp as merely unknown, makes the
    /// genuinely old transition assertion red.
    #[test]
    fn peer_stuck_in_connect_past_threshold_is_red_with_duration() {
        let now = 1_000_000;
        let transitioned = now - (4 * 3600 + 12 * 60); // 4h12m ago
        let checks = peer_checks(
            "10.0.0.2",
            "10.0.0.2",
            "Connect",
            false,
            None,
            false,
            "",
            0,
            0,
            retained_session_evidence(Some(transitioned), None),
            now,
            "",
            None,
        );
        assert_eq!(checks.len(), 1);
        assert!(checks[0].status == CheckStatus::Fail);
        assert!(
            checks[0].detail.contains("in Connect for 04:12:00"),
            "{}",
            checks[0].detail
        );
    }

    #[test]
    fn peer_in_connect_just_after_transition_is_warn_not_red() {
        let now = 1_000_000;
        let checks = peer_checks(
            "10.0.0.2",
            "10.0.0.2",
            "Connect",
            false,
            None,
            false,
            "",
            0,
            0,
            retained_session_evidence(Some(now - STUCK_PEER_SECS + 1), None),
            now,
            "",
            None,
        );
        assert!(checks[0].status == CheckStatus::Warn);
    }

    /// LAN-668 destructive red proof: removing the retained disabled branch
    /// makes the session assertion red. Slow-peer and flap checks remain
    /// independently present instead of being swallowed by that verdict.
    #[test]
    fn administratively_disabled_peer_is_green_without_hiding_other_checks() {
        let now = 1_000_000;
        let checks = peer_checks(
            "10.0.0.2",
            "10.0.0.2",
            "Idle",
            false,
            None,
            true,
            "",
            0,
            FLAP_REPORT_THRESHOLD,
            retained_session_evidence_with_admin(
                Some(1),
                Some(now - 30),
                Some(RetainedAdminState::Disabled),
            ),
            now,
            "",
            None,
        );

        assert_eq!(checks.len(), 3);
        assert_eq!(checks[0].status, CheckStatus::Ok);
        assert!(
            checks[0]
                .detail
                .contains("administratively disabled (state Idle)")
        );
        assert_eq!(checks[1].name, "peer.10.0.0.2.slow_peer");
        assert_eq!(checks[1].status, CheckStatus::Warn);
        assert_eq!(checks[2].name, "peer.10.0.0.2.flaps");
        assert_eq!(checks[2].status, CheckStatus::Fail);
        assert!(checks[2].detail.contains("session loss 00:00:30 ago"));
    }

    /// LAN-668 destructive red proof: a later retained `PeerEnabled` must
    /// supersede disabled intent. Treating any historical disable as current
    /// would incorrectly turn this genuinely old Active session green.
    #[test]
    fn enabled_peer_stuck_in_active_remains_red() {
        let checks = peer_checks(
            "10.0.0.2",
            "10.0.0.2",
            "Active",
            false,
            None,
            false,
            "",
            0,
            0,
            retained_session_evidence_with_admin(Some(1), None, Some(RetainedAdminState::Enabled)),
            1_000_000,
            "",
            None,
        );

        assert_eq!(checks.len(), 1);
        assert_eq!(checks[0].status, CheckStatus::Fail);
        assert!(checks[0].detail.contains("in Active"));
    }

    /// Load-bearing mutation proof: changing the missing-timestamp branch
    /// back to `Fail` makes the status assertion red. The bounded fleet
    /// history cannot establish how long this peer has been in Connect.
    #[test]
    fn peer_in_connect_with_no_retained_transition_warns_age_unknown() {
        let checks = peer_checks(
            "10.0.0.2",
            "10.0.0.2",
            "Connect",
            false,
            None,
            false,
            "",
            0,
            0,
            retained_session_evidence(None, None),
            1_000_000,
            "",
            None,
        );
        assert!(checks[0].status == CheckStatus::Warn);
        assert!(checks[0].detail.contains("unknown duration"));
        assert!(checks[0].detail.contains("bounded 256-event fleet history"));
    }

    #[test]
    fn future_loss_is_unknown_not_absent() {
        let checks = peer_checks(
            "10.0.0.2",
            "10.0.0.2",
            "Connect",
            false,
            None,
            false,
            "",
            0,
            FLAP_REPORT_THRESHOLD,
            retained_session_evidence(Some(101), Some(101)),
            100,
            "",
            None,
        );
        assert!(checks[1].detail.contains("unknown"), "{}", checks[1].detail);
        assert!(
            checks[0].detail.contains("unknown duration"),
            "{}",
            checks[0].detail
        );
    }

    /// Load-bearing mutation proof: making every daemon-lifetime count red
    /// again changes this warning to failure despite no retained recent loss.
    #[test]
    fn lifetime_flap_count_without_recent_loss_warns() {
        let checks = peer_checks(
            "10.0.0.2",
            "10.0.0.2",
            "Established",
            false,
            None,
            false,
            "",
            60,
            FLAP_REPORT_THRESHOLD,
            retained_session_evidence(None, None),
            1_000_000,
            "",
            None,
        );
        assert_eq!(checks.len(), 2);
        assert!(checks[1].status == CheckStatus::Warn);
        assert!(checks[1].detail.contains("during this daemon lifetime"));
        assert!(
            checks[1]
                .detail
                .contains("is retained in the bounded history")
        );
    }

    /// Load-bearing mutation proof: removing the recent-loss correlation,
    /// or downgrading its branch to warning, makes the red assertion fail.
    #[test]
    fn lifetime_flap_count_with_recent_retained_loss_is_red() {
        let now = 1_000_000;
        let checks = peer_checks(
            "10.0.0.2",
            "10.0.0.2",
            "Established",
            false,
            None,
            false,
            "",
            60,
            FLAP_REPORT_THRESHOLD,
            retained_session_evidence(Some(now - 30), Some(now - 30)),
            now,
            "",
            None,
        );
        assert_eq!(checks.len(), 2);
        assert!(checks[1].status == CheckStatus::Fail);
        assert!(checks[1].detail.contains("session loss 00:00:30 ago"));
    }

    #[test]
    fn outbound_registration_version_support_is_conservative() {
        for version in [
            "0.50.0",
            "0.50.1",
            "0.50.1-rc.1",
            "0.72.0",
            "1.0.0-rc.1",
            "1.0.0-0.a-b.x01",
            "1.0.0-rc.1+build.7",
            "1.0.0",
        ] {
            assert!(supports_outbound_registration(Some(version)), "{version}");
        }
        for version in [
            None,
            Some(""),
            Some("0.49.99"),
            Some("0.45.0"),
            Some("0.50"),
            Some("0.50.0.1"),
            Some("v0.50.0"),
            Some("0.50.0-rc1"),
            Some("0.49.0-rc.1"),
            Some("1.0.0-"),
            Some("1.0.0-rc..1"),
            Some("1.0.0-.rc"),
            Some("1.0.0-rc."),
            Some("1.0.0-rc.01"),
            Some("1.0.0-rc_1"),
            Some("1.0-rc.1"),
            Some("0.72.0+custom"),
            Some("+1.0.0"),
            Some("1..0"),
            Some("18446744073709551616.0.0"),
        ] {
            assert!(!supports_outbound_registration(version), "{version:?}");
        }
    }

    #[test]
    fn outbound_registration_advisory_requires_current_old_established_snapshot() {
        for (state, stale, group, uptime, expected) in [
            ("Established", false, "", 301, true),
            ("Established", false, "", 300, false),
            ("Established", false, "", 0, false),
            ("Established", false, "group:0", 3600, false),
            (
                "Established",
                false,
                "private:policy_peer_context",
                3600,
                false,
            ),
            ("Established", true, "", 3600, false),
            ("Idle", false, "", 3600, false),
        ] {
            // Daemon-side evidence never creates or suppresses the advisory.
            for evidence in [None, Some((0, 0)), Some((1, 4000))] {
                let outbound = outbound_registration_check(
                    "fe80::1%eth0",
                    state,
                    stale,
                    group,
                    uptime,
                    Some("0.50.0"),
                    evidence,
                );
                assert_eq!(
                    outbound.is_some(),
                    expected,
                    "{state} {stale} {group} {uptime} {evidence:?}"
                );
                if let Some(check) = outbound {
                    assert_eq!(check.name, "peer.fe80::1%eth0.outbound");
                    assert_eq!(check.status, CheckStatus::Warn);
                    assert!(check.detail.contains("Established for 00:05:01"));
                }
            }
        }
    }

    #[test]
    fn outbound_registration_advisory_reports_the_daemon_side_wait() {
        let detail = |evidence| {
            outbound_registration_check(
                "10.0.0.2",
                "Established",
                false,
                "",
                3600,
                Some("0.50.0"),
                evidence,
            )
            .unwrap()
            .detail
        };
        assert!(detail(None).contains("absent in this snapshot (absence duration unknown)"));
        let pending = detail(Some((2, 420)));
        assert!(
            pending.contains("doctor's earlier metrics read counted 2 Established session(s) awaiting registration, the oldest for 00:07:00)"),
            "{pending}"
        );
        assert!(!pending.contains("duration unknown"));
        assert!(!pending.contains("bounds this peer"), "{pending}");
        let none = detail(Some((0, 0)));
        assert!(
            none.contains("doctor's earlier metrics read counted no Established session awaiting registration)"),
            "{none}"
        );
        assert!(!none.contains("duration unknown"));
        assert!(!none.contains("completed"), "{none}");
        let old = outbound_registration_check(
            "10.0.0.2",
            "Established",
            false,
            "",
            3600,
            Some("0.45.0"),
            Some((2, 420)),
        )
        .unwrap();
        assert!(old.detail.contains("outbound registration is unknown"));
    }

    #[test]
    fn registration_wait_evidence_needs_both_gauges() {
        let both = "bgp_rib_outbound_registration_pending_peers 2\n\
                    bgp_rib_outbound_registration_pending_oldest_seconds 301\n";
        assert_eq!(registration_wait_evidence(Some(both)), Some((2, 301)));
        assert_eq!(registration_wait_evidence(None), None);
        assert_eq!(
            registration_wait_evidence(Some("bgp_rib_outbound_registration_pending_peers 2\n")),
            None
        );
        // A same-prefix family is not the gauge.
        assert_eq!(
            registration_wait_evidence(Some(
                "bgp_rib_outbound_registration_pending_peers_x 2\n\
                 bgp_rib_outbound_registration_pending_oldest_seconds 301\n"
            )),
            None
        );
    }

    #[test]
    fn bmp_switch_pending_check_reports_pending_and_settled() {
        assert!(bmp_switch_pending_check(None).is_none());
        assert!(bmp_switch_pending_check(Some("")).is_none());
        assert!(
            bmp_switch_pending_check(Some("bmp_switch_pending_total 1\n")).is_none(),
            "a lookalike family is not the gauge"
        );

        let pending = bmp_switch_pending_check(Some("bmp_switch_pending 1\n")).unwrap();
        assert_eq!(pending.name, "bmp.switch_pending");
        assert_eq!(pending.status, CheckStatus::Warn);
        assert!(
            pending.detail.contains("still being applied"),
            "{}",
            pending.detail
        );
        assert!(
            pending.detail.contains("bmp_switch_pending"),
            "{}",
            pending.detail
        );

        let settled = bmp_switch_pending_check(Some("bmp_switch_pending 0\n")).unwrap();
        assert_eq!(settled.name, "bmp.switch_pending");
        assert_eq!(settled.status, CheckStatus::Ok);
        assert!(
            settled
                .detail
                .contains("no live BMP collector switch is pending"),
            "{}",
            settled.detail
        );

        for malformed in [
            "bmp_switch_pending nope\n",
            "bmp_switch_pending 1 2 3\n",
            "bmp_switch_pending 1\nbmp_switch_pending 0\n",
        ] {
            let check = bmp_switch_pending_check(Some(malformed)).unwrap();
            assert_eq!(check.status, CheckStatus::Warn, "{malformed:?}");
            assert!(check.detail.contains("malformed"), "{}", check.detail);
        }
    }

    #[test]
    fn stale_peer_is_warn() {
        let checks = peer_checks(
            "10.0.0.2",
            "10.0.0.2",
            "Stale",
            true,
            None,
            false,
            "",
            0,
            0,
            retained_session_evidence_with_admin(Some(1), None, Some(RetainedAdminState::Disabled)),
            1_000_000,
            "",
            None,
        );
        // LAN-668 red proof: retained disabled intent must not turn a stale
        // timeout placeholder green.
        assert!(checks[0].status == CheckStatus::Warn);
        assert!(checks[0].detail.contains("stale"));
    }

    /// Load-bearing mutation proof: deleting the `if slow_peer` branch removes
    /// the named warning, while treating every slow peer as isolated changes
    /// the exact remediation for this ordinary update group.
    #[test]
    fn established_slow_peer_warns_with_queue_remediation() {
        let expected = r#"peer 10.0.0.2 is flagged slow: outbound queue persistently backlogged; inspect bgp_peer_outbound_queue_depth{peer="10.0.0.2"} with `rbgp metrics` and enable slow_peer_isolation for chronic single-peer lag"#;
        let checks = peer_checks(
            "10.0.0.2",
            "10.0.0.2",
            "Established",
            false,
            None,
            true,
            "group:7",
            3600,
            0,
            retained_session_evidence(None, None),
            1_000_000,
            "",
            None,
        );

        assert_eq!(checks.len(), 2);
        assert!(checks[0].status == CheckStatus::Ok);
        assert_eq!(checks[1].name, "peer.10.0.0.2.slow_peer");
        assert!(checks[1].status == CheckStatus::Warn);
        assert_eq!(checks[1].detail, expected);

        let ungrouped = peer_checks(
            "10.0.0.2",
            "10.0.0.2",
            "Established",
            false,
            None,
            true,
            "",
            3600,
            0,
            retained_session_evidence(None, None),
            1_000_000,
            "",
            None,
        );
        assert_eq!(ungrouped[1].detail, expected);

        // An interface-only neighbor's series name its interface, not its
        // learned endpoint. Mutation-red: selecting by the check identity.
        let fabric = peer_checks(
            "fe80::2%swp1",
            "interface:swp1",
            "Established",
            false,
            None,
            true,
            "",
            3600,
            0,
            retained_session_evidence(None, None),
            1_000_000,
            "",
            None,
        );
        assert!(
            fabric[1]
                .detail
                .contains(r#"bgp_peer_outbound_queue_depth{peer="interface:swp1"}"#),
            "{}",
            fabric[1].detail
        );
    }

    #[test]
    fn low_nofile_soft_limit_is_red_with_context_advice() {
        let check = nofile_check(42, 1024, 524_288, "systemd");
        assert!(check.status == CheckStatus::Fail);
        assert!(check.detail.contains("soft 1024"));
        assert!(check.detail.contains("LimitNOFILE"), "{}", check.detail);
        let container = nofile_check(42, 1024, 524_288, "container");
        assert!(container.detail.contains("ulimit"), "{}", container.detail);
        assert!(nofile_check(42, 4096, 524_288, "unknown").status == CheckStatus::Ok);
    }

    /// Subprocess fixture: two independently limited UDS peers, deliberately
    /// named rustbgpd so the former host-wide discovery would select both.
    #[cfg(target_os = "linux")]
    #[test]
    fn local_identity_fixture() {
        let Some(socket) = std::env::var_os("RUSTBGPD_DOCTOR_IDENTITY_SOCKET") else {
            return;
        };
        fs::write("/proc/self/comm", "rustbgpd").unwrap();
        let path = PathBuf::from(socket);
        if std::env::var_os("RUSTBGPD_DOCTOR_FULL_TABLE").is_some() {
            let _listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
            let mut files = Vec::new();
            loop {
                match fs::File::open("/dev/null") {
                    Ok(file) => files.push(file),
                    Err(error) => {
                        assert_eq!(error.raw_os_error(), Some(nix::libc::EMFILE));
                        break;
                    }
                }
            }
            fs::rename(&path, path.with_extension("ready")).unwrap();
            loop {
                std::thread::park();
            }
        }
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap()
            .block_on(async {
                let _server = crate::test_support::spawn_mock_uds_server(&path, None).await;
                fs::write(path.with_extension("ready"), "ready").unwrap();
                std::future::pending::<()>().await;
            });
    }

    #[cfg(target_os = "linux")]
    struct IdentityFixture(std::process::Child);

    #[cfg(target_os = "linux")]
    impl Drop for IdentityFixture {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }

    #[cfg(target_os = "linux")]
    async fn spawn_identity_fixture(path: &Path, nofile: u64, full: bool) -> IdentityFixture {
        let _ = fs::remove_file(path.with_extension("ready"));
        let mut command = std::process::Command::new("sh");
        if full {
            command.env("RUSTBGPD_DOCTOR_FULL_TABLE", "1");
        }
        let child = command
            .args(["-c", "ulimit -n \"$1\" || exit 1; exec \"$2\" --exact commands::doctor::tests::local_identity_fixture --nocapture", "doctor-identity-fixture"])
            .arg(nofile.to_string())
            .arg(std::env::current_exe().unwrap())
            .env("RUSTBGPD_DOCTOR_IDENTITY_SOCKET", path)
            .stdout(std::process::Stdio::null())
            .spawn().unwrap();
        let mut fixture = IdentityFixture(child);
        tokio::time::timeout(Duration::from_secs(5), async {
            while !path.with_extension("ready").exists() {
                assert!(
                    fixture.0.try_wait().unwrap().is_none(),
                    "identity fixture exited before binding"
                );
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        fixture
    }

    #[test]
    fn the_config_directory_check_follows_the_write_and_confirm_rules() {
        let status = "Uid:\t999\t999\t999\t999\nGid:\t998\t998\t998\t998\nGroups:\t50 60 \n";
        let daemon = DaemonWriter::from_status(status).unwrap();
        assert_eq!((daemon.uid, daemon.gid), (999, 998));
        assert_eq!(daemon.groups, [50, 60]);
        let check = |path: &str, facts, read_only| {
            let check = config_dir_write_check(Path::new(path), facts, read_only, &daemon);
            assert_eq!(check.name, "config_dir.writable");
            (check.status, check.detail)
        };
        let dir = "/etc/rustbgpd";
        assert_eq!(check(dir, (999, 998, 0o755), false).0, CheckStatus::Ok);
        for (facts, reason, command) in [
            ((0, 0, 0o755), "cannot write", "sudo chown 999:998"),
            ((999, 998, 0o555), "cannot write", "sudo chmod u+wx"),
            ((0, 60, 0o755), "cannot write", "sudo chown 999:998"),
            (
                (0, 60, 0o775),
                "--confirm-id` refuses",
                "sudo chown 999:998 '/etc/rustbgpd' && sudo chmod go-w",
            ),
            (
                (0, 0, 0o575),
                "cannot write",
                "sudo chown 999:998 '/etc/rustbgpd' && sudo chmod u+wx,go-w",
            ),
            (
                (999, 998, 0o775),
                "--confirm-id` refuses",
                "sudo chmod go-w",
            ),
        ] {
            let (status, detail) = check(dir, facts, false);
            assert_eq!(status, CheckStatus::Warn, "{detail}");
            assert!(detail.contains(reason), "{detail}");
            assert!(
                detail.contains(&format!("run `{command} '/etc/rustbgpd'`")),
                "{detail}"
            );
        }
        for facts in [(999, 998, 0o755), (0, 0, 0o755), (999, 998, 0o775)] {
            let (status, detail) = check(dir, facts, true);
            assert_eq!(status, CheckStatus::Ok, "{detail}");
            assert!(detail.contains("read-only for the daemon"), "{detail}");
        }
        let quoted = check("/srv/it's/x", (999, 998, 0o775), false).1;
        assert!(
            quoted.contains(r"`sudo chmod go-w '/srv/it'\''s/x'`"),
            "{quoted}"
        );
        // A shared directory never gets a command that gives it away.
        for (_, detail) in [
            check("/etc", (0, 0, 0o755), false),
            check("/tmp/a", (0, 0, 0o1777), false),
        ] {
            assert!(!detail.contains("sudo"), "{detail}");
        }
    }

    #[test]
    fn the_config_directory_command_is_safe_to_paste() {
        let user = DaemonWriter {
            uid: 999,
            gid: 999,
            groups: vec![],
        };
        let root = DaemonWriter {
            uid: 0,
            gid: 0,
            groups: vec![0],
        };
        let mut bad = Vec::new();
        for (path, facts, daemon) in [
            ("/usr/local/etc", (0, 0, 0o755), &user),
            ("/var/lib", (0, 0, 0o755), &user),
            ("/home/alice", (1000, 1000, 0o750), &user),
            ("/home/alice", (1000, 1000, 0o750), &root),
        ] {
            let detail = config_dir_write_check(Path::new(path), facts, false, daemon).detail;
            if detail.contains("sudo chown") {
                bad.push(detail);
            }
        }
        let detail =
            config_dir_write_check(Path::new("/srv/it's/x"), (999, 999, 0o775), false, &user)
                .detail;
        if detail.contains("'/srv/it's/x'") {
            bad.push(detail);
        }
        assert!(bad.is_empty(), "{bad:#?}");
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn the_config_directory_is_that_of_the_real_file() {
        let root = tempfile::tempdir().unwrap();
        let root = root.path().canonicalize().unwrap();
        let real = root.join("real");
        fs::create_dir(&real).unwrap();
        fs::write(real.join("config.toml"), "").unwrap();
        let link = root.join("config.toml");
        std::os::unix::fs::symlink(real.join("config.toml"), &link).unwrap();
        let own = Path::new("/proc/self");
        assert_eq!(open_config_directory(own, &link).unwrap().0, real);
        assert!(open_config_directory(own, &root.join("absent.toml")).is_none());
    }

    #[test]
    fn process_config_paths_stay_in_the_connected_process_filesystem() {
        assert_eq!(
            process_config_path(42, Path::new("/etc/rustbgpd/config.toml")),
            PathBuf::from("/proc/42/root/etc/rustbgpd/config.toml"),
        );
        assert_eq!(
            process_config_path(42, Path::new("configs/router.toml")),
            PathBuf::from("/proc/42/cwd/configs/router.toml"),
        );
    }

    #[tokio::test]
    async fn local_config_fallback_requires_a_local_down_endpoint_or_verified_process() {
        assert_eq!(
            local_config_path(None, "unix:///missing.sock"),
            Some(PathBuf::from(DEFAULT_CONFIG_PATH))
        );
        assert!(local_config_path(None, "http://192.0.2.1:50051").is_none());
        let server = crate::test_support::spawn_mock_server(None).await;
        let connection = connect(&server.addr, None).await.unwrap();
        assert!(local_config_path(Some(&connection), &server.addr).is_none());
        // Even an address presented as UDS cannot turn unavailable transport
        // identity into evidence that the packaged file belongs to its daemon.
        assert!(local_config_path(Some(&connection), "unix:///unknown.sock").is_none());
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn doctor_reports_a_full_table_even_when_the_listener_cannot_accept() {
        let short = Duration::from_millis(100);
        check_full_table_budget(short, short).await;
        check_full_table_budget(Duration::from_secs(5), Duration::from_secs(2)).await;
    }

    #[cfg(target_os = "linux")]
    async fn check_full_table_budget(read_budget: Duration, expected: Duration) {
        let dir = private_tempdir();
        let socket = dir.path().join("full.sock");
        let fixture = spawn_identity_fixture(&socket, 64, true).await;
        let addr = format!("unix://{}", socket.with_extension("ready").display());
        let bundle = dir.path().join("bundle.tar.gz");
        let connection = connect(&addr, None).await;
        // Only the stalled RPC uses virtual time, not child startup or UDS setup.
        tokio::time::pause();
        let started = tokio::time::Instant::now();
        let code = run_with_deadlines(
            connection,
            &DoctorOptions {
                output: Some(&bundle),
                log_file: None,
                daemon_address: &addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
            read_budget,
            Duration::from_millis(100),
            Duration::ZERO,
            now_unix_seconds(),
        )
        .await
        .unwrap();
        let elapsed = started.elapsed();
        tokio::time::resume();
        // Tokio rounds deadlines up to the next millisecond tick.
        assert!(
            (expected..=expected + Duration::from_millis(1)).contains(&elapsed),
            "read budget {read_budget:?}: expected {expected:?}, observed {elapsed:?}"
        );
        assert_eq!(code, 2);
        let files = extract_bundle(&bundle);
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        let name = format!("daemon.open_files.{}", fixture.0.id());
        assert_eq!(manifest_check(&manifest, &name)["status"], "fail");
        assert_eq!(
            manifest_check(&manifest, "daemon.reachable")["status"],
            "fail"
        );
        assert_eq!(manifest["sections"]["rlimits"], "collected");
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn connected_process_limits_ignore_other_daemons_and_follow_reconnect() {
        let dir = private_tempdir();
        let selected_path = dir.path().join("selected.sock");
        let good = spawn_identity_fixture(&selected_path, 4096, false).await;
        let bad_path = dir.path().join("other.sock");
        let bad = spawn_identity_fixture(&bad_path, 1024, false).await;
        let connection = connect(&format!("unix://{}", selected_path.display()), None)
            .await
            .unwrap();
        let (pid, limits) = local_daemon_limits(Some(&connection)).unwrap();
        assert_eq!(pid, good.0.id());
        let (soft, hard) = parse_max_open_files(&limits).unwrap();
        assert_eq!(soft, 4096);
        assert!(nofile_check(pid, soft, hard, "unknown").status == CheckStatus::Ok);

        let other = connect(&format!("unix://{}", bad_path.display()), None)
            .await
            .unwrap();
        let (pid, limits) = local_daemon_limits(Some(&other)).unwrap();
        assert_eq!(pid, bad.0.id());
        let (soft, hard) = parse_max_open_files(&limits).unwrap();
        assert_eq!(soft, 1024);
        assert!(nofile_check(pid, soft, hard, "unknown").status == CheckStatus::Fail);
        let tcp = crate::test_support::spawn_mock_server(None).await;
        let tcp_connection = connect(&tcp.addr, None).await.unwrap();
        assert!(local_daemon_limits(Some(&tcp_connection)).is_none());
        assert!(local_daemon_limits(None).is_none());

        drop(good);
        assert!(local_daemon_limits(Some(&connection)).is_none());
        assert!(evidence::local_snapshot(&connection).is_none());
        let replacement = spawn_identity_fixture(&selected_path, 1024, false).await;
        let mut client =
            GlobalServiceClient::with_interceptor(connection.channel(), connection.interceptor());
        tokio::time::timeout(Duration::from_secs(5), async {
            loop {
                let _ = client.get_global(crate::proto::GetGlobalRequest {}).await;
                if connection
                    .local_process()
                    .is_some_and(|process| process.pid == replacement.0.id())
                {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let (pid, limits) = local_daemon_limits(Some(&connection)).unwrap();
        assert_eq!(pid, replacement.0.id());
        let (soft, hard) = parse_max_open_files(&limits).unwrap();
        assert_eq!(soft, 1024);
        assert!(nofile_check(pid, soft, hard, "unknown").status == CheckStatus::Fail);
    }

    #[test]
    fn parse_max_open_files_reads_proc_limits_format() {
        let limits = "Limit                     Soft Limit           Hard Limit           Units\n\
                      Max cpu time              unlimited            unlimited            seconds\n\
                      Max open files            1024                 524288               files\n";
        assert_eq!(parse_max_open_files(limits), Some((1024, 524_288)));
        let unlimited =
            "Max open files            unlimited            unlimited            files\n";
        assert_eq!(parse_max_open_files(unlimited), Some((u64::MAX, u64::MAX)));
        assert_eq!(parse_max_open_files("no such row"), None);
    }

    #[test]
    fn tail_lines_keeps_only_the_last_n() {
        let text = (1..=5)
            .map(|i| format!("line {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(tail_lines(&text, 2), "line 4\nline 5");
        assert_eq!(tail_lines(&text, 10), text);
    }

    fn write_log(name: &str, bytes: &[u8]) -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        std::fs::write(&path, bytes).unwrap();
        (dir, path)
    }

    #[test]
    fn tail_file_returns_the_last_markers_under_the_cap() {
        let mut bytes = vec![b'f'; 1024 * 1024];
        bytes.push(b'\n');
        for i in 1..=5 {
            bytes.extend_from_slice(format!("marker {i}\n").as_bytes());
        }
        let (_dir, path) = write_log("daemon.log", &bytes);
        let (tail, short) = tail_file(&path, 5, 4096).unwrap();
        let expected = (1..=5)
            .map(|i| format!("marker {i}"))
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(tail, expected);
        assert!(!short, "five lines fit in the cap");
    }

    #[test]
    fn tail_file_keeps_a_line_that_starts_right_after_the_window() {
        let (_dir, path) = write_log("boundary.log", b"head\none\ntwo\n");
        let (tail, short) = tail_file(&path, 2, 8).unwrap();
        assert_eq!(tail, "one\ntwo");
        assert!(!short, "the window holds both requested lines");
    }

    #[test]
    fn tail_file_counts_a_final_empty_line_in_the_window() {
        let (_dir, path) = write_log("empty-last.log", b"head\none\n\n");
        let (tail, short) = tail_file(&path, 2, 5).unwrap();
        assert_eq!(tail, "one\n");
        assert!(!short, "the window holds both requested lines");
    }

    #[test]
    fn tail_file_keeps_the_tail_of_invalid_utf8() {
        let (_dir, path) = write_log("daemon.log", b"head\n\xff\nlast line\n");
        let (tail, _) = tail_file(&path, 1000, 4096).unwrap();
        assert!(tail.contains("last line"));
    }

    #[test]
    fn tail_file_drops_a_partial_multibyte_first_line() {
        let bytes = b"first\n\xc3\xa9rest\nlast\n";
        let (_dir, path) = write_log("daemon.log", bytes);
        let (tail, short) = tail_file(&path, 1000, 11).unwrap();
        assert_eq!(tail, "last");
        assert!(short, "one line cannot fill a thousand-line tail");
    }

    #[test]
    fn tail_file_reads_a_short_file_and_an_empty_one() {
        let (_dir, path) = write_log("short.log", b"one\ntwo\nthree\n");
        assert_eq!(
            tail_file(&path, 2, 4096).unwrap(),
            ("two\nthree".to_string(), false)
        );
        let (_dir, empty) = write_log("empty.log", b"");
        assert_eq!(
            tail_file(&empty, 1000, 4096).unwrap(),
            (String::new(), false)
        );
    }

    #[test]
    fn tail_file_reads_a_non_seekable_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("fifo");
        let status = std::process::Command::new("mkfifo")
            .arg(&path)
            .status()
            .unwrap();
        assert!(status.success());
        let writer = std::thread::spawn({
            let path = path.clone();
            move || std::fs::write(&path, b"one\ntwo\n").unwrap()
        });
        let (tail, short) = tail_file(&path, 1, 4096).unwrap();
        writer.join().unwrap();
        assert_eq!(tail, "two");
        assert!(!short);
    }

    #[test]
    fn parse_state_dir_reads_global_runtime_state_dir() {
        let toml = "[global]\nasn = 65000\nruntime_state_dir = \"/tmp/x\"\n";
        assert_eq!(
            config_state_dir(&toml::from_str(toml).unwrap()),
            Some("/tmp/x".to_string())
        );
        assert_eq!(
            config_state_dir(&toml::from_str("[global]\nasn = 65000\n").unwrap()),
            None
        );
        assert!(toml::from_str::<toml::Value>("not toml [").is_err());
    }

    #[test]
    fn authz_reachable_maps_denial_to_fail_with_server_message() {
        let ok = authz_reachable_check(None).unwrap();
        assert_eq!(ok.name, "daemon.authz.reachable");
        assert_eq!(ok.status, CheckStatus::Ok);

        let denied = tonic::Status::permission_denied(
            "principal \"ci-bot\" has no [security.grpc.roles] entry",
        );
        let check = authz_reachable_check(Some(&denied)).unwrap();
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.detail.contains("principal \"ci-bot\""));

        let unauthenticated = tonic::Status::unauthenticated("invalid bearer token");
        let check = authz_reachable_check(Some(&unauthenticated)).unwrap();
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.detail.contains("invalid bearer token"));

        // Transport/handler failures are daemon.healthy's finding.
        assert!(authz_reachable_check(Some(&tonic::Status::internal("boom"))).is_none());
    }

    #[test]
    fn authz_identity_reports_transport_and_names_the_limitation() {
        let uds = authz_identity_check("unix:///run/rustbgpd/grpc.sock", false, false);
        assert_eq!(uds.name, "daemon.authz.identity");
        assert_eq!(uds.status, CheckStatus::Ok);
        assert!(uds.detail.contains("unix socket"));
        assert!(
            uds.detail
                .contains("not expose the resolved principal/role")
        );

        let tcp_token = authz_identity_check("127.0.0.1:50051", true, false);
        assert!(tcp_token.detail.contains("TCP with a bearer token"));

        let tcp_plain = authz_identity_check("127.0.0.1:50051", false, false);
        assert!(tcp_plain.detail.contains("TCP without a bearer token"));

        for (certificate, token, expected) in [
            (true, false, "TLS with a client certificate;"),
            (
                true,
                true,
                "TLS with a client certificate and a bearer token;",
            ),
            (
                false,
                true,
                "TLS with a bearer token and no client certificate;",
            ),
            (
                false,
                false,
                "TLS without a client certificate or bearer token;",
            ),
        ] {
            let identity = authz_identity_check("https://router.example:50051", token, certificate);
            assert!(identity.detail.contains(expected), "{}", identity.detail);
            assert!(
                identity
                    .detail
                    .contains("not expose the resolved principal/role")
            );
        }
    }

    #[test]
    fn authz_enforcement_reads_effective_config_and_skips_when_absent() {
        let tier = "[security.grpc]\nenforcement = \"tier\"\n\
                    [security.grpc.roles]\nadmin = \"operator\"\n";
        let check = authz_enforcement_check(&toml::from_str(tier).unwrap()).unwrap();
        assert_eq!(check.name, "daemon.authz.enforcement");
        assert_eq!(check.status, CheckStatus::Ok);
        assert!(check.detail.contains("1 principal(s) mapped"));

        // No supported daemon runs the removed legacy mode, so its value
        // gets no dedicated arm: it reads as any unrecognized mode.
        let legacy = "[security.grpc]\nenforcement = \"legacy\"\n";
        let check = authz_enforcement_check(&toml::from_str(legacy).unwrap()).unwrap();
        assert_eq!(check.status, CheckStatus::Warn);
        assert_eq!(
            check.detail,
            "unrecognized [security.grpc] enforcement mode \"legacy\""
        );

        // Older daemons without the section in the dump: skip, never FAIL.
        assert!(
            authz_enforcement_check(&toml::from_str("[global]\nasn = 65000\n").unwrap()).is_none()
        );
        assert!(toml::from_str::<toml::Value>("not toml [").is_err());
    }

    #[test]
    fn mrt_retention_check_handles_absent_set_and_unset() {
        assert!(mrt_retention_check(&toml::from_str("[global]\nasn = 65000\n").unwrap()).is_none());
        assert!(
            mrt_retention_check(
                &toml::from_str("[mrt]\noutput_dir = \"/var/lib/rustbgpd/mrt\"\nmax_files = 12\n")
                    .unwrap()
            )
            .is_none()
        );
        let check = mrt_retention_check(
            &toml::from_str("[mrt]\noutput_dir = \"/var/lib/rustbgpd/mrt\"\n").unwrap(),
        )
        .expect("unset max_files must warn");
        assert_eq!(check.name, "mrt.retention");
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("max_files"));
    }

    #[test]
    fn candidate_transition_cannot_date_a_replacement_primary() {
        let events = ["primary", "inbound_candidate"].map(|role| {
            serde_json::json!({
                "peer_address": "10.0.0.2", "session_role": role,
                "event_type": "session_state_changed", "new_state": "open_sent",
                "timestamp": if role == "primary" { "100" } else { "300" }
            })
        });
        let transitions = last_transition_by_peer(&events, false);
        assert_eq!(
            state_entry_time(transitions.get("10.0.0.2"), "OpenSent"),
            None
        );
    }

    #[test]
    fn config_transaction_check_includes_utc_deadline() {
        let resp = Ok(crate::proto::ConfigTransactionStatusResponse {
            confirmation: Some(crate::proto::ConfigTransactionConfirmation {
                status: crate::proto::ConfigTransactionConfirmationStatus::Pending as i32,
                confirm_id: "deploy-1".to_string(),
                deadline_unix_seconds: 1800,
                ..Default::default()
            }),
            ..Default::default()
        });
        let check = transaction_check(&resp, 1000).expect("pending check");
        assert!(
            check
                .detail
                .contains("pending until unix 1800 (1970-01-01T00:30:00Z)"),
            "expected UTC timestamp alongside unix deadline: {}",
            check.detail
        );
    }

    /// A dial that gets no answer re-enters Connect. A refused one alternates
    /// with Active. Neither starts a new outage; a new incarnation does.
    #[test]
    fn repeated_dials_keep_the_start_of_the_outage() {
        let event = |time: &str, old: &str, new: &str| {
            serde_json::json!({
                "peer_address": "10.0.0.2", "timestamp": time,
                "event_type": "session_state_changed", "old_state": old, "new_state": new
            })
        };
        let since = |events: &[serde_json::Value], state| {
            state_entry_time(
                last_transition_by_peer(events, false).get("10.0.0.2"),
                state,
            )
        };
        let mut events = vec![
            event("100", "idle", "connect"),
            event("130", "connect", "connect"),
            event("500", "connect", "connect"),
        ];
        assert_eq!(since(&events, "Connect"), Some(100));
        events.push(event("501", "connect", "active"));
        assert_eq!(since(&events, "Active"), Some(100));
        assert_eq!(since(&events, "Connect"), None);
        // A bounded request can omit the first dial even without ring eviction.
        for evicted in [false, true] {
            let clipped = last_transition_by_peer(&events[1..], evicted);
            assert_eq!(state_entry_time(clipped.get("10.0.0.2"), "Active"), None);
        }
        events.push(event("531", "active", "connect"));
        assert_eq!(since(&events, "Connect"), Some(100));

        events.push(event("600", "connect", "open_sent"));
        assert_eq!(since(&events, "OpenSent"), Some(600));
        events.push(event("601", "open_sent", "active"));
        assert_eq!(since(&events, "Active"), Some(601));
        events.push(event("700", "idle", "connect"));
        assert_eq!(since(&events, "Connect"), Some(700));
    }

    #[test]
    fn session_evidence_maps_keep_latest_transition_and_latest_actual_loss() {
        let events = vec![
            serde_json::json!({
                "peer_address": "10.0.0.2",
                "timestamp": "100",
                "event_type": "session_lost"
            }),
            serde_json::json!({
                "peer_address": "10.0.0.2",
                "timestamp": "250",
                "event_type": "session_established",
                "new_state": "established"
            }),
            serde_json::json!({
                "peer_address": "10.0.0.3",
                "timestamp": "50",
                "event_type": "session_state_changed",
                "new_state": "open_sent"
            }),
            serde_json::json!({"peer_address": "", "timestamp": "999"}),
        ];
        let transitions = last_transition_by_peer(&events, false);
        assert_eq!(
            state_entry_time(transitions.get("10.0.0.2"), "Established"),
            Some(250)
        );
        assert_eq!(
            state_entry_time(transitions.get("10.0.0.3"), "OpenSent"),
            Some(50)
        );
        let after_eviction = last_transition_by_peer(&events, true);
        assert_eq!(
            state_entry_time(after_eviction.get("10.0.0.3"), "OpenSent"),
            Some(50)
        );

        let losses = last_loss_by_peer(&events);
        // Load-bearing mutation proof: dropping the event-type filter makes
        // the newer establishment overwrite the actual loss timestamp.
        assert_eq!(losses.get("10.0.0.2"), Some(&100));
        // A peer with only non-loss events must not acquire fabricated loss
        // evidence; treating all session events as losses makes this red.
        assert!(!losses.contains_key("10.0.0.3"));
    }

    #[test]
    fn retained_admin_state_uses_vector_order_and_keeps_scoped_peers_distinct() {
        let events = vec![
            serde_json::json!({
                "peer_address": "fe80::1%eth0",
                "timestamp": "100",
                "event_type": "peer_disabled"
            }),
            serde_json::json!({
                "peer_address": "fe80::1%eth0",
                "timestamp": "100",
                "event_type": "peer_enabled"
            }),
            serde_json::json!({
                "peer_address": "fe80::1%eth1",
                "timestamp": "100",
                "event_type": "peer_enabled"
            }),
            serde_json::json!({
                "peer_address": "fe80::1%eth1",
                "timestamp": "100",
                "event_type": "peer_disabled"
            }),
            serde_json::json!({
                "peer_address": "fe80::1%eth1",
                "timestamp": "101",
                "event_type": "session_state_changed"
            }),
        ];

        let states = latest_admin_state_by_peer(&events);
        // Equal-second events are resolved by retained vector order. Sorting
        // or taking max by the second-resolution timestamp makes this red.
        assert_eq!(
            states.get("fe80::1%eth0"),
            Some(&RetainedAdminState::Enabled)
        );
        // LAN-668 destructive red proof: replacing `PeerDisabled` above with
        // a normal transition must make this disabled assertion red. A later
        // FSM event must not erase retained operator intent.
        assert_eq!(
            states.get("fe80::1%eth1"),
            Some(&RetainedAdminState::Disabled)
        );
        assert_eq!(peer_identity("fe80::1", "eth1"), "fe80::1%eth1");
    }

    // ---- first-deploy probes (LAN-482) --------------------------------

    #[test]
    fn deploy_targets_parses_all_probe_sections() {
        let config = r#"
[global]
asn = 65000
listen_port = 10179

[rpki]
[[rpki.cache_servers]]
address = "rtr.example.net:8282"

[bmp]
[[bmp.collectors]]
address = "127.0.0.1:11019"

[gnmi_dialout]
[[gnmi_dialout.targets]]
name = "central"
address = "collector.example.net:57400"
paths = ["x"]
"#;
        let document = toml::from_str(config).unwrap();
        assert_eq!(config_listen_port(&document), Some(10179));
        assert_eq!(
            config_addresses(&document, &["rpki", "cache_servers"]),
            vec!["rtr.example.net:8282"]
        );
        assert_eq!(
            config_addresses(&document, &["bmp", "collectors"]),
            vec!["127.0.0.1:11019"]
        );
        let collector = &config_rows(&document, &["gnmi_dialout", "targets"])[0];
        assert_eq!(collector["name"].as_str(), Some("central"));
        assert_eq!(
            collector["address"].as_str(),
            Some("collector.example.net:57400")
        );
        // Unknown future tables survive the generic document unchanged.
        let future = toml::from_str("[future.probes]\naddress = '192.0.2.1:1234'\n").unwrap();
        assert_eq!(
            config_value(&future, &["future", "probes", "address"]).and_then(toml::Value::as_str),
            Some("192.0.2.1:1234")
        );
        assert_eq!(config_listen_port(&future), None);
        assert!(config_addresses(&future, &["rpki", "cache_servers"]).is_empty());
    }

    /// Two caches, one connected and one disconnected with a retained
    /// contribution: readiness and the merged count stay green, so the
    /// pre-existing `rpki.vrp_table` check passes this fixture. The session
    /// check is what warns; mapping a retained disconnect to `Ok` makes the
    /// retained-cache assertion red.
    /// ADR-0140 decision 7 mapping: warn for isolated, backstop_released,
    /// suppressed_no_peer and overridden; fail for action_failed,
    /// ownership_ambiguous and uplink_overlap; nothing while disabled.
    #[test]
    fn evpn_core_isolation_check_maps_states_and_flags_dead_uplinks() {
        let document = |enabled: bool| -> toml::Value {
            toml::from_str(&format!(
                r#"
                [evpn_core_isolation]
                enabled = {enabled}
                uplinks = ["eth1"]
                [[ethernet_segments]]
                esi = "auto-lacp"
                interface = "bond0"
                [[ethernet_segments]]
                esi = "00:11:22:33:44:55:66:77:88:99"
                "#
            ))
            .unwrap()
        };
        let row = |state: &str| {
            format!("evpn_es_core_isolation_state{{interface=\"bond0\",state=\"{state}\"}} 1\n")
        };
        for (state, status) in [
            ("released", CheckStatus::Ok),
            ("startup_hold", CheckStatus::Ok),
            ("recovering", CheckStatus::Ok),
            ("isolated", CheckStatus::Warn),
            ("backstop_released", CheckStatus::Warn),
            ("suppressed_no_peer", CheckStatus::Warn),
            ("overridden", CheckStatus::Warn),
            ("action_failed", CheckStatus::Fail),
            ("ownership_ambiguous", CheckStatus::Fail),
            ("uplink_overlap", CheckStatus::Fail),
        ] {
            let checks = evpn_core_isolation_checks(Some(&document(true)), Some(&row(state)));
            assert_eq!(checks.len(), 1, "only bound segments get a check");
            assert_eq!(checks[0].name, "evpn.es.bond0.core_isolation");
            assert_eq!(checks[0].status, status, "{state}: {}", checks[0].detail);
            assert!(checks[0].detail.starts_with(state), "{}", checks[0].detail);
        }
        let ambiguous =
            evpn_core_isolation_checks(Some(&document(true)), Some(&row("ownership_ambiguous")));
        assert_eq!(ambiguous[0].status, CheckStatus::Fail);
        assert!(
            ambiguous[0].detail.contains(
                "rustbgpd --release-core-isolation --runtime-state-dir /var/lib/rustbgpd"
            ),
            "{}",
            ambiguous[0].detail
        );
        let custom: toml::Value = toml::from_str(
            "[global]\nruntime_state_dir = \"/srv/rust bgpd\"\n\
             [evpn_core_isolation]\nenabled = true\nuplinks = [\"eth1\"]\n\
             [[ethernet_segments]]\nesi = \"auto-lacp\"\ninterface = \"bond0\"\n",
        )
        .unwrap();
        let custom_checks =
            evpn_core_isolation_checks(Some(&custom), Some(&row("ownership_ambiguous")));
        assert_eq!(custom_checks[0].status, CheckStatus::Fail);
        assert!(
            custom_checks[0]
                .detail
                .contains("rustbgpd --release-core-isolation --runtime-state-dir '/srv/rust bgpd'"),
            "{}",
            custom_checks[0].detail
        );

        assert!(
            evpn_core_isolation_checks(Some(&document(false)), Some(&row("isolated"))).is_empty()
        );
        assert!(
            evpn_core_isolation_checks(Some(&document(false)), Some(&row("disabled"))).is_empty()
        );
        // Disabling must not hide a failed release, nor must unbinding.
        for state in ["action_failed", "ownership_ambiguous"] {
            let checks = evpn_core_isolation_checks(Some(&document(false)), Some(&row(state)));
            assert_eq!(checks.len(), 1, "{state}");
            assert_eq!(checks[0].name, "evpn.es.bond0.core_isolation");
            assert_eq!(checks[0].status, CheckStatus::Fail);
        }
        let gone = "evpn_es_core_isolation_state{interface=\"old0\",state=\"action_failed\"} 1\n";
        let checks = evpn_core_isolation_checks(
            Some(&document(true)),
            Some(&format!("{}{gone}", row("released"))),
        );
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[1].name, "evpn.es.old0.core_isolation");
        assert!(checks[1].human_text().contains("old0"));
        assert_eq!(checks[1].status, CheckStatus::Fail);
        let unknown = evpn_core_isolation_checks(Some(&document(true)), Some(""));
        assert_eq!(unknown[0].status, CheckStatus::Warn);

        let dead_uplinks = format!(
            "{}evpn_core_isolated{{signal=\"sessions\"}} 0\nevpn_core_isolated{{signal=\"uplinks\"}} 1\n",
            row("isolated")
        );
        let checks = evpn_core_isolation_checks(Some(&document(true)), Some(&dead_uplinks));
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[1].name, "evpn.core_isolation.uplinks");
        assert_eq!(checks[1].status, CheckStatus::Warn);
        let both_down = format!(
            "{}evpn_core_isolated{{signal=\"sessions\"}} 1\nevpn_core_isolated{{signal=\"uplinks\"}} 1\n",
            row("isolated")
        );
        assert_eq!(
            evpn_core_isolation_checks(Some(&document(true)), Some(&both_down)).len(),
            1,
            "a real isolation is not an uplink-list problem"
        );
    }

    #[test]
    fn evpn_auto_esi_check_reports_the_not_ready_reason_and_follows_the_gauge() {
        let document: toml::Value = toml::from_str(
            r#"
            [[ethernet_segments]]
            esi = "auto-lacp"
            interface = "bond0"
            [[ethernet_segments]]
            esi = "auto-lacp"
            interface = "bond1"
            [[ethernet_segments]]
            esi = "00:11:22:33:44:55:66:77:88:99"
            interface = "eth9"
            "#,
        )
        .unwrap();
        let gauge = |bond0: &str| {
            ["ready", "no_partner", "down"]
                .iter()
                .map(|state| {
                    format!(
                        "evpn_es_auto_esi_state{{interface=\"bond0\",state=\"{state}\"}} {}\n",
                        u8::from(*state == bond0)
                    )
                })
                .collect::<String>()
        };
        let summary = |metrics: Option<&str>| {
            evpn_auto_esi_checks(&document, metrics)
                .into_iter()
                .map(|check| (check.name, check.status, check.detail))
                .collect::<Vec<_>>()
        };

        let not_ready = summary(Some(&gauge("no_partner")));
        assert_eq!(not_ready.len(), 2, "only auto-lacp segments get a check");
        assert_eq!(not_ready[0].0, "evpn.es.bond0.auto_esi");
        assert_eq!(not_ready[0].1, CheckStatus::Warn);
        assert!(
            not_ready[0].2.starts_with("not ready (no_partner)"),
            "{}",
            not_ready[0].2
        );
        // bond1 has no series: unknown, never green.
        assert_eq!(not_ready[1].0, "evpn.es.bond1.auto_esi");
        assert_eq!(not_ready[1].1, CheckStatus::Warn);
        assert!(not_ready[1].2.contains("no auto-lacp readiness"));

        let ready = summary(Some(&gauge("ready")));
        assert_eq!(ready[0].1, CheckStatus::Ok);
        assert!(ready[0].2.starts_with("ready"));

        // Two rows at 1 (a scrape mid-update): warn naming both, whatever
        // order the exposition lists them in.
        for metrics in [
            "evpn_es_auto_esi_state{interface=\"bond0\",state=\"no_partner\"} 1\n\
             evpn_es_auto_esi_state{interface=\"bond0\",state=\"ready\"} 1\n",
            "evpn_es_auto_esi_state{interface=\"bond0\",state=\"ready\"} 1\n\
             evpn_es_auto_esi_state{interface=\"bond0\",state=\"no_partner\"} 1\n",
        ] {
            let ambiguous = summary(Some(metrics));
            assert_eq!(ambiguous[0].1, CheckStatus::Warn);
            assert!(
                ambiguous[0]
                    .2
                    .contains("more than one state reads 1 (no_partner, ready)"),
                "{}",
                ambiguous[0].2
            );
        }

        let unavailable = summary(None);
        assert_eq!(unavailable[0].1, CheckStatus::Warn);
        assert!(unavailable[0].2.contains("metrics snapshot is unavailable"));

        // The hint follows the reason: only bond reasons point at the bond,
        // since the others persist with a healthy LACP partner.
        let bond_hint = "/proc/net/bonding/bond0";
        for (reason, hint, bond) in [
            ("no_partner", bond_hint, true),
            ("esi_collision", "rbgp evpn es list", false),
            (
                "reconverge_failed",
                "auto-lacp ESI change failed to re-converge",
                false,
            ),
        ] {
            let metrics =
                format!("evpn_es_auto_esi_state{{interface=\"bond0\",state=\"{reason}\"}} 1\n");
            let checks = evpn_auto_esi_checks(&document, Some(&metrics));
            assert!(checks[0].human_text().contains("bond0"));
            let detail = &checks[0].detail;
            assert!(
                detail.starts_with(&format!("not ready ({reason})")),
                "{detail}"
            );
            assert!(detail.contains(hint), "{reason}: {detail}");
            assert_eq!(detail.contains(bond_hint), bond, "{reason}: {detail}");
            // A failed settlement may leave the previous ESI's routes live.
            assert_eq!(
                detail.contains("originates nothing"),
                reason != "reconverge_failed",
                "{reason}: {detail}"
            );
        }
    }

    #[test]
    fn rpki_cache_record_checks_distinguish_a_drop_from_disagreement() {
        let caches = [
            "[2001:0db8::1]:3323".to_string(),
            "192.0.2.2:3323".to_string(),
        ];
        let sample = |addr, ipv4, low| {
            format!(
                "bgp_rpki_cache_record_drop{{cache=\"{addr}\"}} {low}\n\
             bgp_rpki_cache_records{{cache=\"{addr}\",kind=\"ipv4\"}} {ipv4}\n\
             bgp_rpki_cache_records{{kind=\"ipv6\",cache=\"{addr}\"}} 8\n\
             bgp_rpki_cache_records{{cache=\"{addr}\",kind=\"aspa\"}} 2\n"
            )
        };
        let a = "[2001:0db8::1]:3323";
        let b = "192.0.2.2:3323";
        let low = sample(a, 10, 1);
        let other = sample(b, 20, 0);
        let checks = rpki_cache_record_checks(&caches, Some(&format!("{low}{other}")));
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].name, "rpki.cache.[2001:0db8::1]:3323.record_drop");
        assert_eq!(
            checks[1].name,
            "rpki.cache.[2001:0db8::1]:3323.record_disagreement"
        );
        assert!(checks[1].detail.contains("20 retained records versus 30"));
        assert!(checks.iter().all(|c| c.status == CheckStatus::Warn));
        assert_eq!(rpki_cache_record_checks(&caches[..1], Some(&low)).len(), 1);
        for n in [17, 20] {
            let recovered = format!(
                "{}{other}{}",
                sample(a, n, 0),
                sample("192.0.2.3:3323", 100, 1)
            );
            assert!(rpki_cache_record_checks(&caches, Some(&recovered)).is_empty());
        }
        let unequal = format!("{}{other}", sample(a, 16, 0));
        let checks = rpki_cache_record_checks(&caches, Some(&unequal));
        assert_eq!(checks.len(), 1);
        assert!(checks[0].name.ends_with(".record_disagreement"));
        let partial = "bgp_rpki_cache_records{cache=\"192.0.2.2:3323\",kind=\"ipv4\"} 0";
        assert_eq!(
            rpki_cache_record_checks(&caches, Some(partial))[0].name,
            "rpki.cache_records"
        );
        assert!(rpki_cache_record_checks(&caches, Some("")).is_empty());
    }

    #[test]
    fn rpki_cache_record_limit_checks_name_each_limit() {
        let caches = vec![
            "192.0.2.1:8282".to_string(),
            "[2001:0db8::1]:8282".to_string(),
            "192.0.2.2:8282".to_string(),
        ];
        let metrics = "bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.1:8282\",limit=\"per_cache\"} 2\n\
                       bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.1:8282\",limit=\"total\"} 0\n\
                       bgp_rpki_rtr_record_limit_refusals_total{cache=\"[2001:0db8::1]:8282\",limit=\"total\"} 3\n\
                       bgp_rpki_rtr_record_limit_refusals_total{cache=\"192.0.2.2:8282\",limit=\"per_cache\"} 0";
        let checks = rpki_cache_record_limit_checks(&caches, Some(metrics));
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].name, "rpki.cache.192.0.2.1:8282.record_limit");
        assert!(checks[0].human_text().contains(&caches[0]));
        assert!(checks[1].human_text().contains(&caches[1]));
        assert!(checks[0].detail.contains("since daemon start"));
        assert!(!checks[0].detail.contains("is retained"));
        assert_eq!(checks[0].status, CheckStatus::Warn);
        assert!(
            checks[0]
                .detail
                .contains("2 time(s) against max_records_per_cache (limit=per_cache)"),
            "{}",
            checks[0].detail
        );
        assert_eq!(
            checks[1].name,
            "rpki.cache.[2001:0db8::1]:8282.record_limit"
        );
        assert!(
            checks[1]
                .detail
                .contains("3 time(s) against max_records_total (limit=total)"),
            "{}",
            checks[1].detail
        );
        assert!(
            rpki_cache_record_limit_checks(&caches, None).is_empty(),
            "no metrics snapshot means no record-limit check"
        );
        let malformed = rpki_cache_record_limit_checks(
            &caches,
            Some("bgp_rpki_rtr_record_limit_refusals_total 1"),
        );
        assert_eq!(malformed.len(), 1);
        assert_eq!(malformed[0].name, "rpki.record_limit");
        assert_eq!(malformed[0].status, CheckStatus::Warn);
    }

    #[test]
    fn rpki_cache_session_check_warns_on_disconnected_retained_cache() {
        let caches = vec![
            "192.0.2.1:8282".to_string(),
            "[2001:0db8::1]:8282".to_string(),
        ];
        let metrics = "bgp_rpki_vrps{afi=\"ipv4\"} 10\n\
                       bgp_rpki_vrps{afi=\"ipv6\"} 20\n\
                       bgp_rpki_cache_end_of_data_ready{cache=\"192.0.2.1:8282\"} 1\n\
                       bgp_rpki_cache_end_of_data_ready{cache=\"[2001:0db8::1]:8282\"} 1";
        assert_eq!(
            rpki_vrp_table_check(&caches, Some(metrics)).unwrap().status,
            CheckStatus::Ok
        );

        let accepted = |age_seconds| {
            Some(crate::proto::AcceptedRpkiCacheState {
                vrp_v4_count: 5,
                vrp_v6_count: 10,
                age_seconds,
                ..Default::default()
            })
        };
        let inventory = ListRpkiCachesResponse {
            caches: vec![
                crate::proto::RpkiCacheState {
                    address: "192.0.2.1:8282".to_string(),
                    connected: true,
                    accepted: accepted(30),
                    last_error: None,
                },
                crate::proto::RpkiCacheState {
                    address: "[2001:db8::1]:8282".to_string(),
                    connected: false,
                    accepted: accepted(900),
                    last_error: Some("DNS lookup failed: no such host".to_string()),
                },
            ],
            complete: true,
            omitted: 0,
        };
        let checks = rpki_cache_session_checks(&caches, Ok(&inventory));
        let summary: Vec<_> = checks
            .iter()
            .map(|check| (check.name.as_str(), check.status))
            .collect();
        assert_eq!(
            summary,
            [
                ("rpki.cache.192.0.2.1:8282.session", CheckStatus::Ok),
                ("rpki.cache.[2001:0db8::1]:8282.session", CheckStatus::Warn),
            ]
        );
        assert!(checks[1].detail.contains("accepted 900s ago is retained"));
        assert!(checks[1].detail.contains("rbgp rpki caches"));
        assert!(checks[1].detail.contains("in rbgp metrics"));
        assert!(
            checks[1]
                .detail
                .contains("last error: DNS lookup failed: no such host")
        );

        // Down with nothing retained, a missing row, and a failed RPC all
        // warn rather than pass silently.
        let mut empty = inventory.clone();
        empty.caches[1].accepted = None;
        empty.caches.remove(0);
        let checks = rpki_cache_session_checks(&caches, Ok(&empty));
        assert_eq!(checks[0].status, CheckStatus::Warn);
        assert!(checks[0].detail.contains("no row"));
        assert_eq!(checks[1].status, CheckStatus::Warn);
        assert!(checks[1].detail.contains("no contribution is retained"));
        // A truncated listing is not evidence that the cache is missing.
        let mut truncated = empty.clone();
        truncated.complete = false;
        truncated.omitted = 3;
        let checks = rpki_cache_session_checks(&caches, Ok(&truncated));
        assert_eq!(checks[0].status, CheckStatus::Warn);
        assert!(
            checks[0]
                .detail
                .contains("inventory is incomplete (3 omitted)")
        );
        // A flushed cache reports no retained contribution: the detail
        // follows the row's accepted state, not the disconnect.
        assert!(!checks[1].detail.contains("accepted"));
        let failed = rpki_cache_session_checks(&caches, Err("ListCaches RPC failed: denied"));
        assert!(failed.iter().all(|check| check.status == CheckStatus::Warn
            && check.detail.contains("RPC failed: denied")));
    }

    /// A neighbor left out of BMP warns under its own scoped identity; a
    /// monitored one reports nothing.
    #[test]
    fn bmp_identity_exclusion_check_warns_only_for_an_excluded_neighbor() {
        let mut n = crate::proto::NeighborState::default();
        let name = || "peer.fe80::1%eth1.bmp".to_string();
        assert!(bmp_identity_exclusion_check(name(), "fe80::1%eth1", &n).is_none());
        n.bmp_identity_excluded = true;
        let check = bmp_identity_exclusion_check(name(), "fe80::1%eth1", &n).unwrap();
        assert_eq!(check.name, "peer.fe80::1%eth1.bmp");
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check.detail.contains("on_identity_conflict"),
            "{}",
            check.detail
        );
    }

    /// Red proofs: inverting the threshold comparison, dropping the cause
    /// branch, emitting a row for a settled peer, or dropping or widening the
    /// held-RTBH note fails below.
    #[test]
    fn outbound_resync_check_warns_on_fallback_or_long_dirty_window() {
        let mut n = crate::proto::NeighborState {
            outbound_resync_pending: Some(false),
            ..Default::default()
        };
        assert!(outbound_resync_check("10.0.0.1", &n).is_none());

        n.outbound_resync_pending = Some(true);
        n.outbound_dirty_seconds = Some(OUTBOUND_RESYNC_WARN_SECS - 1);
        let short = outbound_resync_check("10.0.0.1", &n).unwrap();
        assert_eq!(short.name, "peer.10.0.0.1.outbound_resync");
        assert_eq!(short.status, CheckStatus::Ok);

        n.outbound_dirty_seconds = Some(OUTBOUND_RESYNC_WARN_SECS);
        let long = outbound_resync_check("10.0.0.1", &n).unwrap();
        assert_eq!(long.status, CheckStatus::Warn);
        assert!(
            long.detail.contains("pending for 00:01:00"),
            "{}",
            long.detail
        );

        // A link-local neighbor keeps its scope in the name, the description
        // and the metric selector: its `peer` label value is scoped.
        let mut scoped = n.clone();
        scoped.config = Some(crate::proto::NeighborConfig {
            address: "fe80::1".to_string(),
            interface: "eth0".to_string(),
            ..Default::default()
        });
        let scoped = outbound_resync_check("fe80::1%eth0", &scoped).unwrap();
        assert_eq!(scoped.name, "peer.fe80::1%eth0.outbound_resync");
        assert!(scoped.detail.starts_with("peer fe80::1%eth0 "));
        assert!(
            scoped
                .detail
                .contains("bgp_peer_outbound_queue_depth{peer=\"fe80::1%eth0\"}"),
            "{}",
            scoped.detail
        );
        // An interface-only neighbor's series name its interface.
        let mut fabric = n.clone();
        fabric.config = Some(crate::proto::NeighborConfig {
            interface: "swp1".to_string(),
            ..Default::default()
        });
        let fabric = outbound_resync_check("fe80::2%swp1", &fabric).unwrap();
        assert!(fabric.name.contains("fe80::2%swp1"), "{}", fabric.name);
        // Mutation-red: the identity names a series that does not exist.
        assert!(
            fabric
                .detail
                .contains("bgp_peer_outbound_queue_depth{peer=\"interface:swp1\"}"),
            "{}",
            fabric.detail
        );

        n.outbound_dirty_seconds = Some(1);
        n.update_group_recovery_fallback = "peer_limit".to_string();
        let fallback = outbound_resync_check("10.0.0.1", &n).unwrap();
        assert_eq!(fallback.status, CheckStatus::Warn);
        assert!(fallback.detail.contains("cause peer_limit"));
        assert!(!fallback.detail.contains("RTBH"), "{}", fallback.detail);

        // A refused proof inside active selection deferral names the RTBH
        // rows that wait for its release; a released family, a missing_proof
        // cause, or an active row the peer's unicast resync cannot be held
        // by (deferral rows are daemon-wide) does not.
        let deferral =
            |afi: u32, safi: u32, active: bool| crate::proto::SelectionDeferralFamilyState {
                afi,
                safi,
                active,
                ..Default::default()
            };
        n.negotiated_session = Some(crate::proto::NegotiatedSessionState {
            families: vec!["ipv4_unicast".to_string(), "l3vpn_ipv4_unicast".to_string()],
            ..Default::default()
        });
        n.selection_deferral = vec![deferral(1, 1, false)];
        let released = outbound_resync_check("10.0.0.1", &n).unwrap();
        assert!(!released.detail.contains("RTBH"), "{}", released.detail);
        n.selection_deferral = vec![deferral(1, 1, false), deferral(2, 1, true)];
        let unnegotiated = outbound_resync_check("10.0.0.1", &n).unwrap();
        assert!(
            !unnegotiated.detail.contains("RTBH"),
            "{}",
            unnegotiated.detail
        );
        n.selection_deferral = vec![deferral(1, 1, false), deferral(1, 128, true)];
        let vpn = outbound_resync_check("10.0.0.1", &n).unwrap();
        assert!(!vpn.detail.contains("RTBH"), "{}", vpn.detail);
        // Each refusal cause in each negotiated unicast family names all
        // RTBH cases, conditional on selection still being deferred.
        for cause in ["peer_limit", "daemon_limit", "allocation_failure"] {
            for (afi, family) in [(1, "ipv4_unicast"), (2, "ipv6_unicast")] {
                n.update_group_recovery_fallback = cause.to_string();
                n.negotiated_session = Some(crate::proto::NegotiatedSessionState {
                    families: vec![family.to_string()],
                    ..Default::default()
                });
                n.selection_deferral = vec![deferral(afi, 1, true)];
                let held = outbound_resync_check("10.0.0.1", &n).unwrap();
                assert_eq!(held.status, CheckStatus::Warn);
                for clause in [
                    "While selection there is still deferred and this peer's resync is held",
                    "a new non-host RTBH route may not be sent to it until the deferral releases",
                    "nor a new host RTBH route when one of those routes is a host route",
                    "a new RTBH host route or an RTBH withdrawal mixed with announcements",
                ] {
                    assert!(
                        held.detail.contains(clause),
                        "{cause} {family}: {}",
                        held.detail
                    );
                }
            }
        }
        n.update_group_recovery_fallback = "missing_proof".to_string();
        let missing = outbound_resync_check("10.0.0.1", &n).unwrap();
        assert!(!missing.detail.contains("RTBH"), "{}", missing.detail);
        n.update_group_recovery_fallback = "peer_limit".to_string();
        n.selection_deferral.clear();
        n.negotiated_session = None;

        // The cause outlives the dirty window until the member resyncs.
        n.outbound_resync_pending = Some(false);
        n.outbound_dirty_seconds = None;
        assert_eq!(
            outbound_resync_check("10.0.0.1", &n).unwrap().status,
            CheckStatus::Warn
        );
    }

    /// Red proofs: counting `missing_proof` as a limit cause, or treating an
    /// absent counter family as green, fails below.
    #[test]
    fn update_group_recovery_check_warns_only_on_limit_causes() {
        const ZERO: &str = "bgp_update_group_recovery_fallback_total{cause=\"peer_limit\"} 0\n\
                            bgp_update_group_recovery_fallback_total{cause=\"daemon_limit\"} 0\n\
                            bgp_update_group_recovery_fallback_total{cause=\"allocation_failure\"} 0\n\
                            bgp_update_group_recovery_fallback_total{cause=\"missing_proof\"} 3\n";
        assert!(update_group_recovery_check(None).is_none());
        assert!(update_group_recovery_check(Some("unrelated_metric 1\n")).is_none());

        let ok = update_group_recovery_check(Some(ZERO)).unwrap();
        assert_eq!(ok.name, "rib.update_group_recovery");
        assert_eq!(ok.status, CheckStatus::Ok);
        assert!(ok.detail.contains("missing_proof=3"));

        let limited = ZERO.replace("daemon_limit\"} 0", "daemon_limit\"} 2");
        let warn = update_group_recovery_check(Some(&limited)).unwrap();
        assert_eq!(warn.status, CheckStatus::Warn);
        assert!(warn.detail.contains("daemon_limit=2"), "{}", warn.detail);
        assert!(!warn.detail.contains("peer_limit="));

        let malformed = ZERO.replace("peer_limit\"} 0", "peer_limit\"} x");
        assert_eq!(
            update_group_recovery_check(Some(&malformed))
                .unwrap()
                .status,
            CheckStatus::Warn
        );

        // A duplicate cause row must not let a trailing zero hide a positive
        // limit count.
        let duplicate =
            format!("bgp_update_group_recovery_fallback_total{{cause=\"peer_limit\"}} 1\n{ZERO}");
        let duplicate = update_group_recovery_check(Some(&duplicate)).unwrap();
        assert_eq!(duplicate.status, CheckStatus::Warn);
        assert!(
            duplicate.detail.contains("malformed"),
            "{}",
            duplicate.detail
        );
    }

    /// Red proofs: merging one neighbor's two retentions into two entries,
    /// listing a lapsed our_routes hold, warning without a refusal, with
    /// headroom or beside a member kept only for our_routes (which a new
    /// address evicts), dropping a lapsed its_routes deadline (the slot is
    /// held until a check clears it), or reporting with nothing retained
    /// fails below.
    #[test]
    fn retained_dynamic_neighbors_check_lists_reasons_and_warns_only_when_refused_at_the_limit() {
        const SERIES: &str = "bgp_dynamic_neighbor_retained_until_timestamp_seconds";
        let retained = format!(
            "{SERIES}{{peer=\"198.51.100.7\",range=\"198.51.100.0/24\",retention=\"its_routes\"}} 1095\n\
             {SERIES}{{peer=\"198.51.100.7\",range=\"198.51.100.0/24\",retention=\"our_routes\"}} 1215\n\
             {SERIES}{{peer=\"198.51.100.9\",range=\"198.51.100.0/24\",retention=\"our_routes\"}} 1300\n\
             {SERIES}{{peer=\"198.51.100.11\",range=\"198.51.100.0/24\",retention=\"our_routes\"}} 999\n"
        );
        assert!(retained_dynamic_neighbors_check(None, 1000).is_none());
        let limit = |free, rejected| {
            retained_dynamic_neighbors_check(
                Some(&format!(
                    "bgp_dynamic_neighbor_slots_headroom {free}\nbgp_inbound_connections_dropped_total{{reason=\"dynamic_limit\"}} {rejected}\n"
                )),
                1000,
            )
        };
        let check = limit(0, 4).unwrap();
        assert_eq!(check.name, "dynamic_neighbors.limit");
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check
                .detail
                .contains("connections refused at dynamic_neighbor_limit since startup: 4")
        );
        assert!(limit(1, 4).is_none());
        assert!(limit(0, 0).is_none());

        let ok = retained_dynamic_neighbors_check(Some(&retained), 1000).unwrap();
        assert_eq!(ok.name, "dynamic_neighbors.retained");
        assert_eq!(ok.status, CheckStatus::Ok);
        assert_eq!(
            ok.detail,
            "2 idle dynamic neighbors keep a dynamic_neighbor_limit slot for graceful restart retention: \
             198.51.100.7 (range 198.51.100.0/24, reason both: we retain its routes until unix 1095 (95s), \
             it may hold ours until unix 1215 (215s)); 198.51.100.9 (range 198.51.100.0/24, reason \
             our_routes: it may hold ours until unix 1300 (300s))"
        );

        let full = |series: &str, headroom: u64, refused: u64| {
            retained_dynamic_neighbors_check(
                Some(&format!(
                    "{series}bgp_dynamic_neighbor_slots_headroom {headroom}\n\
                     bgp_inbound_connections_dropped_total{{reason=\"dynamic_limit\"}} {refused}\n"
                )),
                1000,
            )
            .unwrap()
        };
        // 198.51.100.9 is kept only for our_routes, so a new address evicts
        // it rather than being refused: no warning, whatever the counters.
        assert_eq!(
            full(&retained, 0, 3).status,
            CheckStatus::Ok,
            "an evictable member makes room"
        );
        let pinned = format!(
            "{SERIES}{{peer=\"198.51.100.7\",range=\"198.51.100.0/24\",retention=\"its_routes\"}} 1095\n\
             {SERIES}{{peer=\"198.51.100.7\",range=\"198.51.100.0/24\",retention=\"our_routes\"}} 1215\n\
             {SERIES}{{peer=\"198.51.100.8\",range=\"198.51.100.0/24\",retention=\"its_routes\"}} 1060\n\
             {SERIES}{{peer=\"198.51.100.11\",range=\"198.51.100.0/24\",retention=\"our_routes\"}} 999\n"
        );
        assert_eq!(
            full(&pinned, 0, 0).status,
            CheckStatus::Ok,
            "full but nobody refused"
        );
        assert_eq!(
            full(&pinned, 1, 3).status,
            CheckStatus::Ok,
            "refused earlier, room now"
        );
        let warn = full(&pinned, 0, 3);
        assert_eq!(warn.status, CheckStatus::Warn);
        // Only the labeled drop series counts refusals: the removed
        // duplicate counter, or another drop reason, does not warn.
        for other in [
            "bgp_dynamic_neighbor_limit_rejections_total 3\n",
            "bgp_inbound_connections_dropped_total{reason=\"rate_limited\"} 3\n",
        ] {
            let check = retained_dynamic_neighbors_check(
                Some(&format!(
                    "{pinned}bgp_dynamic_neighbor_slots_headroom 0\n{other}"
                )),
                1000,
            )
            .unwrap();
            assert_eq!(check.status, CheckStatus::Ok, "{other}");
        }
        assert_eq!(
            warn.detail,
            "2 idle dynamic neighbors keep a dynamic_neighbor_limit slot for graceful restart retention: \
             198.51.100.7 (range 198.51.100.0/24, reason both: we retain its routes until unix 1095 (95s), \
             it may hold ours until unix 1215 (215s)); 198.51.100.8 (range 198.51.100.0/24, reason \
             its_routes: we retain its routes until unix 1060 (60s)). The limit is full, none of these \
             gives way to a new address while we retain its routes, and 3 inbound dynamic connections \
             were refused at it since daemon start. Raise global.dynamic_neighbor_limit, wait for the \
             deadlines, or remove the range"
        );
        assert!(
            full(&pinned, 0, 1)
                .detail
                .contains("1 inbound dynamic connection was refused")
        );

        // The RIB check is late: its_routes has passed its deadline but the
        // peer manager still keeps the neighbor's slot, so it is not
        // evictable and the refusal warning stands.
        let delayed = format!(
            "{SERIES}{{peer=\"198.51.100.7\",range=\"198.51.100.0/24\",retention=\"its_routes\"}} 990\n\
             {SERIES}{{peer=\"198.51.100.7\",range=\"198.51.100.0/24\",retention=\"our_routes\"}} 1215\n"
        );
        let late = full(&delayed, 0, 3);
        assert_eq!(late.status, CheckStatus::Warn, "{}", late.detail);
        assert!(
            late.detail.contains(
                "198.51.100.7 (range 198.51.100.0/24, reason both: we retain its routes: deadline \
                 unix 990 passed, awaiting re-check, it may hold ours until unix 1215 (215s))"
            ),
            "{}",
            late.detail
        );
    }

    /// Red proofs: dropping the charge leg, comparing against the per-peer
    /// cap, or warning at exactly 75% fails below.
    #[test]
    fn update_group_recovery_check_warns_above_three_quarters_of_daemon_cap() {
        const COUNTERS: &str = "bgp_update_group_recovery_fallback_total{cause=\"peer_limit\"} 0\n\
                                bgp_update_group_recovery_fallback_total{cause=\"daemon_limit\"} 0\n\
                                bgp_update_group_recovery_fallback_total{cause=\"allocation_failure\"} 0\n\
                                bgp_update_group_recovery_fallback_total{cause=\"missing_proof\"} 0\n\
                                bgp_update_group_recovery_limit_bytes{scope=\"peer\"} 100\n\
                                bgp_update_group_recovery_limit_bytes{scope=\"daemon\"} 400\n";
        let check = |charge: u64| {
            update_group_recovery_check(Some(&format!(
                "{COUNTERS}bgp_update_group_recovery_bytes {charge}\n"
            )))
            .unwrap()
        };
        assert_eq!(check(300).status, CheckStatus::Ok);
        let warn = check(301);
        assert_eq!(warn.status, CheckStatus::Warn);
        assert!(warn.detail.contains("above 75%"), "{}", warn.detail);
        assert!(!warn.detail.contains("fell back"), "{}", warn.detail);

        // A daemon without the cap gauge keeps the counter-only verdict.
        let uncapped: String = COUNTERS
            .lines()
            .filter(|line| !line.starts_with("bgp_update_group_recovery_limit_bytes"))
            .map(|line| format!("{line}\n"))
            .collect();
        let uncapped = update_group_recovery_check(Some(&format!(
            "{uncapped}bgp_update_group_recovery_bytes 999\n"
        )))
        .unwrap();
        assert_eq!(uncapped.status, CheckStatus::Ok);

        // Both conditions are reported together.
        let both = format!(
            "{}bgp_update_group_recovery_bytes 400\n",
            COUNTERS.replace("peer_limit\"} 0", "peer_limit\"} 1")
        );
        let both = update_group_recovery_check(Some(&both)).unwrap();
        assert_eq!(both.status, CheckStatus::Warn);
        assert!(both.detail.contains("peer_limit=1"), "{}", both.detail);
        assert!(both.detail.contains("above 75%"), "{}", both.detail);
    }

    /// Red proofs: zero-as-OK and dropping the configured guard fail below.
    #[test]
    fn rpki_vrp_table_check_distinguishes_configuration_and_snapshot_state() {
        let caches = vec!["192.0.2.1:8282".to_string()];
        assert!(rpki_vrp_table_check(&[], None).is_none());

        let nonzero = rpki_vrp_table_check(
            &caches,
            Some(
                "bgp_rpki_vrps{afi=\"ipv4\"} 1\n\
                 bgp_rpki_vrps{afi=\"ipv6\"} 2\n\
                 bgp_rpki_cache_end_of_data_ready{cache=\"192.0.2.1:8282\"} 1",
            ),
        )
        .unwrap();
        assert_eq!(nonzero.status, CheckStatus::Ok);

        let zero = rpki_vrp_table_check(
            &caches,
            Some("bgp_rpki_vrps{afi=\"ipv4\"} 0\nbgp_rpki_vrps{afi=\"ipv6\"} 0"),
        )
        .unwrap();
        assert_eq!(zero.status, CheckStatus::Warn);
        assert!(zero.detail.contains("merged VRP count is 0"));
        assert!(!zero.detail.contains("cache readiness is incomplete"));
        assert_eq!(
            rpki_vrp_table_check(&caches, Some("unrelated_metric 1"))
                .unwrap()
                .status,
            CheckStatus::Warn
        );
        assert_eq!(
            rpki_vrp_table_check(&caches, None).unwrap().status,
            CheckStatus::Warn
        );
    }

    #[test]
    fn rpki_vrp_table_requires_every_configured_cache_ready() {
        let caches = vec![
            "192.0.2.1:8282".to_string(),
            "[2001:db8::1]:8282".to_string(),
        ];
        let base = "bgp_rpki_vrps{afi=\"ipv4\"} 1\n\
                    bgp_rpki_vrps{afi=\"ipv6\"} 2\n";
        let not_ready = rpki_vrp_table_check(
            &caches,
            Some(&format!(
                "{base}bgp_rpki_cache_end_of_data_ready{{cache=\"192.0.2.1:8282\"}} 1\n\
                 bgp_rpki_cache_end_of_data_ready{{cache=\"[2001:db8::1]:8282\"}} 0\n\
                 bgp_rpki_cache_end_of_data_ready{{cache=\"198.51.100.9:8282\"}} 1"
            )),
        )
        .unwrap();
        assert_eq!(not_ready.status, CheckStatus::Warn);
        assert!(not_ready.detail.contains("not ready: [2001:db8::1]:8282"));
        assert!(!not_ready.detail.contains("198.51.100.9"));

        let missing = rpki_vrp_table_check(
            &caches,
            Some(&format!(
                "{base}bgp_rpki_cache_end_of_data_ready{{cache=\"192.0.2.1:8282\"}} 1"
            )),
        )
        .unwrap();
        assert_eq!(missing.status, CheckStatus::Warn);
        assert!(
            missing
                .detail
                .contains("readiness missing: [2001:db8::1]:8282")
        );

        let malformed = rpki_vrp_table_check(
            &caches,
            Some(&format!(
                "{base}bgp_rpki_cache_end_of_data_ready{{cache=\"\"}} 1"
            )),
        )
        .unwrap();
        assert_eq!(malformed.status, CheckStatus::Warn);
        assert!(malformed.detail.contains("is malformed"));

        let named = rpki_vrp_table_check(
            &["cache.example:8282".to_string()],
            Some(&format!(
                "{base}bgp_rpki_cache_end_of_data_ready{{cache=\"cache.example:8282\"}} 1"
            )),
        )
        .unwrap();
        assert_eq!(named.status, CheckStatus::Ok);
    }

    #[tokio::test]
    async fn reachability_probe_distinguishes_listener_from_cli_vantage() {
        // The ordinary suite uses an alternate loopback bind. The owned lab
        // sets this to its non-loopback interface and runs the same assertions.
        let bind_ip = doctor_listener_test_ip();
        let listener = tokio::net::TcpListener::bind((bind_ip, 0)).await.unwrap();
        let live = listener.local_addr().unwrap();
        let dead_socket = tokio::net::TcpSocket::new_v4().unwrap();
        dead_socket
            .bind(std::net::SocketAddr::new(bind_ip, 0))
            .unwrap();
        let dead = dead_socket.local_addr().unwrap();
        let targets = toml::from_str(&format!(
            "[global]\nlisten_port = {}\nlisten_addresses = ['{bind_ip}']\n\
             [[rpki.cache_servers]]\naddress = '{live}'\n\
             [[bmp.collectors]]\naddress = '{dead}'\n\
             [[gnmi_dialout.targets]]\nname = 'central'\naddress = '{dead}'\n",
            dead.port()
        ))
        .unwrap();
        let checks = reachability_checks(
            true,
            "unix:///run/rustbgpd/grpc.sock",
            true,
            &targets,
            &[dead],
        )
        .await;
        let healthy = toml::from_str(&format!(
            "[global]\nlisten_port = {}\nlisten_addresses = ['{bind_ip}']",
            live.port()
        ))
        .unwrap();
        let healthy_checks = reachability_checks(
            true,
            "unix:///run/rustbgpd/grpc.sock",
            true,
            &healthy,
            &[live],
        )
        .await;
        assert_eq!(
            healthy_checks[0].status,
            CheckStatus::Ok,
            "{}",
            healthy_checks[0].detail
        );
        assert!(healthy_checks[0].detail.contains(&live.to_string()));
        assert!(healthy_checks[0].detail.contains("bound at startup"));
        assert!(
            healthy_checks[0]
                .detail
                .contains("current owner unverified")
        );
        assert!(!healthy_checks[0].detail.contains("127.0.0.1:"));
        let unbound = listener_reachability_check(
            &healthy,
            "unix:///run/rustbgpd/grpc.sock",
            true,
            live.port(),
            &[dead],
        )
        .await;
        assert_eq!(unbound.status, CheckStatus::Fail, "{}", unbound.detail);
        assert!(unbound.detail.contains("did not bind"));
        let legacy = listener_reachability_check(
            &healthy,
            "unix:///run/rustbgpd/grpc.sock",
            true,
            live.port(),
            &[],
        )
        .await;
        assert_eq!(legacy.status, CheckStatus::Ok, "{}", legacy.detail);
        assert!(legacy.detail.contains("owner unverified"));
        assert!(!legacy.detail.contains("BGP listener"));
        let non_loopback = toml::from_str(include_str!(
            "../../tests/fixtures/doctor/explicit-listener.toml"
        ))
        .unwrap();
        assert_eq!(
            listener_probe_hosts(&non_loopback, "unix:///run/rustbgpd/grpc.sock"),
            ["192.0.2.10"]
        );
        assert_eq!(checks.len(), 4);
        // Load-bearing proof: weakening the authoritative daemon-listener
        // probe to the dependency warning semantics makes this red.
        assert_eq!(checks[0].name, "bgp.listener");
        assert_eq!(checks[0].status, CheckStatus::Fail);
        assert!(checks[0].detail.contains("bound at startup"));
        assert!(checks[0].detail.contains("conntrack"));
        assert!(!checks[0].detail.contains("CAP_NET_BIND_SERVICE"));
        let legacy_failure = listener_reachability_check(
            &targets,
            "unix:///run/rustbgpd/grpc.sock",
            true,
            dead.port(),
            &[],
        )
        .await;
        assert!(legacy_failure.detail.contains("listener bind errors"));
        assert_eq!(
            checks[1].name,
            format!("rpki.cache.{live}.reachable_from_cli")
        );
        assert_eq!(checks[1].status, CheckStatus::Ok);
        assert!(
            checks[1]
                .detail
                .contains("reachable from the rbgp CLI network vantage"),
            "{}",
            checks[1].detail
        );
        assert_eq!(
            checks[2].name,
            format!("bmp.collector.{dead}.reachable_from_cli")
        );
        assert_eq!(checks[2].status, CheckStatus::Warn);
        assert!(
            checks[2]
                .detail
                .contains("unreachable from the rbgp CLI network vantage"),
            "{}",
            checks[2].detail
        );
        assert_eq!(checks[3].name, "gnmi_dialout.central.reachable_from_cli");
        assert_eq!(checks[3].status, CheckStatus::Warn);
        assert!(
            checks[3].detail.contains("dial-out"),
            "{}",
            checks[3].detail
        );
    }

    /// Load-bearing proof: silently collecting only `Ok` join results removes
    /// the final two rows and makes the ordered name assertion red.
    #[tokio::test]
    async fn reachability_collector_keeps_failed_task_evidence_in_probe_order() {
        let task = |name: &str, label: &str, addr: &str, handle: tokio::task::JoinHandle<Check>| {
            ProbeTask {
                identity: ProbeTaskIdentity {
                    name: name.to_string(),
                    label: label.to_string(),
                    addr: addr.to_string(),
                },
                handle,
            }
        };

        let ok = tokio::spawn(async {
            Check {
                name: "probe.ok".to_string(),
                status: CheckStatus::Ok,
                detail: "probe ok reachable".to_string(),
            }
        });
        let panicked = tokio::spawn(async {
            panic!("deliberate reachability probe failure");
        });
        let cancelled = tokio::spawn(std::future::pending::<Check>());
        cancelled.abort();

        let checks = collect_probe_tasks(vec![
            task("probe.ok", "probe", "ok", ok),
            task("probe.panic", "panic target", "192.0.2.1:179", panicked),
            task(
                "probe.cancelled",
                "cancelled target",
                "192.0.2.2:179",
                cancelled,
            ),
        ])
        .await
        .0;

        assert_eq!(
            checks
                .iter()
                .map(|check| check.name.as_str())
                .collect::<Vec<_>>(),
            vec!["probe.ok", "probe.panic", "probe.cancelled"]
        );
        assert_eq!(checks[0].status, CheckStatus::Ok);
        for check in &checks[1..] {
            assert_eq!(check.status, CheckStatus::Fail);
            assert!(check.detail.contains("task failed"), "{}", check.detail);
        }
        assert!(
            checks[1].detail.contains("panic target 192.0.2.1:179")
                && checks[1].detail.contains("panicked"),
            "{}",
            checks[1].detail
        );
        assert!(
            checks[2].detail.contains("cancelled target 192.0.2.2:179")
                && checks[2].detail.contains("cancelled"),
            "{}",
            checks[2].detail
        );
    }

    #[test]
    fn listener_default_detects_ipv6_conflict_and_counts_each_family_once() {
        let unset = toml::Value::Table(toml::Table::new());
        // Needs both families, and a port that parallel tests binding port zero
        // cannot take between the checks: below Linux's default ephemeral range.
        let first = 20_000 + u16::try_from(std::process::id() % 5_000).unwrap();
        let Some((v6, port)) = (first..first + 100).find_map(|port| {
            std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).ok()?;
            let v6 = std::net::TcpListener::bind((Ipv6Addr::LOCALHOST, port)).ok()?;
            Some((v6, port))
        }) else {
            return;
        };
        let busy = listener_bind_check(&unset, port);
        assert_eq!(busy.status, CheckStatus::Warn, "{}", busy.detail);
        assert!(busy.detail.contains("IPv6"), "{}", busy.detail);
        assert!(
            busy.detail
                .contains(&format!("[::]:{port} is already in use"))
        );
        assert!(busy.detail.contains(&format!("0.0.0.0:{port} is bindable")));

        let _v4 = std::net::TcpListener::bind((Ipv4Addr::UNSPECIFIED, port)).unwrap();
        let both = listener_bind_check(&unset, port);
        assert_eq!(both.status, CheckStatus::Warn, "{}", both.detail);
        assert_eq!(both.detail.matches("already in use").count(), 2);

        drop(v6);
        let busy = listener_bind_check(&unset, port);
        assert_eq!(busy.status, CheckStatus::Warn, "{}", busy.detail);
        assert!(busy.detail.contains("IPv4"), "{}", busy.detail);
        assert!(
            busy.detail
                .contains(&format!("0.0.0.0:{port} is already in use"))
        );
        assert!(busy.detail.contains(&format!("[::]:{port} is bindable")));
    }

    // Also run in network namespaces with only 127.0.0.1 or only ::1.
    // A wildcard can still bind on the side with no loopback address.
    #[tokio::test]
    async fn listener_default_probes_only_available_loopbacks() {
        let unset = toml::Value::Table(toml::Table::new());
        let endpoint = "unix:///run/rustbgpd/grpc.sock";
        let down = listener_bind_check(&unset, 0);
        assert_eq!(down.status, CheckStatus::Ok, "{}", down.detail);

        let mut live = Vec::new();
        let mut bound = Vec::new();
        let mut absent = None;
        for (ip, wildcard) in [
            (IpAddr::V4(Ipv4Addr::LOCALHOST), WILDCARDS[0]),
            (IpAddr::V6(Ipv6Addr::LOCALHOST), WILDCARDS[1]),
        ] {
            match std::net::TcpListener::bind((ip, 0)) {
                Ok(socket) => {
                    let port = socket.local_addr().unwrap().port();
                    bound.push(SocketAddr::new(wildcard, port));
                    live.push(socket);
                }
                Err(error) => {
                    assert!(
                        error.kind() == std::io::ErrorKind::AddrNotAvailable
                            || error.raw_os_error() == Some(nix::libc::EAFNOSUPPORT),
                        "{error}"
                    );
                    absent = Some(family_name(ip));
                }
            }
        }
        let up = listener_reachability_check(&unset, endpoint, true, 0, &bound).await;
        assert_eq!(up.status, CheckStatus::Ok, "{}", up.detail);
        for socket in &live {
            let addr = socket.local_addr().unwrap();
            assert!(
                up.detail.contains(&format!("{addr} reachable")),
                "{}",
                up.detail
            );
        }
        if let Some(family) = absent {
            assert!(down.detail.contains(&format!("{family} is unavailable")));
            let port = bound[0].port();
            let busy = listener_bind_check(&unset, port);
            assert_eq!(busy.status, CheckStatus::Warn, "{}", busy.detail);
            // Also check older daemons with no startup inventory.
            let legacy = listener_reachability_check(&unset, endpoint, true, port, &[]).await;
            for check in [up, legacy] {
                assert_eq!(check.status, CheckStatus::Ok, "{}", check.detail);
                assert!(check.detail.contains(&format!("No {family} loopback")));
                assert!(!check.detail.contains("unreachable"), "{}", check.detail);
                assert!(!check.detail.contains("check the daemon log"));
            }
        }
        drop(live);
        let neither = listener_reachability_check(&unset, endpoint, true, 0, &[]).await;
        assert_eq!(neither.status, CheckStatus::Fail, "{}", neither.detail);
    }

    #[test]
    fn listener_test_bind_maps_bind_errors_to_advice() {
        // Let the check itself allocate a free port, without a separate probe.
        let unset = toml::Value::Table(toml::Table::new());
        let ok = listener_bind_check(&unset, 0);
        assert_eq!(ok.status, CheckStatus::Ok);
        assert!(ok.detail.contains("bindable"), "{}", ok.detail);

        // A busy explicit endpoint still warns: the daemon may hold it.
        let held = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let explicit = toml::from_str("[global]\nlisten_addresses = ['127.0.0.1']").unwrap();
        let busy = listener_bind_check(&explicit, held.local_addr().unwrap().port());
        assert_eq!(busy.status, CheckStatus::Warn);
        assert!(busy.detail.contains("already in use"), "{}", busy.detail);

        // Privileged-port EACCES carries the capability advice.
        let denied = bind_check_from_result(
            "0.0.0.0:179".parse().unwrap(),
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied)),
        );
        assert_eq!(denied.status, CheckStatus::Fail);
        assert!(
            denied.detail.contains("CAP_NET_BIND_SERVICE"),
            "{}",
            denied.detail
        );
    }

    /// The daemon binds `listen_addresses` exactly, so a down-daemon test-bind
    /// of the wildcard cannot vouch for them: an address not on this host is
    /// red, and one bad address in the list is enough.
    #[test]
    fn listener_test_bind_uses_each_configured_listen_address() {
        let config = |addresses: &str| -> toml::Value {
            toml::from_str(&format!("[global]\nlisten_addresses = [{addresses}]")).unwrap()
        };
        let foreign = listener_bind_check(&config("'192.0.2.1'"), 0);
        assert_eq!(foreign.status, CheckStatus::Fail, "{}", foreign.detail);
        assert!(
            foreign.detail.contains("192.0.2.1:") && foreign.detail.contains("not assigned"),
            "{}",
            foreign.detail
        );
        let mixed = listener_bind_check(&config("'127.0.0.1', '192.0.2.1'"), 0);
        assert_eq!(mixed.status, CheckStatus::Fail, "{}", mixed.detail);
        let local = listener_bind_check(&config("'127.0.0.1'"), 0);
        assert_eq!(local.status, CheckStatus::Ok, "{}", local.detail);
        assert!(local.detail.contains("127.0.0.1:"), "{}", local.detail);
    }

    /// Load-bearing: doctor applies the daemon's credential-file rules. A
    /// shared token warns, a directory fails, a private key and a shared
    /// certificate pass, and a disabled listener is not inspected.
    #[test]
    fn credential_file_checks_apply_the_daemon_rules() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = private_tempdir();
        let write = |name: &str, mode: u32| {
            let path = dir.path().join(name);
            fs::write(&path, b"x\n").unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
            path.display().to_string()
        };
        let token = write("token", 0o644);
        let key = write("key", 0o600);
        let cert = write("cert", 0o644);
        let ca = dir.path().display().to_string();
        let document: toml::Value = toml::from_str(&format!(
            "[global.telemetry.grpc_tcp]\naddress = \"127.0.0.1:50051\"\n\
             tls_cert_file = {cert:?}\ntls_key_file = {key:?}\ntls_client_ca_file = {ca:?}\n\
             [global.telemetry.grpc_uds]\ntoken_file = {token:?}\n"
        ))
        .unwrap();
        let checks = credential_file_checks(&document, None);
        let status = |name: &str| {
            checks
                .iter()
                .find(|check| check.name == name)
                .unwrap_or_else(|| panic!("{name} missing"))
                .status
        };
        assert_eq!(checks.len(), 4);
        assert_eq!(
            status("credentials.grpc_tcp.tls_cert_file"),
            CheckStatus::Ok
        );
        assert_eq!(status("credentials.grpc_tcp.tls_key_file"), CheckStatus::Ok);
        assert_eq!(
            status("credentials.grpc_tcp.tls_client_ca_file"),
            CheckStatus::Fail
        );
        assert_eq!(status("credentials.grpc_uds.token_file"), CheckStatus::Warn);

        let disabled: toml::Value = toml::from_str(&format!(
            "[global.telemetry.grpc_uds]\nenabled = false\ntoken_file = {token:?}\n"
        ))
        .unwrap();
        assert!(credential_file_checks(&disabled, None).is_empty());
    }

    /// The doctor's resolved path supplies the metadata and the ACL; the
    /// configured path is only the message. Simulated ACL paths stand in for a
    /// root-owned 0440 systemd credential the test user cannot create.
    #[cfg(target_os = "linux")]
    #[test]
    fn credential_file_checks_read_the_service_acl_from_the_daemon_view() {
        use crate::credential_file::{DaemonIdentity, set_service_credential_paths_for_test};
        use std::os::unix::fs::PermissionsExt as _;

        let dir = private_tempdir();
        let configured = dir.path().join("configured-token");
        let resolved = dir.path().join("daemon-token");
        for path in [&configured, &resolved] {
            fs::write(path, b"x\n").unwrap();
            fs::set_permissions(path, fs::Permissions::from_mode(0o644)).unwrap();
        }
        let configured_text = configured.display().to_string();
        let document: toml::Value = toml::from_str(&format!(
            "[global.telemetry.grpc_uds]\ntoken_file = {configured_text:?}\n"
        ))
        .unwrap();
        let resolve = |path: &Path| {
            let path = if path == configured.as_path() {
                &resolved
            } else {
                path
            };
            Ok((None, path.to_path_buf()))
        };
        let status = |checks: Vec<Check>| {
            assert_eq!(checks.len(), 1);
            checks.into_iter().next().unwrap()
        };

        // The daemon's view has the exact ACL; the doctor's own path does not.
        set_service_credential_paths_for_test(vec![resolved.clone()]);
        let daemon_view = status(credential_file_checks_resolved(
            &document,
            Some(DaemonIdentity::current()),
            resolve,
        ));
        // Only the doctor's own path has it; the daemon's view must win.
        set_service_credential_paths_for_test(vec![configured.clone()]);
        let doctor_view = status(credential_file_checks_resolved(
            &document,
            Some(DaemonIdentity::current()),
            resolve,
        ));
        set_service_credential_paths_for_test(Vec::new());
        assert_eq!(
            (daemon_view.status, doctor_view.status),
            (CheckStatus::Ok, CheckStatus::Warn),
            "daemon: {}; doctor: {}",
            daemon_view.detail,
            doctor_view.detail
        );
        assert!(
            daemon_view.detail.contains(&configured_text),
            "{}",
            daemon_view.detail
        );
        assert!(
            doctor_view.detail.contains(&configured_text),
            "{}",
            doctor_view.detail
        );
    }

    #[test]
    fn doctor_reports_dialout_credential_files() {
        let dir = private_tempdir();
        let path = dir.path().display().to_string();
        let document = toml::from_str(&format!(
            "[[gnmi_dialout.targets]]\nname = \"collector\"\ntls_ca_file = {path:?}\ntls_cert_file = {path:?}\ntls_key_file = {path:?}\n"
        )).unwrap();
        let checks = credential_file_checks(&document, None);
        assert_eq!(checks.len(), 3);
        for field in ["tls_ca_file", "tls_cert_file", "tls_key_file"] {
            let check = checks
                .iter()
                .find(|check| check.name == format!("credentials.gnmi_dialout.targets[0].{field}"))
                .unwrap();
            assert_eq!(check.status, CheckStatus::Fail);
        }
    }

    #[test]
    fn proc_status_identity_uses_effective_ids() {
        let status = "Name:\trustbgpd\nUid:\t0\t998\t998\t998\nGid:\t0\t997\t997\t997\n";
        assert_eq!(
            parse_proc_status_identity(status),
            Some(crate::credential_file::DaemonIdentity { uid: 998, gid: 997 })
        );
        assert_eq!(parse_proc_status_identity("Name:\tx\n"), None);
    }

    #[test]
    fn state_dir_checks_cover_ok_missing_and_unwritable() {
        let dir = private_tempdir();
        let checks = state_dir_checks(dir.path(), None);
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].name, "state_dir.writable");
        assert_eq!(checks[0].status, CheckStatus::Ok);
        assert_eq!(checks[1].name, "state_dir.disk");
        assert_ne!(checks[1].status, CheckStatus::Fail);

        let missing = state_dir_checks(&dir.path().join("nope"), None);
        assert_eq!(missing.len(), 1);
        assert_eq!(missing[0].status, CheckStatus::Warn);
        assert!(missing[0].detail.contains("does not exist"));

        // Root writes regardless of the owner write bit, so only assert the
        // unwritable path as an unprivileged user.
        if !nix::unistd::geteuid().is_root() {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o555)).unwrap();
            let unwritable = state_dir_checks(dir.path(), None);
            assert_eq!(unwritable[0].status, CheckStatus::Fail);
            assert!(unwritable[0].detail.contains("fails the daemon's rule"));
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    #[test]
    fn disk_space_check_uses_shared_thresholds_for_config_and_state() {
        let dir = Path::new("/var/lib/rustbgpd");
        let fail = STATE_DIR_DISK_FAIL_BYTES - 1;
        let warn = STATE_DIR_DISK_WARN_BYTES - 1;
        let cases = [
            ("state_dir.disk", fail, CheckStatus::Fail),
            (
                "state_dir.disk",
                STATE_DIR_DISK_FAIL_BYTES,
                CheckStatus::Warn,
            ),
            ("state_dir.disk", warn, CheckStatus::Warn),
            ("state_dir.disk", STATE_DIR_DISK_WARN_BYTES, CheckStatus::Ok),
            ("config_dir.disk", fail, CheckStatus::Fail),
            (
                "config_dir.disk",
                STATE_DIR_DISK_FAIL_BYTES,
                CheckStatus::Warn,
            ),
            ("config_dir.disk", warn, CheckStatus::Warn),
            (
                "config_dir.disk",
                STATE_DIR_DISK_WARN_BYTES,
                CheckStatus::Ok,
            ),
        ];
        for (name, free, expected) in cases {
            let check = disk_space_check_for_free(name, dir, free, "fail advice", "warn advice");
            assert_eq!(
                (check.name.as_str(), check.status),
                (name, expected),
                "{check:?}"
            );
            assert!(check.detail.contains(dir.to_str().unwrap()), "{check:?}");
        }
    }

    #[test]
    fn config_dir_disk_check_is_omitted_when_it_shares_state_filesystem() {
        let own = Path::new("/proc/self");
        let root = private_tempdir();
        let config = root.path().join("router.toml");
        fs::write(&config, "").unwrap();
        let same = config_dir_disk_checks(own, &config, Some(root.path()));
        assert!(same.is_empty(), "{same:?}");
        let alone = config_dir_disk_checks(own, &config, None);
        assert_eq!(alone.len(), 1);
        assert_eq!(alone[0].name, "config_dir.disk");
        assert!(alone[0].detail.contains("free space for"), "{:?}", alone[0]);
        let low = disk_space_check_for_free(
            "config_dir.disk",
            Path::new("/etc/rustbgpd/config.toml"),
            STATE_DIR_DISK_WARN_BYTES - 1,
            "critically low — saved config changes cannot be written; free space or move the config file",
            "low — saved config changes are written here",
        );
        assert_eq!(low.status, CheckStatus::Warn);
        assert!(
            low.detail.contains("saved config changes are written here"),
            "{low:?}"
        );
        let critical = disk_space_check_for_free(
            "config_dir.disk",
            Path::new("/etc/rustbgpd/config.toml"),
            STATE_DIR_DISK_FAIL_BYTES - 1,
            "critically low — saved config changes cannot be written; free space or move the config file",
            "low — saved config changes are written here",
        );
        assert_eq!(critical.status, CheckStatus::Fail);
        assert!(
            critical
                .detail
                .contains("saved config changes cannot be written"),
            "{critical:?}"
        );
        assert!(
            critical.detail.contains("/etc/rustbgpd/config.toml"),
            "{critical:?}"
        );
        if filesystem_id(Path::new("/proc")) != filesystem_id(root.path()) {
            let separate =
                config_dir_disk_checks(own, Path::new("/proc/config.toml"), Some(root.path()));
            assert_eq!(separate.len(), 1);
            assert_eq!(separate[0].name, "config_dir.disk");
        }
    }

    #[test]
    fn config_dir_disk_check_skips_unreadable_daemon_path_and_yellows_real_error() {
        if nix::unistd::geteuid().is_root() {
            return;
        }
        use std::os::unix::fs::PermissionsExt as _;
        let own = Path::new("/proc/self");
        let root = private_tempdir();
        let locked = root.path().join("locked");
        fs::create_dir(&locked).unwrap();
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o000)).unwrap();
        let hidden = locked.join("config.toml");
        let skipped = config_dir_disk_checks(own, &hidden, None);
        fs::set_permissions(&locked, fs::Permissions::from_mode(0o700)).unwrap();
        assert!(skipped.is_empty(), "{skipped:?}");

        let missing = root.path().join("absent").join("config.toml");
        let yellow = config_dir_disk_checks(own, &missing, None);
        assert_eq!(yellow.len(), 1, "{yellow:?}");
        assert_eq!(yellow[0].name, "config_dir.disk");
        assert_eq!(yellow[0].status, CheckStatus::Warn);
        assert!(
            yellow[0].detail.contains("could not stat free space"),
            "{:?}",
            yellow[0]
        );
    }

    #[test]
    fn config_dir_disk_check_follows_symlink_target_disk_but_shows_link_path() {
        use std::os::unix::fs::symlink;
        let own = Path::new("/proc/self");
        let root = private_tempdir();
        let shm = if filesystem_id(Path::new("/dev/shm")) != filesystem_id(root.path()) {
            let dir = Path::new("/dev/shm").join(format!(
                "rustbgpd-doctor-symlink-{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::create_dir(&dir).unwrap();
            Some(dir)
        } else {
            None
        };
        let fallback = if shm.is_none() {
            Some(private_tempdir())
        } else {
            None
        };
        let target_dir = if let Some(dir) = &shm {
            dir.clone()
        } else {
            fallback.as_ref().unwrap().path().to_path_buf()
        };
        let target = target_dir.join("config.toml");
        fs::write(&target, "").unwrap();
        let link = root.path().join("config.toml");
        symlink(&target, &link).unwrap();
        let same_target_disk = config_dir_disk_checks(own, &link, Some(&target_dir));
        assert!(same_target_disk.is_empty(), "{same_target_disk:?}");
        let alone = config_dir_disk_checks(own, &link, None);
        assert_eq!(alone.len(), 1, "{alone:?}");
        assert!(
            alone[0].detail.contains(&link.display().to_string()),
            "{alone:?}"
        );
        assert!(
            !alone[0].detail.contains("rustbgpd-doctor-symlink"),
            "{alone:?}"
        );
        if let Some(dir) = shm {
            let _ = fs::remove_dir_all(dir);
        }
    }

    #[test]
    fn config_dir_disk_check_reads_disk_through_proc_pid_cwd() {
        let root = private_tempdir();
        let config = root.path().join("config.toml");
        fs::write(&config, "").unwrap();
        let mut child = std::process::Command::new("sleep")
            .arg("30")
            .current_dir(root.path())
            .spawn()
            .expect("spawn sleep");
        let daemon = PathBuf::from(format!("/proc/{}", child.id()));
        let config = Path::new("config.toml");
        let checks = config_dir_disk_checks(&daemon, config, None);
        let same_disk = config_dir_disk_checks(&daemon, config, Some(root.path()));
        let _ = child.kill();
        let _ = child.wait();
        assert_eq!(checks.len(), 1, "{checks:?}");
        assert!(same_disk.is_empty(), "{same_disk:?}");
        assert!(checks[0].detail.contains(" config.toml:"), "{checks:?}");
        assert!(!checks[0].detail.contains("/proc/"), "{checks:?}");
    }

    /// `root` and `cwd` stand in for the links of a daemon in a container. Its
    /// absolute symlinks lead to files that exist only below its root.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_daemon_path_with_an_absolute_symlink_stays_in_the_daemon_root() {
        use std::os::unix::fs::{MetadataExt as _, symlink};

        let proc_dir = private_tempdir();
        let root = proc_dir.path().join("root");
        fs::create_dir_all(root.join("doctor-only/v1")).unwrap();
        fs::create_dir(root.join("etc")).unwrap();
        fs::write(root.join("doctor-only/v1/router.toml"), "daemon").unwrap();
        symlink("v1", root.join("doctor-only/current")).unwrap();
        symlink("/doctor-only/current", root.join("etc/absolute")).unwrap();
        symlink("absolute", root.join("etc/relative")).unwrap();
        symlink("/doctor-only/v1/router.toml", root.join("etc/router.toml")).unwrap();
        symlink("root/etc", proc_dir.path().join("cwd")).unwrap();
        let inode = fs::metadata(root.join("doctor-only/v1/router.toml"))
            .unwrap()
            .ino();
        for path in [
            "/doctor-only/current/router.toml",
            "/etc/absolute/router.toml",
            "/etc/relative/router.toml",
            "absolute/router.toml",
            "relative/router.toml",
            "/etc/router.toml",
            "router.toml",
        ] {
            let file = open_daemon_path(proc_dir.path(), Path::new(path)).unwrap();
            assert_eq!(file.metadata().unwrap().ino(), inode, "{path}");
            let text = fs::read_to_string(descriptor_path(&file)).unwrap();
            assert_eq!(text, "daemon", "{path}");
        }
        let marker = root.join("doctor-only/v1").join(LAST_PERSIST_FILE);
        fs::write(marker, "2000").unwrap();
        assert_eq!(
            config_freshness_reference(proc_dir.path(), Path::new("/etc/absolute"), u32::MAX),
            Some(FreshnessReference::Seconds(2_000))
        );
        // The folder of a missing file, and the comparison with the state dir.
        for name in ["router.toml", "missing.toml"] {
            let config = Path::new("/etc/absolute").join(name);
            let alone = config_dir_disk_checks(proc_dir.path(), &config, None);
            assert!(alone[0].detail.starts_with("free space for"), "{alone:?}");
            let shared = config_dir_disk_checks(proc_dir.path(), &config, Some(&root));
            assert!(shared.is_empty(), "{shared:?}");
        }
        // Without openat2, only a path without an absolute symlink is opened.
        let link = |path: &str| absolute_symlink_target(&root, Path::new(path));
        assert_eq!(link("doctor-only/current/router.toml"), None);
        for path in ["etc/absolute/router.toml", "etc/relative/router.toml"] {
            let target = Path::new("/doctor-only/current/router.toml");
            assert_eq!(link(path).as_deref(), Some(target), "{path}");
        }
        symlink("loop", root.join("etc/loop")).unwrap();
        assert_eq!(link("etc/loop"), None);
    }

    /// `state_dir.writable` applies the daemon's owner and mode rule for the
    /// daemon's user rather than asking whether the invoking user can write:
    /// a group-writable directory the daemon refuses is red even though its
    /// owner can write it, and a directory owned by another user is red for a
    /// known daemon user but only yellow when doctor has to stand in.
    #[test]
    fn state_dir_writable_applies_the_daemon_owner_and_mode_rule() {
        use std::os::unix::fs::PermissionsExt;
        let dir = private_tempdir();
        let me = nix::unistd::geteuid().as_raw();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o770)).unwrap();
        let shared = state_dir_checks(dir.path(), Some(test_identity(me)));
        assert_eq!(shared[0].status, CheckStatus::Fail, "{:?}", shared[0]);
        assert!(
            shared[0]
                .detail
                .contains(&format!("the daemon's user (uid {me})"))
        );
        assert!(shared[0].detail.contains("mode 770"), "{:?}", shared[0]);
        assert_eq!(
            state_dir_checks(dir.path(), None)[0].status,
            CheckStatus::Fail
        );

        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let ok = state_dir_checks(dir.path(), Some(test_identity(me)));
        assert_eq!(ok[0].status, CheckStatus::Ok, "{:?}", ok[0]);
        assert!(ok[0].detail.contains("the daemon's user"));
        let stand_in = state_dir_checks(dir.path(), None);
        assert_eq!(stand_in[0].status, CheckStatus::Ok);
        assert!(
            stand_in[0]
                .detail
                .contains("no verified local daemon process")
        );

        let other = me.wrapping_add(1);
        let foreign = state_dir_checks(dir.path(), Some(test_identity(other)));
        assert_eq!(foreign[0].status, CheckStatus::Fail, "{:?}", foreign[0]);
        assert!(foreign[0].detail.contains(&format!("uid {other}")));

        // A root-owned 0755 directory suits a root daemon; an unprivileged
        // doctor without a verified daemon cannot tell, so it is yellow.
        let root_owned = fs::symlink_metadata("/").unwrap();
        let judged = state_dir_owner_check(
            Path::new("/"),
            Some(&root_owned),
            false,
            Some(test_identity(0)),
        );
        assert_eq!(judged.status, CheckStatus::Ok, "{judged:?}");
        if me != 0 {
            let judged = state_dir_owner_check(Path::new("/"), Some(&root_owned), false, None);
            assert_eq!(judged.status, CheckStatus::Warn, "{judged:?}");
            assert!(judged.detail.contains("owned by uid 0"), "{judged:?}");
        }

        // A symlinked directory is refused, as the daemon opens it with
        // O_NOFOLLOW.
        let link_root = private_tempdir();
        let link = link_root.path().join("state");
        std::os::unix::fs::symlink(dir.path(), &link).unwrap();
        assert_eq!(
            state_dir_checks(&link, Some(test_identity(me)))[0].status,
            CheckStatus::Fail
        );
        // `state/` and `state/.` name the same entry; reading their metadata
        // as spelled would follow the symlink and pass it.
        for spelling in [link.join(""), link.join(".")] {
            let judged = state_dir_checks(&spelling, Some(test_identity(me)));
            assert_eq!(judged[0].status, CheckStatus::Fail, "{judged:?}");
        }
        fs::create_dir(dir.path().join("sub")).unwrap();
        assert_eq!(
            state_dir_checks(&dir.path().join("sub/.."), Some(test_identity(me)))[0].status,
            CheckStatus::Fail
        );
    }

    /// The daemon refuses a runtime state directory reachable through a
    /// foreign or shared-writable ancestor, whatever the final directory's
    /// own owner and mode. Doctor applies the same rule to the parent
    /// directories and only warns when it lacks the daemon's group.
    #[test]
    fn state_dir_writable_checks_ancestors_like_the_daemon() {
        use std::os::unix::fs::PermissionsExt;
        let me = nix::unistd::geteuid().as_raw();
        let my_gid = nix::unistd::getegid().as_raw();
        let identity = test_identity(me);
        let root = private_tempdir();
        let parent = root.path().join("shared");
        let state = parent.join("state");
        fs::create_dir(&parent).unwrap();
        fs::create_dir(&state).unwrap();
        fs::set_permissions(&state, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            state_dir_checks(&state, Some(identity))[0].status,
            CheckStatus::Ok
        );

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o777)).unwrap();
        let world = state_dir_checks(&state, Some(identity));
        assert_eq!(world[0].status, CheckStatus::Fail, "{:?}", world[0]);
        assert!(world[0].detail.contains("shared"), "{:?}", world[0]);
        let missing = state_dir_checks(&parent.join("absent"), Some(identity));
        assert_eq!(missing[0].status, CheckStatus::Fail, "{:?}", missing[0]);
        assert!(missing[0].detail.contains("shared"), "{:?}", missing[0]);

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o1777)).unwrap();
        assert_eq!(
            state_dir_checks(&state, Some(identity))[0].status,
            CheckStatus::Ok,
            "a sticky shared parent is accepted"
        );

        fs::set_permissions(&parent, fs::Permissions::from_mode(0o770)).unwrap();
        assert_eq!(
            state_dir_checks(&state, Some(identity))[0].status,
            CheckStatus::Ok,
            "the daemon's own group may write an ancestor"
        );
        let other_group = DaemonIdentity {
            uid: me,
            gid: my_gid.wrapping_add(1),
        };
        let shared = state_dir_checks(&state, Some(other_group));
        assert_eq!(shared[0].status, CheckStatus::Fail, "{:?}", shared[0]);
        assert!(shared[0].detail.contains("chmod go-w"), "{:?}", shared[0]);
        let unknown = state_dir_checks(&state, None);
        assert_eq!(unknown[0].status, CheckStatus::Warn, "{:?}", unknown[0]);
        assert!(
            unknown[0].detail.contains("group is not known"),
            "{:?}",
            unknown[0]
        );
        fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    }

    #[test]
    fn missing_state_dir_checks_physical_parents_of_an_existing_symlink() {
        use std::os::unix::fs::{PermissionsExt as _, symlink};
        let root = private_tempdir();
        let shared = root.path().join("shared");
        let private = shared.join("private");
        fs::create_dir_all(&private).unwrap();
        fs::set_permissions(&private, fs::Permissions::from_mode(0o700)).unwrap();
        let link = root.path().join("link");
        symlink(&private, &link).unwrap();
        let identity = Some(DaemonIdentity::current());
        for mode in [0o777, 0o1777] {
            fs::set_permissions(&shared, fs::Permissions::from_mode(mode)).unwrap();
            for suffix in ["absent", "absent/state"] {
                let checks = state_dir_checks(&link.join(suffix), identity);
                let check = &checks[0];
                if mode == 0o777 {
                    assert_eq!(check.status, CheckStatus::Fail, "{check:?}");
                    assert!(check.detail.contains("shared"), "{check:?}");
                } else {
                    assert_eq!(check.status, CheckStatus::Warn, "{check:?}");
                    assert!(check.detail.contains("does not exist yet"), "{check:?}");
                }
            }
        }
    }

    /// Only an absent path is "not created yet": a regular file or a dangling
    /// symlink where the state dir belongs is refused by the daemon, so it is
    /// red rather than the yellow first-deploy hint.
    #[test]
    fn state_dir_file_or_dangling_symlink_is_red_not_missing() {
        let root = private_tempdir();
        let me = nix::unistd::geteuid().as_raw();
        let missing = state_dir_checks(&root.path().join("absent"), Some(test_identity(me)));
        assert_eq!(missing[0].status, CheckStatus::Warn, "{missing:?}");
        assert!(missing[0].detail.contains("does not exist yet"));

        let file = root.path().join("file");
        fs::write(&file, b"").unwrap();
        let judged = state_dir_checks(&file, Some(test_identity(me)));
        assert_eq!(judged[0].status, CheckStatus::Fail, "{judged:?}");
        assert!(judged[0].detail.contains("fails the daemon's rule"));

        let dangling = root.path().join("dangling");
        std::os::unix::fs::symlink(root.path().join("absent"), &dangling).unwrap();
        let judged = state_dir_checks(&dangling, Some(test_identity(me)));
        assert_eq!(judged[0].status, CheckStatus::Fail, "{judged:?}");
        assert!(judged[0].detail.contains("not a symlink"));
    }

    /// A non-root daemon must read, search and write its own state dir: an
    /// owned 0600 directory passes the startup rule but cannot be opened for
    /// a listing or entered, so doctor reports it red. Root is exempt.
    #[test]
    fn state_dir_needs_owner_read_write_and_search() {
        use std::os::unix::fs::PermissionsExt;
        let dir = private_tempdir();
        let me = nix::unistd::geteuid().as_raw();
        let owner_check = |mode: u32, uid: u32| {
            fs::set_permissions(dir.path(), fs::Permissions::from_mode(mode)).unwrap();
            let metadata = fs::symlink_metadata(dir.path()).unwrap();
            state_dir_owner_check(dir.path(), Some(&metadata), false, Some(test_identity(uid)))
        };
        if me != 0 {
            let unsearchable = owner_check(0o600, me);
            assert_eq!(unsearchable.status, CheckStatus::Fail, "{unsearchable:?}");
            assert!(unsearchable.detail.contains("read, write and search"));
        }
        assert_eq!(owner_check(0o700, me).status, CheckStatus::Ok);
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        // A root daemon keeps today's behavior: root needs no owner bits.
        let root_dir = fs::symlink_metadata("/").unwrap();
        assert_eq!(
            state_dir_owner_check(
                Path::new("/"),
                Some(&root_dir),
                false,
                Some(test_identity(0))
            )
            .status,
            CheckStatus::Ok
        );
    }

    /// A correctly owned 0700 directory on a read-only mount is red: the
    /// daemon cannot write there. Mounting one needs privilege, so this
    /// covers the decision with the mount flag as input.
    #[test]
    fn state_dir_on_a_read_only_mount_is_red() {
        let dir = private_tempdir();
        let me = nix::unistd::geteuid().as_raw();
        let metadata = fs::symlink_metadata(dir.path()).unwrap();
        let writable =
            state_dir_owner_check(dir.path(), Some(&metadata), false, Some(test_identity(me)));
        assert_eq!(writable.status, CheckStatus::Ok, "{writable:?}");
        let read_only =
            state_dir_owner_check(dir.path(), Some(&metadata), true, Some(test_identity(me)));
        assert_eq!(read_only.status, CheckStatus::Fail, "{read_only:?}");
        assert!(
            read_only.detail.contains("read-only filesystem"),
            "{read_only:?}"
        );
    }

    /// A verified local daemon's relative runtime state dir resolves against
    /// the daemon's working directory, and a daemon under another root is
    /// skipped rather than read through `/proc/<pid>/root`.
    #[test]
    fn daemon_state_dir_follows_the_daemon_cwd_and_root() {
        let own = Path::new("/proc/self");
        let cwd = std::env::current_dir().unwrap();
        assert_eq!(
            daemon_state_dir(own, Path::new("/"), Path::new("state")),
            Ok(cwd.join("state"))
        );
        assert_eq!(
            daemon_state_dir(own, Path::new("/"), Path::new("/var/lib/rustbgpd")),
            Ok(PathBuf::from("/var/lib/rustbgpd"))
        );
        // A tempdir stands in for a host root other than the daemon's.
        let other_root = private_tempdir();
        let skipped =
            daemon_state_dir(own, other_root.path(), Path::new("/var/lib/rustbgpd")).unwrap_err();
        assert!(
            skipped.contains("run doctor inside the daemon's mount namespace"),
            "{skipped}"
        );
        // The process's cwd is resolved, not this process's: a missing
        // procfs entry is an error, never a silent fallback to our cwd.
        let missing = private_tempdir();
        let unresolved =
            daemon_state_dir(missing.path(), Path::new("/"), Path::new("state")).unwrap_err();
        assert!(unresolved.contains("working directory"), "{unresolved}");
    }

    #[test]
    fn default_bundle_falls_back_when_a_directory_cannot_store_it() {
        let dirs = [private_tempdir(), private_tempdir(), private_tempdir()];
        let [cwd, state, temp] = dirs.each_ref().map(|dir| dir.path().join("dir"));
        let bundle = Bundle {
            files: vec![("manifest.json".into(), b"{}".to_vec())],
        };
        let save = |output: Option<&Path>| bundle.save(output, &cwd, &state, &temp, 1);
        assert!(save(None).is_err());
        // Each earlier choice works as soon as it exists.
        for dir in [&temp, &state, &cwd] {
            fs::create_dir(dir).unwrap();
            let path = dir.join("rustbgpd-doctor-1.tar.gz");
            assert_eq!(save(None).unwrap(), path);
            assert_eq!(find(&extract_bundle(&path), "manifest.json"), "{}");
        }
        // An explicit path has no fallback.
        assert!(save(Some(&cwd.join("missing/bundle.tar.gz"))).is_err());
        assert_eq!(fs::read_dir(&cwd).unwrap().count(), 1);
    }

    /// The bundle carries the effective config and log lines, so it and its
    /// entries must be owner-only, including when it falls back to a shared
    /// temporary directory or overwrites an existing `--output` file.
    #[test]
    fn bundle_file_and_entries_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = private_tempdir();
        let bundle = Bundle {
            files: vec![("manifest.json".into(), b"{}".to_vec())],
        };
        let default = bundle
            .save(None, dir.path(), dir.path(), dir.path(), 7)
            .unwrap();
        let explicit = dir.path().join("explicit.tar.gz");
        fs::write(&explicit, b"old").unwrap();
        fs::set_permissions(&explicit, fs::Permissions::from_mode(0o644)).unwrap();
        let written = bundle
            .save(Some(&explicit), dir.path(), dir.path(), dir.path(), 7)
            .unwrap();
        for path in [default, written] {
            let mode = fs::metadata(&path).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{}", path.display());
            let file = fs::File::open(&path).unwrap();
            let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(file));
            for entry in archive.entries().unwrap() {
                assert_eq!(entry.unwrap().header().mode().unwrap() & 0o777, 0o600);
            }
        }
    }

    #[test]
    fn bundle_output_replaces_existing_regular_file_and_keeps_it_on_failure() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
        let dir = private_tempdir();
        let bundle = Bundle {
            files: vec![("manifest.json".into(), b"new".to_vec())],
        };
        let explicit = dir.path().join("explicit.tar.gz");
        fs::write(&explicit, b"old").unwrap();
        fs::set_permissions(&explicit, fs::Permissions::from_mode(0o644)).unwrap();
        let old_inode = fs::metadata(&explicit).unwrap().ino();
        let written = bundle
            .save(Some(&explicit), dir.path(), dir.path(), dir.path(), 7)
            .unwrap();
        assert_eq!(written, explicit);
        let metadata = fs::metadata(&explicit).unwrap();
        assert_ne!(metadata.ino(), old_inode, "output must be a fresh file");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(find(&extract_bundle(&explicit), "manifest.json"), "new");
        let inode = metadata.ino();
        let old = fs::read(&explicit).unwrap();
        let failing = Bundle {
            files: vec![("bad\0name".into(), b"partial".to_vec())],
        };
        assert!(
            failing
                .save(Some(&explicit), dir.path(), dir.path(), dir.path(), 8)
                .is_err()
        );
        assert_eq!(
            fs::read(&explicit).unwrap(),
            old,
            "failed write replaces old"
        );
        assert_eq!(fs::metadata(&explicit).unwrap().ino(), inode);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }

    #[test]
    fn bundle_output_follows_a_symlink_as_before() {
        use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _, symlink};
        let dir = private_tempdir();
        let target = dir.path().join("target.tar.gz");
        fs::write(&target, b"old").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        let inode = fs::metadata(&target).unwrap().ino();
        let link = dir.path().join("link.tar.gz");
        symlink(&target, &link).unwrap();
        let bundle = Bundle {
            files: vec![("manifest.json".into(), b"new".to_vec())],
        };
        assert_eq!(
            bundle
                .save(Some(&link), dir.path(), dir.path(), dir.path(), 7)
                .unwrap(),
            link
        );
        assert!(
            fs::symlink_metadata(&link)
                .unwrap()
                .file_type()
                .is_symlink()
        );
        let metadata = fs::metadata(&target).unwrap();
        assert_eq!(metadata.ino(), inode);
        assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
        assert_eq!(find(&extract_bundle(&target), "manifest.json"), "new");
    }

    #[test]
    fn bundle_output_does_not_chmod_a_non_regular_file() {
        use std::os::unix::fs::PermissionsExt as _;
        let dir = private_tempdir();
        let bundle = Bundle {
            files: vec![("manifest.json".into(), b"{}".to_vec())],
        };
        let dev_null = Path::new("/dev/null");
        let before = fs::metadata(dev_null).unwrap().permissions().mode() & 0o777;
        let written = bundle
            .save(Some(dev_null), dir.path(), dir.path(), dir.path(), 7)
            .unwrap();
        assert_eq!(written, dev_null);
        let after = fs::metadata(dev_null).unwrap().permissions().mode() & 0o777;
        assert_eq!(after, before, "/dev/null mode must not change");
    }

    fn doctor_listener_test_ip() -> std::net::IpAddr {
        std::env::var("RBGPD_DOCTOR_TEST_BIND_IP").map_or_else(
            |_| "127.0.0.2".parse().unwrap(),
            |ip| {
                let ip: std::net::IpAddr = ip.parse().unwrap();
                assert!(
                    !ip.is_loopback() && !ip.is_unspecified(),
                    "lab address must be non-loopback"
                );
                ip
            },
        )
    }

    #[tokio::test]
    async fn listener_default_keeps_failed_probe_task_even_when_other_family_reachable() {
        let task = ProbeTask {
            identity: ProbeTaskIdentity {
                name: "bgp.listener".to_string(),
                label: "BGP listener".to_string(),
                addr: "[::1]:179".to_string(),
            },
            handle: tokio::spawn(async { panic!("deliberately failed listener probe task") }),
        };
        let reachable = Check {
            name: "bgp.listener".to_string(),
            status: CheckStatus::Ok,
            detail: "BGP listener 127.0.0.1:179 reachable".to_string(),
        };
        let (mut checks, task_failed) = collect_probe_tasks(vec![task]).await;
        checks.push(reachable);
        let check = listener_probe_summary(checks, task_failed, false);
        assert_eq!(check.status, CheckStatus::Fail);
        assert!(check.detail.contains("probe task failed"));
        assert!(check.detail.contains("127.0.0.1:179 reachable"));
    }

    #[test]
    fn listener_default_accepts_either_family_but_explicit_requires_every_bind() {
        let result = |status, detail: &str| Check {
            name: "bgp.listener".to_string(),
            status,
            detail: detail.to_string(),
        };
        let one_family = || {
            vec![
                result(CheckStatus::Ok, "BGP listener 127.0.0.1:179 reachable"),
                result(CheckStatus::Fail, "BGP listener [::1]:179 unreachable"),
            ]
        };
        assert_eq!(
            listener_probe_summary(one_family(), false, false).status,
            CheckStatus::Ok
        );
        assert_eq!(
            listener_probe_summary(one_family(), false, true).status,
            CheckStatus::Fail
        );
        let neither_family = vec![
            result(CheckStatus::Fail, "BGP listener 127.0.0.1:179 unreachable"),
            result(CheckStatus::Fail, "BGP listener [::1]:179 unreachable"),
        ];
        assert_eq!(
            listener_probe_summary(neither_family, false, false).status,
            CheckStatus::Fail
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn network_namespace_check_works_when_the_link_is_denied() {
        assert!(shares_network_namespace(std::process::id()));
        assert!(!shares_network_namespace(u32::MAX));

        // Without root, another user's namespace link is denied. Init runs as
        // root, so an unprivileged test run takes the fallback. Run the
        // assertion only when both processes see the same net/dev inode.
        use std::os::unix::fs::MetadataExt as _;
        let denied = fs::read_link("/proc/1/ns/net")
            .is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied);
        let netdev = |pid: &str| fs::metadata(format!("/proc/{pid}/net/dev")).ok();
        let same_namespace = matches!(
            (netdev("self"), netdev("1")),
            (Some(local), Some(daemon))
                if (local.dev(), local.ino()) == (daemon.dev(), daemon.ino())
        );
        if denied && same_namespace {
            assert!(shares_network_namespace(1));
        }
    }

    #[tokio::test]
    async fn listener_other_namespace_ignores_cli_loopback_and_keeps_missing_bind() {
        let document = toml::Value::Table(toml::Table::new());
        let endpoint = "unix:///run/rustbgpd/grpc.sock";
        // A service in the CLI's namespace must not count as the daemon.
        let decoy = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = decoy.local_addr().unwrap().port();
        let bound = [SocketAddr::from(([0; 4], port))];
        let check = listener_reachability_check(&document, endpoint, false, port, &bound).await;
        assert_eq!(check.status, CheckStatus::Warn, "{}", check.detail);
        assert!(check.detail.contains(&format!("did not bind [::]:{port}")));
        assert!(check.detail.contains("cannot probe this bind"));
        assert!(!check.detail.contains("reachable"));
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn listener_unknown_namespace_skips_explicit_loopback() {
        let document = toml::from_str("[global]\nlisten_addresses = ['::1']").unwrap();
        let endpoint = "unix:///run/rustbgpd/grpc.sock";
        let same_netns = host_ipv6_is_local(None, endpoint);
        let check = listener_reachability_check(&document, endpoint, same_netns, 0, &[]).await;
        assert_eq!(check.status, CheckStatus::Warn, "{}", check.detail);
        assert!(check.detail.contains("cannot probe this bind"));
    }

    #[tokio::test]
    async fn listener_remote_hostname_uses_only_an_unambiguous_wildcard_port() {
        let document = toml::from_str("[global]\nlisten_port = 0").unwrap();
        // The uppercase spelling exercises the remote hostname path on loopback.
        let endpoint = "https://LOCALHOST:50051";
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let v4 = SocketAddr::from(([0; 4], port));
        let v6 = SocketAddr::from(([0; 8], port));
        let shared = listener_reachability_check(&document, endpoint, false, 0, &[v4, v6]).await;
        assert_eq!(shared.status, CheckStatus::Ok, "{}", shared.detail);
        let reachable = format!("TCP endpoint (owner unverified) LOCALHOST:{port} reachable");
        assert!(shared.detail.contains(&reachable));
        let single = listener_reachability_check(&document, endpoint, false, 0, &[v4]).await;
        assert_eq!(single.status, CheckStatus::Warn, "{}", single.detail);
        assert!(single.detail.contains("IPv6 may be unavailable"));
        assert!(single.detail.contains(&reachable));

        let other = SocketAddr::from(([0; 8], port - 1));
        let split = listener_reachability_check(&document, endpoint, false, 0, &[v4, other]).await;
        assert_eq!(split.status, CheckStatus::Warn, "{}", split.detail);
        assert!(split.detail.contains("skipped TCP probe"));
        assert!(split.detail.contains(&v4.to_string()));
        assert!(split.detail.contains(&other.to_string()));
    }

    #[tokio::test]
    async fn listener_scoped_management_probes_ipv6_wildcard_port_with_zone() {
        let document = toml::from_str("[global]\nlisten_port = 0").unwrap();
        let check = listener_reachability_check(
            &document,
            "https://[fe80::1%no-such-test-interface]:50051",
            false,
            0,
            &[
                "0.0.0.0:31001".parse().unwrap(),
                "[::]:31002".parse().unwrap(),
            ],
        )
        .await;
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check
                .detail
                .contains("[fe80::1%no-such-test-interface]:31002 unreachable"),
            "{}",
            check.detail
        );
    }

    #[tokio::test]
    async fn probe_resolves_a_named_ipv6_zone() {
        // Loopback has no link-local route, so the connect fails, but only
        // after the interface name resolved.
        let unknown = probe_tcp("[fe80::1%no-such-test-interface]:9")
            .await
            .unwrap_err();
        assert!(unknown.contains("lookup"), "{unknown}");
        let known = probe_tcp("[fe80::1%lo]:9").await.unwrap_err();
        assert!(!known.contains("lookup"), "{known}");
    }

    #[tokio::test]
    async fn listener_implicit_port_ipv6_management_keeps_missing_local_bind_red() {
        let explicit = toml::from_str("[global]\nlisten_addresses = ['::1']").unwrap();
        for endpoint in ["http://[::1]", "https://[::1]", "[::1]", "http://[::1]/"] {
            assert!(local_daemon(endpoint), "{endpoint}");
            assert_eq!(daemon_probe_host(endpoint).as_deref(), Some("::1"));
            // Port zero has no listener; no IPv6 family support is required.
            let check = listener_reachability_check(&explicit, endpoint, false, 0, &[]).await;
            assert_eq!(
                check.status,
                CheckStatus::Fail,
                "{endpoint}: {}",
                check.detail
            );
            assert!(check.detail.contains("[::1]:0 unreachable"));
        }
    }

    #[tokio::test]
    async fn listener_ipv6_only_formats_endpoint_and_remote_loopback_is_not_cli_local() {
        let Ok(listener) = tokio::net::TcpListener::bind("[::1]:0").await else {
            return;
        };
        let port = listener.local_addr().unwrap().port();
        let explicit = toml::from_str("[global]\nlisten_addresses = ['::1']").unwrap();
        let check = listener_reachability_check(
            &explicit,
            "unix:///run/rustbgpd/grpc.sock",
            true,
            port,
            &[listener.local_addr().unwrap()],
        )
        .await;
        assert_eq!(check.status, CheckStatus::Ok, "{}", check.detail);
        assert!(check.detail.contains(&format!("[::1]:{port}")));
        let check = listener_reachability_check(
            &explicit,
            "https://192.0.2.10:50051",
            false,
            port,
            &[listener.local_addr().unwrap()],
        )
        .await;
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("remote CLI cannot probe this bind"));
    }

    #[test]
    fn listener_probe_host_follows_the_daemon_address() {
        let explicit =
            toml::from_str("[global]\nlisten_addresses = ['192.0.2.10', '2001:db8::10']").unwrap();
        for endpoint in [
            "unix:///run/rustbgpd/grpc.sock",
            "http://10.0.0.5:50051",
            "https://rr1.example.net:50051",
        ] {
            assert_eq!(
                listener_probe_hosts(&explicit, endpoint),
                ["192.0.2.10", "2001:db8::10"]
            );
        }
        let wildcard = toml::from_str("[global]").unwrap();
        assert_eq!(
            listener_probe_hosts(&wildcard, "unix:///run/rustbgpd/grpc.sock"),
            ["127.0.0.1", "::1"]
        );
        assert_eq!(
            listener_probe_hosts(&wildcard, "http://[::1]:50051"),
            ["127.0.0.1", "::1"]
        );
        assert_eq!(
            listener_probe_hosts(&wildcard, "http://10.0.0.5:50051"),
            ["10.0.0.5"]
        );
        assert_eq!(
            listener_probe_hosts(&wildcard, "https://rr1.example.net:50051"),
            ["rr1.example.net"]
        );
    }

    #[test]
    fn run_context_classification() {
        assert_eq!(classify_run_context("systemd", false), "systemd");
        assert_eq!(classify_run_context("systemd", true), "container");
        assert_eq!(classify_run_context("init", true), "container");
        assert_eq!(classify_run_context("bash", false), "unknown");
    }

    #[test]
    fn cmdline_config_path_takes_first_non_flag_argument() {
        assert_eq!(
            parse_cmdline_config_path(b"rustbgpd\xff\0/etc/rustbgpd/prod.toml\0--label\0bad\xff\0"),
            Some("/etc/rustbgpd/prod.toml".to_string()),
        );
        assert_eq!(
            parse_cmdline_config_path(b"rustbgpd\0/etc/rustbgpd/prod.toml\0"),
            Some("/etc/rustbgpd/prod.toml".to_string())
        );
        assert_eq!(
            parse_cmdline_config_path(b"rustbgpd\0--check\0/n/c.toml\0"),
            Some("/n/c.toml".to_string())
        );
        assert_eq!(parse_cmdline_config_path(b"rustbgpd\0"), None);
    }

    /// The packaged systemd unit puts `--runtime-state-dir DIR` before the
    /// config path; the flag's value is not the config file.
    #[test]
    fn cmdline_config_path_skips_flag_values() {
        assert_eq!(
            parse_cmdline_config_path(
                b"rustbgpd\0--runtime-state-dir\0/var/lib/rustbgpd\0/etc/rustbgpd/config.toml\0"
            ),
            Some("/etc/rustbgpd/config.toml".to_string())
        );
        assert_eq!(
            parse_cmdline_config_path(b"rustbgpd\0--runtime-state-dir\0/var/lib/rustbgpd\0"),
            None
        );
        assert_eq!(
            parse_cmdline_config_path(b"rustbgpd\0--check\0--diff\0/old.toml\0/new.toml\0"),
            Some("/new.toml".to_string())
        );
    }

    #[test]
    fn proc_start_time_parses_stat_field_22_past_comm_spaces() {
        // comm with spaces and parens: fields resume after the last ')'.
        let stat = "1234 (rust bgpd (x)) S 1 0 0 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 5000 0 0";
        // starttime = 5000 ticks at 100 Hz = 50s after btime.
        assert_eq!(parse_proc_start_unix(stat, 1_000_000, 100), Some(1_000_050));
        assert_eq!(parse_proc_start_unix("garbage", 0, 100), None);
    }

    #[test]
    fn config_modified_after_daemon_start_is_yellow_with_reload_advice() {
        let secs = |s| Duration::from_secs(s);
        let stale = config_freshness_check(
            7,
            "-router's config.toml",
            secs(2_000),
            FreshnessReference::Seconds(1_000),
        );
        assert_eq!(stale.status, CheckStatus::Warn);
        assert!(stale.detail.contains("`rbgp reload`"), "{}", stale.detail);
        assert!(
            stale
                .detail
                .contains(r"`rustbgpd --check './-router'\''s config.toml'`"),
            "{}",
            stale.detail
        );
        let fresh = config_freshness_check(
            7,
            "/etc/rustbgpd/config.toml",
            secs(1_000),
            FreshnessReference::Seconds(1_000),
        );
        assert_eq!(fresh.status, CheckStatus::Ok);
        assert!(
            fresh.detail.contains("config-file marker"),
            "{}",
            fresh.detail
        );
        assert!(
            fresh
                .detail
                .contains("does not prove effective runtime agreement"),
            "{}",
            fresh.detail
        );
        assert!(!fresh.detail.contains("last applied"), "{}", fresh.detail);
    }

    /// The regression: the daemon rewrites its own config file on every
    /// runtime mutation, so a mtime past process start is not evidence of an
    /// operator edit. The check must judge against the daemon's own
    /// last-persist marker — and must still warn when the file really did
    /// move past it.
    #[test]
    fn freshness_reference_prefers_the_daemon_last_persist_marker() {
        let dir = private_tempdir();
        fs::write(dir.path().join(LAST_PERSIST_FILE), "2000.000000000\n").unwrap();
        let marker = FreshnessReference::Exact(Duration::from_secs(2_000));

        // The marker wins over process start: an unusable pid cannot
        // contribute a fallback, so the reference can only be the marker.
        assert_eq!(
            config_freshness_reference(Path::new("/proc/self"), dir.path(), u32::MAX),
            Some(marker)
        );

        // A daemon-authored write leaves the config mtime AT the marker.
        let after_daemon_write = config_freshness_check(
            1,
            "/var/lib/rustbgpd/config.toml",
            Duration::from_secs(2_000),
            marker,
        );
        assert_eq!(
            after_daemon_write.status,
            CheckStatus::Ok,
            "{}",
            after_daemon_write.detail
        );

        // A genuine external edit lands past it and must still be yellow.
        let after_external_edit = config_freshness_check(
            1,
            "/var/lib/rustbgpd/config.toml",
            Duration::from_secs(2_001),
            marker,
        );
        assert_eq!(
            after_external_edit.status,
            CheckStatus::Warn,
            "{}",
            after_external_edit.detail
        );
        assert!(
            after_external_edit.detail.contains("`rbgp reload`"),
            "{}",
            after_external_edit.detail
        );
    }

    /// No marker (no writable state dir, or an older daemon) degrades to the
    /// previous behaviour rather than skipping the check.
    #[test]
    fn freshness_reference_falls_back_to_process_start_without_a_marker() {
        let dir = private_tempdir();
        assert_eq!(last_persist_marker(dir.path()), None);
        assert_eq!(
            config_freshness_reference(Path::new("/proc/self"), dir.path(), std::process::id()),
            proc_start_unix(std::process::id()).map(FreshnessReference::Seconds)
        );
    }

    /// Load-bearing: an external edit in the same second as the daemon's
    /// marker must warn. At whole seconds it compared equal and read OK.
    #[test]
    fn same_second_external_edit_is_yellow() {
        let dir = private_tempdir();
        let config = dir.path().join("config.toml");
        // The daemon read the file at `.000000100` into some second; the
        // operator saved again later in that same second.
        fs::write(dir.path().join(LAST_PERSIST_FILE), "2000.000000100\n").unwrap();
        let reference =
            config_freshness_reference(Path::new("/proc/self"), dir.path(), u32::MAX).unwrap();
        let edited = config_freshness_check(
            1,
            &config.display().to_string(),
            Duration::new(2_000, 500_000_000),
            reference,
        );
        assert_eq!(edited.status, CheckStatus::Warn, "{}", edited.detail);
        let unchanged =
            config_freshness_check(1, "config.toml", Duration::new(2_000, 100), reference);
        assert_eq!(unchanged.status, CheckStatus::Ok, "{}", unchanged.detail);

        // The same edit on a real file, 400 ms after the marker the daemon
        // would have written for it. The mtimes are set explicitly, so the
        // filesystem's timestamp tick cannot make the two writes equal.
        let set_mtime = |contents: &str, mtime: Duration| {
            fs::write(&config, contents).unwrap();
            fs::File::options()
                .write(true)
                .open(&config)
                .unwrap()
                .set_modified(std::time::UNIX_EPOCH + mtime)
                .unwrap();
            mtime_since_epoch(&config).unwrap()
        };
        let read = set_mtime("a = 1\n", Duration::new(1_800_000_000, 100));
        fs::write(
            dir.path().join(LAST_PERSIST_FILE),
            format!("{}.{:09}\n", read.as_secs(), read.subsec_nanos()),
        )
        .unwrap();
        let edited = set_mtime("a = 2\n", Duration::new(1_800_000_000, 400_000_100));
        assert!(
            edited.as_secs() == read.as_secs() && edited > read,
            "the filesystem kept sub-second mtimes: read {read:?}, edited {edited:?}"
        );
        let reference =
            config_freshness_reference(Path::new("/proc/self"), dir.path(), u32::MAX).unwrap();
        let check = config_freshness_check(1, "config.toml", edited, reference);
        assert_eq!(check.status, CheckStatus::Warn, "{}", check.detail);
    }

    /// An older daemon's whole-second marker keeps the second-resolution
    /// comparison instead of warning on every sub-second mtime.
    #[test]
    fn whole_second_marker_keeps_second_resolution() {
        let dir = private_tempdir();
        fs::write(dir.path().join(LAST_PERSIST_FILE), "2000\n").unwrap();
        let reference =
            config_freshness_reference(Path::new("/proc/self"), dir.path(), u32::MAX).unwrap();
        assert_eq!(reference, FreshnessReference::Seconds(2_000));
        let same = config_freshness_check(1, "c", Duration::new(2_000, 7), reference);
        assert_eq!(same.status, CheckStatus::Ok);
        let later = config_freshness_check(1, "c", Duration::new(2_001, 0), reference);
        assert_eq!(later.status, CheckStatus::Warn);
        fs::write(dir.path().join(LAST_PERSIST_FILE), "2000.12\n").unwrap();
        assert_eq!(last_persist_marker(dir.path()), None, "malformed fraction");
    }

    #[cfg(unix)]
    #[test]
    fn state_dir_named_pipes_are_refused_without_blocking() {
        use std::os::unix::fs::{FileTypeExt as _, MetadataExt as _, PermissionsExt as _};

        fn wait<T: Send + 'static>(
            fifo: &std::path::Path,
            label: &str,
            run: impl FnOnce() -> T + Send + 'static,
        ) -> T {
            use std::os::unix::fs::OpenOptionsExt as _;

            let (tx, rx) = std::sync::mpsc::channel();
            let worker = std::thread::spawn(move || {
                let _ = tx.send(run());
            });
            let Ok(value) = rx.recv_timeout(Duration::from_secs(10)) else {
                let _ = fs::OpenOptions::new()
                    .write(true)
                    .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
                    .open(fifo);
                let _ = worker.join();
                panic!("{label} blocked on a named pipe");
            };
            value
        }

        let dir = private_tempdir();
        let state = dir.path().to_path_buf();
        let marker = state.join(LAST_PERSIST_FILE);
        nix::unistd::mkfifo(&marker, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        fs::set_permissions(&marker, fs::Permissions::from_mode(0o600)).unwrap();
        let discovered = marker.clone();
        let error = wait(&marker, "discovered config", move || {
            read_doctor_config(&discovered).unwrap_err()
        });
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);

        let marker_inode = fs::symlink_metadata(&marker).unwrap().ino();
        let marker_state = state.clone();
        let marker_result = wait(&marker, "config-last-persist", move || {
            last_persist_marker(&marker_state)
        });
        assert_eq!(marker_result, None);
        let marker_meta = fs::symlink_metadata(&marker).unwrap();
        assert!(marker_meta.file_type().is_fifo());
        assert_eq!(marker_meta.ino(), marker_inode);
        assert_eq!(marker_meta.mode() & 0o7777, 0o600);

        // A pipe that holds a valid marker is still not a state file. The
        // open reader keeps the bytes after the writer has closed.
        let _reader = open_state_file(&marker, true).unwrap();
        fs::write(&marker, "2000.000000000\n").unwrap();
        let marker_state = state.clone();
        let filled_result = wait(&marker, "filled config-last-persist", move || {
            last_persist_marker(&marker_state)
        });
        assert_eq!(filled_result, None, "a filled pipe was read as a marker");

        // Nor is an endless device behind a symlink, or a file of any length.
        fs::remove_file(&marker).unwrap();
        std::os::unix::fs::symlink("/dev/zero", &marker).unwrap();
        assert_eq!(last_persist_marker(&state), None);
        fs::remove_file(&marker).unwrap();
        fs::write(&marker, format!("2000.000000000{}", " ".repeat(4096))).unwrap();
        assert_eq!(last_persist_marker(&state), None, "the read is not bounded");
        fs::write(&marker, format!("{}.999999999\n", u64::MAX)).unwrap();
        assert!(
            last_persist_marker(&state).is_some(),
            "longest valid marker"
        );

        let crash = state.join("crash");
        fs::create_dir(&crash).unwrap();
        let report = crash.join("panic-0000000001-000.toml");
        nix::unistd::mkfifo(&report, nix::sys::stat::Mode::from_bits_truncate(0o600)).unwrap();
        fs::set_permissions(&report, fs::Permissions::from_mode(0o600)).unwrap();
        let report_inode = fs::symlink_metadata(&report).unwrap().ino();
        let crash_path = crash.clone();
        let report_result = wait(&report, "panic report", move || {
            let mut bundle = Bundle { files: Vec::new() };
            let (status, detail) = sweep_crash_reports(&crash_path, &mut bundle);
            (status, detail, bundle.files.len())
        });
        assert_eq!(report_result.0, CheckStatus::Fail);
        assert!(
            report_result.1.contains("0 attached"),
            "{}",
            report_result.1
        );
        assert_eq!(report_result.2, 0);
        let report_meta = fs::symlink_metadata(&report).unwrap();
        assert!(report_meta.file_type().is_fifo());
        assert_eq!(report_meta.ino(), report_inode);
        assert_eq!(report_meta.mode() & 0o7777, 0o600);
    }

    fn posture_dimension(disposition: i32) -> ValidationPolicyDimensionPosture {
        ValidationPolicyDimensionPosture {
            disposition,
            reason: "ignored".to_string(),
        }
    }

    fn posture_response(rpki: i32, aspa: i32) -> GetValidationPolicyPostureResponse {
        GetValidationPolicyPostureResponse {
            scopes: vec![crate::proto::ValidationPolicyScopePosture {
                scope: "192.0.2.1".to_string(),
                kind: "static_peer".to_string(),
                rpki_invalid: Some(posture_dimension(rpki)),
                aspa_invalid: Some(posture_dimension(aspa)),
            }],
            rpki_invalid: Some(posture_dimension(rpki)),
            aspa_invalid: Some(posture_dimension(aspa)),
            complete: true,
            omitted: 0,
        }
    }

    #[test]
    fn validation_audience_requires_ebgp_or_route_server_client() {
        let doc = |s: &str| toml::from_str::<toml::Value>(s).unwrap();
        assert!(!config_has_validation_audience(&doc(
            "[global]\nasn = 65000\n[[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65000\n"
        )));
        assert!(config_has_validation_audience(&doc(
            "[global]\nasn = 65000\n[[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65001\n"
        )));
        assert!(config_has_validation_audience(&doc(
            "[global]\nasn = 65000\n[[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = \"external\"\n"
        )));
        assert!(config_has_validation_audience(&doc(
            "[global]\nasn = 65000\n[[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65000\nroute_server_client = true\n"
        )));
        assert!(config_has_validation_audience(&doc(
            "[global]\nasn = 65000\n[peer_groups.members]\nroute_server_client = true\n[[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65000\npeer_group = \"members\"\n"
        )));
        assert!(config_has_validation_audience(&doc(
            "[global]\nasn = 65000\n[[dynamic_neighbors]]\nprefix = \"192.0.2.0/24\"\nremote_asn = 0\npeer_group = \"members\"\n"
        )));
        assert!(!config_has_validation_audience(&doc(
            "[global]\nasn = 65000\n[peer_groups.members]\nroute_server_client = true\n[[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65000\npeer_group = \"members\"\nroute_server_client = false\n"
        )));
    }

    #[test]
    fn validation_posture_doctor_requires_axis_complete_enforced_proof() {
        let enforced = ValidationPolicyDisposition::Enforced as i32;
        let unknown = ValidationPolicyDisposition::Unknown as i32;
        let checks = validation_policy_posture_checks(Ok(posture_response(enforced, enforced)));
        assert!(checks.iter().all(|check| check.status == CheckStatus::Ok));
        assert_eq!(checks[0].name, "rpki.invalid_route_policy");
        assert_eq!(checks[1].name, "aspa.invalid_route_policy");

        for (rpki, aspa, expected) in [
            (enforced, unknown, [CheckStatus::Ok, CheckStatus::Warn]),
            (unknown, enforced, [CheckStatus::Warn, CheckStatus::Ok]),
        ] {
            let checks = validation_policy_posture_checks(Ok(posture_response(rpki, aspa)));
            assert_eq!(checks.map(|check| check.status), expected);
        }
        let warnings = validation_policy_posture_checks(Ok(posture_response(unknown, unknown)));
        assert!(
            warnings[0]
                .detail
                .contains("`match_rpki_validation = \"invalid\"` and `action = \"deny\"`")
        );
        assert!(
            warnings[1]
                .detail
                .contains("`match_aspa_validation = \"invalid\"` and `action = \"deny\"`")
        );
    }

    #[test]
    fn validation_posture_doctor_reports_not_applicable_distinctly() {
        let enforced = ValidationPolicyDisposition::Enforced as i32;
        let not_applicable = ValidationPolicyDisposition::NotApplicable as i32;
        let checks =
            validation_policy_posture_checks(Ok(posture_response(enforced, not_applicable)));
        assert_eq!(checks[0].status, CheckStatus::Ok);
        assert_eq!(checks[1].status, CheckStatus::Warn);
        assert!(checks[1].detail.contains("not applicable"));
        assert!(!checks[1].detail.contains("match_aspa_validation"));

        let mut mixed = posture_response(enforced, enforced);
        mixed
            .scopes
            .push(crate::proto::ValidationPolicyScopePosture {
                scope: "192.0.2.20".to_string(),
                kind: "static_peer".to_string(),
                rpki_invalid: Some(posture_dimension(enforced)),
                aspa_invalid: Some(posture_dimension(not_applicable)),
            });
        let checks = validation_policy_posture_checks(Ok(mixed));
        assert_eq!(checks[0].status, CheckStatus::Ok);
        assert_eq!(checks[1].status, CheckStatus::Ok);
        assert!(checks[1].detail.contains("every applicable reported scope"));
    }

    #[test]
    fn validation_posture_doctor_warns_on_unknown_missing_or_inconsistent_axis() {
        let enforced = ValidationPolicyDisposition::Enforced as i32;
        let mut candidates = vec![
            posture_response(ValidationPolicyDisposition::Unknown as i32, enforced),
            posture_response(ValidationPolicyDisposition::Unenforced as i32, enforced),
            posture_response(ValidationPolicyDisposition::Unspecified as i32, enforced),
            posture_response(99, enforced),
        ];
        let mut missing_aggregate = posture_response(enforced, enforced);
        missing_aggregate.rpki_invalid = None;
        candidates.push(missing_aggregate);
        let mut missing_scope = posture_response(enforced, enforced);
        missing_scope.scopes[0].rpki_invalid = None;
        candidates.push(missing_scope);
        let mut inconsistent = posture_response(enforced, enforced);
        inconsistent.scopes[0].rpki_invalid = Some(posture_dimension(
            ValidationPolicyDisposition::Unenforced as i32,
        ));
        candidates.push(inconsistent);

        for response in candidates {
            assert_eq!(
                validation_policy_posture_checks(Ok(response))[0].status,
                CheckStatus::Warn
            );
        }
    }

    #[test]
    fn validation_posture_doctor_warns_on_fleet_boundaries_and_rpc_errors() {
        let enforced = ValidationPolicyDisposition::Enforced as i32;
        let mut empty = posture_response(enforced, enforced);
        empty.scopes.clear();
        let mut incomplete = posture_response(enforced, enforced);
        incomplete.complete = false;
        let mut omitted = posture_response(enforced, enforced);
        omitted.omitted = 1;
        for response in [empty, incomplete, omitted] {
            assert!(
                validation_policy_posture_checks(Ok(response))
                    .iter()
                    .all(|check| check.status == CheckStatus::Warn)
            );
        }
        for error in [
            tonic::Status::unimplemented("old daemon"),
            tonic::Status::internal("bearer secret must not escape"),
        ] {
            let checks = validation_policy_posture_checks(Err(error));
            assert!(checks.iter().all(|check| check.status == CheckStatus::Warn));
            assert!(checks.iter().all(|check| !check.detail.contains("secret")));
        }
    }

    #[test]
    fn validation_posture_doctor_has_one_dedicated_rpc_evidence_source() {
        let production = production_source();
        assert_eq!(
            production
                .matches(".get_validation_policy_posture(")
                .count(),
            1
        );
        let helper = production
            .split("fn validation_axis_check")
            .nth(1)
            .unwrap()
            .split("/// ADR-0112")
            .next()
            .unwrap();
        assert!(!helper.contains("effective_toml"));
        assert!(!helper.contains("metrics_text"));
        let fixture = include_str!("../test_support.rs")
            .split("async fn get_validation_policy_posture")
            .nth(1)
            .unwrap()
            .split("async fn list_policies")
            .next()
            .unwrap();
        assert!(!fixture.contains("config_effective"));
        assert!(!fixture.contains("metrics"));
    }

    // ---- bundle integration ------------------------------------------

    #[tokio::test]
    async fn doctor_collects_complete_metrics_above_four_mib() {
        let server = spawn_mock_server(None).await;
        let metrics = crate::test_support::thousand_peer_metrics().await;
        assert!(metrics.len() > 4 * 1024 * 1024);
        *server.state.metrics_text.lock().await = Some(metrics.clone());
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");
        run(
            connect(&server.addr, None).await,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();
        let files = extract_bundle(&bundle_path);
        assert_eq!(find(&files, "system/metrics.prom"), redact_text(&metrics));
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        assert_eq!(manifest["sections"]["system"], "collected");
        assert_eq!(server.state.metrics_calls.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    async fn doctor_reports_bmp_switch_pending_then_settled() {
        let server = spawn_mock_server(None).await;
        let dir = private_tempdir();
        *server.state.metrics_text.lock().await = Some("bmp_switch_pending 1\n".to_string());
        let (_, pending) = run_doctor(&server.addr, &dir.path().join("pending.tar.gz"), None).await;
        let check = manifest_check(&pending, "bmp.switch_pending");
        assert_eq!(check["status"], "warn", "{check}");
        assert!(
            check["detail"]
                .as_str()
                .unwrap()
                .contains("still being applied"),
            "{check}"
        );

        *server.state.metrics_text.lock().await = Some("bmp_switch_pending 0\n".to_string());
        let (_, settled) = run_doctor(&server.addr, &dir.path().join("settled.tar.gz"), None).await;
        let check = manifest_check(&settled, "bmp.switch_pending");
        assert_eq!(check["status"], "ok", "{check}");
        assert!(
            check["detail"]
                .as_str()
                .unwrap()
                .contains("no live BMP collector switch is pending"),
            "{check}"
        );
    }

    #[tokio::test]
    async fn doctor_reports_metrics_failure_as_partial_system_section() {
        let server = spawn_mock_server(None).await;
        server
            .state
            .metrics_failures_remaining
            .store(1, Ordering::SeqCst);
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");
        run(
            connect(&server.addr, None).await,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();
        let files = extract_bundle(&bundle_path);
        assert!(!files.iter().any(|(name, _)| name == "system/metrics.prom"));
        find(&files, "system/health.json");
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        assert!(
            manifest["sections"]["system"]
                .as_str()
                .unwrap()
                .starts_with("partial: metrics RPC failed:")
        );
        assert_eq!(server.state.metrics_calls.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn same_second_bundles_keep_distinct_files_and_extraction_roots() {
        let dir = private_tempdir();
        let dir_path = dir.path();
        let save = |bundle: &Bundle, output: Option<&Path>| {
            bundle
                .save(output, dir_path, dir_path, dir_path, 42)
                .unwrap()
        };
        let mut bundle = Bundle { files: Vec::new() };
        bundle.add("probe", b"first".to_vec());
        let first = save(&bundle, None);
        assert_eq!(first, dir.path().join("rustbgpd-doctor-42.tar.gz"));
        let occupied = dir.path().join("rustbgpd-doctor-42-1.tar.gz");
        fs::write(&occupied, "existing").unwrap();
        bundle.add("second", b"new".to_vec());
        let second = save(&bundle, None);
        assert_eq!(second, dir.path().join("rustbgpd-doctor-42-2.tar.gz"));
        assert_eq!(extract_bundle(&first), [("probe".into(), "first".into())]);
        assert_eq!(fs::read_to_string(&occupied).unwrap(), "existing");
        let file = fs::File::open(second).unwrap();
        let mut tar = tar::Archive::new(flate2::read::GzDecoder::new(file));
        tar.unpack(dir.path()).unwrap();
        assert_eq!(
            fs::read_to_string(dir.path().join("rustbgpd-doctor-42-2/second")).unwrap(),
            "new"
        );

        let explicit = save(&bundle, Some(&occupied));
        assert_eq!(explicit, occupied);
        assert_eq!(find(&extract_bundle(&explicit), "second"), "new");
    }

    #[tokio::test]
    async fn fib_failures_warn_without_failing_a_healthy_process() {
        let (server, dir, _) = green_pre_upgrade_lab().await;
        let zero = "bgp_fib_kernel_failures_total{action=\"dump\"} 0\n";
        assert!(fib_kernel_check(zero).is_none());
        assert!(fib_kernel_check("bgp_fib_kernel_failures_total_extra 1\n").is_none());
        *server.state.metrics_text.lock().await = Some(format!(
            "{zero}bgp_fib_kernel_failures_total{{action=\"install\"}} 1\n\
             bgp_fib_next_hop_lookup_failing 1\n"
        ));
        let (code, manifest) =
            run_doctor(&server.addr, &dir.path().join("bundle.tar.gz"), None).await;
        assert_eq!(code, 0);
        assert_eq!(manifest_check(&manifest, "daemon.healthy")["status"], "ok");
        assert!(fib_next_hop_lookup_check("bgp_fib_next_hop_lookup_failing 0\n").is_none());
        let warning = manifest_check(&manifest, "fib.next_hop_lookup");
        assert_eq!(warning["status"], "warn");
        let warning = manifest_check(&manifest, "fib.kernel_failures");
        assert_eq!(warning["status"], "warn");
        let detail = warning["detail"].as_str().unwrap();
        assert!(detail.contains("since daemon start"));
        assert!(detail.contains("rustbgpd-dataplane.conf"));
        assert!(detail.contains("CAP_NET_ADMIN"));
    }

    #[tokio::test]
    async fn installed_routes_that_carry_no_traffic_are_a_warning() {
        use rustbgpd_api::proto as api;
        let (server, dir, _) = green_pre_upgrade_lab().await;
        *server.state.fib_table_response.lock().await = Some(api::ListFibTablesResponse {
            tables: vec![api::FibTableConfig {
                name: "edge".into(),
                table_id: 1000,
                families: vec!["ipv4_unicast".into()],
                ..Default::default()
            }],
            runtime_available: true,
            lookups: vec![api::FibTableLookup {
                table_id: 1000,
                ipv4: api::FibLookupRule::None.into(),
                ipv6: api::FibLookupRule::None.into(),
            }],
        });
        let (code, manifest) =
            run_doctor(&server.addr, &dir.path().join("bundle.tar.gz"), None).await;
        assert_eq!(code, 0);
        let check = manifest_check(&manifest, "fib.table.edge.ipv4.lookup_rule");
        assert_eq!(check["status"], "warn");
        assert!(check["detail"].as_str().unwrap().contains("for IPv4"));
    }

    /// The states are the ones the daemon publishes with these reasons.
    #[tokio::test]
    async fn every_listed_reason_is_found_whatever_its_state() {
        use rustbgpd_api::proto as api;
        let (server, dir, _) = green_pre_upgrade_lab().await;
        let row = |reason: &str, state: api::FibRouteState| api::FibRouteStatus {
            reason: reason.into(),
            state: state.into(),
            ..Default::default()
        };
        *server.state.fib_routes.lock().await = vec![
            row("foreign_route_exists", api::FibRouteState::Rejected),
            row("next_hop_unresolved", api::FibRouteState::Unresolved),
            row("owned", api::FibRouteState::Installed),
        ];
        let (_, manifest) = run_doctor(&server.addr, &dir.path().join("bundle.tar.gz"), None).await;
        for reason in ["foreign_route_exists", "next_hop_unresolved"] {
            let check = manifest_check(&manifest, &format!("fib.{reason}"));
            assert_eq!(check["status"], "warn");
            let detail = check["detail"].as_str().unwrap();
            assert!(detail.starts_with("1 BGP route(s)"), "{detail}");
        }
    }

    #[tokio::test]
    async fn a_failed_route_query_keeps_the_fib_checks_before_it() {
        use rustbgpd_api::proto as api;
        let (server, dir, _) = green_pre_upgrade_lab().await;
        *server.state.fib_table_response.lock().await = Some(api::ListFibTablesResponse {
            tables: vec![api::FibTableConfig {
                name: "edge".into(),
                table_id: 1000,
                families: vec!["ipv4_unicast".into()],
                ..Default::default()
            }],
            runtime_available: true,
            lookups: vec![api::FibTableLookup {
                table_id: 1000,
                ipv4: api::FibLookupRule::None.into(),
                ipv6: api::FibLookupRule::None.into(),
            }],
        });
        *server.state.fib_routes.lock().await = vec![api::FibRouteStatus {
            reason: "route_limit_exceeded".into(),
            state: api::FibRouteState::Rejected.into(),
            ..Default::default()
        }];
        *server.state.fib_routes_fail_reason.lock().await = Some("owned_route_drifted".into());
        let (code, manifest) =
            run_doctor(&server.addr, &dir.path().join("bundle.tar.gz"), None).await;
        assert_eq!(code, 0);
        for name in [
            "fib.table.edge.ipv4.lookup_rule",
            "fib.route_limit_exceeded",
            "collect.fib_routes",
        ] {
            assert_eq!(manifest_check(&manifest, name)["status"], "warn", "{name}");
        }
        let detail = manifest_check(&manifest, "collect.fib_routes")["detail"].clone();
        assert!(
            detail.as_str().unwrap().contains("owned_route_drifted"),
            "{detail}"
        );
        let checks = manifest["checks"].as_array().unwrap();
        assert!(checks.iter().all(|check| check["name"] != "collect.fib"));
        let last = server.state.last_list_fib.lock().await.clone().unwrap();
        assert_eq!(
            last.reason, "owned_route_drifted",
            "no query after the failed one"
        );
    }

    #[tokio::test]
    async fn kernel_tables_that_cannot_work_fail_without_any_route() {
        let (server, dir, _) = green_pre_upgrade_lab().await;
        *server.state.fib_tables_error.lock().await = "no CAP_NET_ADMIN".into();
        let (code, manifest) =
            run_doctor(&server.addr, &dir.path().join("bundle.tar.gz"), None).await;
        assert_eq!(code, 2);
        assert_eq!(manifest_check(&manifest, "fib.startup")["status"], "fail");
        assert_eq!(manifest_check(&manifest, "daemon.healthy")["status"], "ok");
    }

    #[test]
    fn a_rejected_fib_route_names_the_way_out() {
        let (reason, meaning) = FIB_REJECTIONS[0];
        let mut rows = ListFibRoutesResponse {
            routes: vec![crate::proto::FibRouteStatus {
                table_name: "edge".into(),
                table_id: 1000,
                prefix: "192.0.2.0".into(),
                prefix_length: 24,
                sampling_suppressed_rows: 5,
                ..Default::default()
            }],
            total_count: 128,
            ..Default::default()
        };
        let check = fib_rejected_check(reason, meaning, &rows).unwrap();
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check.detail.starts_with("more than 128"),
            "{}",
            check.detail
        );
        assert!(check.detail.contains("Raise max_routes"));
        rows.routes.clear();
        assert!(fib_rejected_check(reason, meaning, &rows).is_none());
    }

    #[test]
    fn default_route_lookup_rejection_explains_that_defaults_are_ignored() {
        let (reason, meaning) = FIB_REJECTIONS
            .iter()
            .find(|(reason, _)| *reason == "next_hop_default_route")
            .expect("default-route rejection reason");
        let rows = ListFibRoutesResponse {
            routes: vec![crate::proto::FibRouteStatus {
                table_name: "edge".into(),
                table_id: 1000,
                prefix: "198.51.100.0".into(),
                prefix_length: 24,
                ..Default::default()
            }],
            total_count: 1,
            ..Default::default()
        };
        let check = fib_rejected_check(reason, meaning, &rows).unwrap();
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check.detail.contains("no route to the next hop"),
            "{}",
            check.detail
        );
        assert!(
            check.detail.contains("only a default route"),
            "{}",
            check.detail
        );
        assert!(
            check.detail.contains("which is not used"),
            "{}",
            check.detail
        );
    }

    /// Extract a produced tar.gz into (root-relative path -> contents).
    fn extract_bundle(path: &Path) -> Vec<(String, String)> {
        let file = fs::File::open(path).unwrap();
        let mut archive = tar::Archive::new(flate2::read::GzDecoder::new(file));
        let mut out = Vec::new();
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let full = entry.path().unwrap().to_string_lossy().to_string();
            let rel = full
                .split_once('/')
                .map(|(_, rest)| rest.to_string())
                .expect("all entries live under one root directory");
            let mut contents = String::new();
            entry.read_to_string(&mut contents).unwrap();
            out.push((rel, contents));
        }
        out
    }

    fn find<'a>(files: &'a [(String, String)], rel: &str) -> &'a str {
        &files
            .iter()
            .find(|(p, _)| p == rel)
            .unwrap_or_else(|| panic!("bundle missing {rel}"))
            .1
    }

    fn manifest_check<'a>(manifest: &'a serde_json::Value, name: &str) -> &'a serde_json::Value {
        manifest["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["name"] == name)
            .unwrap_or_else(|| panic!("manifest missing check {name}"))
    }

    fn neighbor(
        address: &str,
        state: i32,
        flaps: u64,
        description: &str,
    ) -> rustbgpd_api::proto::NeighborState {
        rustbgpd_api::proto::NeighborState {
            config: Some(rustbgpd_api::proto::NeighborConfig {
                address: address.to_string(),
                remote_asn: 65002,
                description: description.to_string(),
                hold_time: 90,
                ..Default::default()
            }),
            state,
            uptime_seconds: 3600,
            flap_count: flaps,
            reconnect_in_seconds: Some(0),
            ..Default::default()
        }
    }

    #[tokio::test]
    async fn read_deadline_retains_partial_bundle_and_separate_effective_config_budget() {
        let server = spawn_mock_server(None).await;
        server.state.health_read_stall.store(true, Ordering::SeqCst);
        server
            .state
            .neighbor_read_stall
            .store(true, Ordering::SeqCst);
        server
            .state
            .session_events
            .lock()
            .await
            .push(rustbgpd_api::proto::BgpEvent {
                event_type: rustbgpd_api::proto::BgpEventType::SessionLost as i32,
                summary: "retained session history".into(),
                ..Default::default()
            });
        server
            .state
            .effective_config_delay_ms
            .store(500, Ordering::SeqCst);
        let dir = private_tempdir();
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n",
            dir.path().display()
        ));
        let bundle_path = dir.path().join("bundle.tar.gz");
        let code = run_with_deadlines(
            connect(&server.addr, None).await,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
            Duration::from_millis(250),
            Duration::from_secs(2),
            HEALTH_RETRY_DELAY,
            now_unix_seconds(),
        )
        .await
        .unwrap();
        assert_eq!(code, 2);
        // A client-side read deadline is not a daemon deadline miss: no retry.
        assert_eq!(server.state.health_calls.load(Ordering::SeqCst), 1);
        let files = extract_bundle(&bundle_path);
        assert!(!files.iter().any(|(name, _)| name == "system/health.json"));
        for retained in [
            "system/global.json",
            "system/metrics.prom",
            "config/effective.toml",
            "peers/events.json",
        ] {
            find(&files, retained);
        }
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        assert!(
            manifest["sections"]["system"]
                .as_str()
                .unwrap()
                .contains("partial: health RPC failed")
        );
        assert!(
            manifest_check(&manifest, "daemon.healthy")["detail"]
                .as_str()
                .unwrap()
                .contains("GetHealth response timed out after 0.25s")
        );
        assert_eq!(
            manifest["sections"]["config"],
            "collected (daemon-redacted effective config)"
        );
        assert!(
            manifest["sections"]["peers"]
                .as_str()
                .unwrap()
                .contains("partial: BFD collected")
        );
        assert_eq!(manifest["sections"]["session_events"], "collected");
        assert!(
            manifest["sections"]["peers"]
                .as_str()
                .unwrap()
                .contains("ListNeighbors response timed out after 0.25s")
        );
        assert!(find(&files, "peers/events.json").contains("retained session history"));
        assert!(
            manifest["checks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|check| { !check["name"].as_str().unwrap().ends_with(".outbound") }),
            "an unavailable neighbor/RIB snapshot cannot prove absent registration"
        );
    }

    /// Runs doctor against the mock after `misses` UNAVAILABLE GetHealth
    /// replies, with no retry pause so the retry needs no wall-clock wait.
    async fn doctor_after_health_misses(misses: usize) -> (serde_json::Value, usize) {
        let server = spawn_mock_server(None).await;
        server
            .state
            .health_failures_remaining
            .store(misses, Ordering::SeqCst);
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");
        run_with_deadlines(
            connect(&server.addr, None).await,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
            Duration::from_secs(5),
            Duration::from_secs(5),
            Duration::ZERO,
            now_unix_seconds(),
        )
        .await
        .unwrap();
        let files = extract_bundle(&bundle_path);
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        (
            manifest_check(&manifest, "daemon.healthy").clone(),
            server.state.health_calls.load(Ordering::SeqCst),
        )
    }

    #[tokio::test]
    async fn one_unavailable_health_reply_then_success_is_yellow() {
        let (check, calls) = doctor_after_health_misses(1).await;
        assert_eq!(calls, 2);
        assert_eq!(check["status"], "warn", "{check}");
        let detail = check["detail"].as_str().unwrap();
        assert!(
            detail.starts_with("running daemon healthy on retry (uptime"),
            "{detail}"
        );
        assert!(
            detail.contains("attempt was unavailable: code: ")
                && detail.contains("message: \"transient health failure\""),
            "{detail}"
        );
    }

    /// A daemon-gate fault (shutdown, recovery fence) is red at once, names
    /// its reason, and is not retried: it lasts until the daemon exits.
    #[tokio::test]
    async fn daemon_gate_fault_is_red_without_retry() {
        for reason in ["DAEMON_SHUTTING_DOWN", "RUNTIME_CONFIG_RECOVERY_FENCE"] {
            let server = spawn_mock_server(None).await;
            *server.state.health_gate_reason.lock().await = Some(reason);
            let dir = private_tempdir();
            let bundle_path = dir.path().join("bundle.tar.gz");
            run_with_deadlines(
                connect(&server.addr, None).await,
                &DoctorOptions {
                    output: Some(&bundle_path),
                    log_file: None,
                    daemon_address: &server.addr,
                    token_file_configured: false,
                    json: true,
                    pre_upgrade: None,
                },
                Duration::from_secs(5),
                Duration::from_secs(5),
                Duration::ZERO,
                now_unix_seconds(),
            )
            .await
            .unwrap();
            let files = extract_bundle(&bundle_path);
            let manifest: serde_json::Value =
                serde_json::from_str(find(&files, "manifest.json")).unwrap();
            let check = manifest_check(&manifest, "daemon.healthy");
            assert_eq!(server.state.health_calls.load(Ordering::SeqCst), 1);
            assert_eq!(check["status"], "fail", "{check}");
            assert!(
                check["detail"]
                    .as_str()
                    .unwrap()
                    .starts_with(&format!("daemon not ready ({reason}): ")),
                "{check}"
            );
        }
    }

    #[tokio::test]
    async fn two_unavailable_health_replies_are_red() {
        let (check, calls) = doctor_after_health_misses(2).await;
        assert_eq!(calls, 2);
        assert_eq!(check["status"], "fail", "{check}");
        assert!(
            check["detail"]
                .as_str()
                .unwrap()
                .contains("(retried once after the first attempt was unavailable"),
            "{check}"
        );
    }

    /// Paused clock: the retry pause is observed exactly, with no real sleep.
    #[tokio::test(start_paused = true)]
    async fn health_retry_is_one_paused_retry_for_unavailable_only() {
        async fn drive(
            replies: Vec<Result<u8, tonic::Status>>,
        ) -> (
            Result<u8, tonic::Status>,
            Option<tonic::Status>,
            usize,
            Duration,
        ) {
            let replies = std::sync::Mutex::new(std::collections::VecDeque::from(replies));
            let calls = std::sync::atomic::AtomicUsize::new(0);
            let started = tokio::time::Instant::now();
            let (result, miss) = get_health_with_retry(HEALTH_RETRY_DELAY, || {
                calls.fetch_add(1, Ordering::SeqCst);
                let reply = replies.lock().unwrap().pop_front().unwrap();
                async move { reply }
            })
            .await;
            (
                result,
                miss,
                calls.load(Ordering::SeqCst),
                started.elapsed(),
            )
        }
        let unavailable =
            || tonic::Status::unavailable("peer manager probe timed out (200ms deadline)");

        let (result, miss, calls, elapsed) = drive(vec![Err(unavailable()), Ok(7)]).await;
        assert_eq!(result.unwrap(), 7);
        assert_eq!(miss.unwrap().code(), tonic::Code::Unavailable);
        assert_eq!((calls, elapsed), (2, HEALTH_RETRY_DELAY));

        let (result, miss, calls, _) = drive(vec![Err(unavailable()), Err(unavailable())]).await;
        assert_eq!(result.unwrap_err().code(), tonic::Code::Unavailable);
        assert!(miss.is_some());
        assert_eq!(calls, 2);

        for code in [
            tonic::Code::Internal,
            tonic::Code::DeadlineExceeded,
            tonic::Code::PermissionDenied,
        ] {
            let (result, miss, calls, elapsed) =
                drive(vec![Err(tonic::Status::new(code, "no retry"))]).await;
            assert_eq!(result.unwrap_err().code(), code);
            assert!(miss.is_none());
            assert_eq!((calls, elapsed), (1, Duration::ZERO), "{code:?}");
        }
    }

    #[test]
    fn daemon_healthy_grading() {
        let healthy = crate::proto::HealthResponse {
            healthy: true,
            uptime_seconds: 60,
            active_peers: 3,
            total_routes: 9,
            vrf_routes: vec![
                crate::proto::VrfRouteCount {
                    name: "blue".into(),
                    total_routes: Some(4),
                },
                crate::proto::VrfRouteCount {
                    name: "red".into(),
                    total_routes: None,
                },
            ],
            daemon_version: String::new(),
            fib_tables_error: String::new(),
        };
        let miss = tonic::Status::unavailable("RIB manager probe timed out (200ms deadline)");
        let internal = tonic::Status::internal("peer manager unavailable");

        let green = daemon_healthy_check(Ok(&healthy), None);
        assert_eq!(green.status, CheckStatus::Ok);
        assert_eq!(
            green.detail,
            "running daemon healthy (uptime 00:01:00, 3 active peers, 9 global routes, VRF blue: 4, VRF red: unavailable)"
        );

        let yellow = daemon_healthy_check(Ok(&healthy), Some(&miss));
        assert_eq!(yellow.status, CheckStatus::Warn);
        assert!(
            yellow
                .detail
                .contains("RIB manager probe timed out (200ms deadline)")
        );

        let unhealthy = crate::proto::HealthResponse {
            healthy: false,
            ..healthy.clone()
        };
        assert_eq!(
            daemon_healthy_check(Ok(&unhealthy), Some(&miss)).status,
            CheckStatus::Fail
        );
        assert_eq!(
            daemon_healthy_check(Err(&miss), Some(&miss)).status,
            CheckStatus::Fail
        );
        let immediate = daemon_healthy_check(Err(&internal), None);
        assert_eq!(immediate.status, CheckStatus::Fail);
        assert!(!immediate.detail.contains("retried"));

        // The first attempt can hold a credential as well as the last one.
        let secret = tonic::Status::unavailable("upstream refused Bearer abc123");
        for check in [
            daemon_healthy_check(Err(&internal), Some(&secret)),
            daemon_healthy_check(Err(&secret), Some(&secret)),
            daemon_healthy_check(Ok(&healthy), Some(&secret)),
        ] {
            assert!(!check.detail.contains("abc123"), "{}", check.detail);
            assert!(check.detail.contains("[REDACTED]"), "{}", check.detail);
        }
    }

    #[tokio::test]
    async fn effective_config_deadline_keeps_successful_lightweight_evidence() {
        let server = spawn_mock_server(None).await;
        server
            .state
            .effective_config_delay_ms
            .store(500, Ordering::SeqCst);
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");
        run_with_deadlines(
            connect(&server.addr, None).await,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
            Duration::from_secs(1),
            Duration::from_millis(20),
            HEALTH_RETRY_DELAY,
            now_unix_seconds(),
        )
        .await
        .unwrap();
        let files = extract_bundle(&bundle_path);
        find(&files, "system/health.json");
        find(&files, "peers/neighbors.json");
        assert!(
            !files
                .iter()
                .any(|(name, _)| name == "config/effective.toml")
        );
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        assert_eq!(manifest["sections"]["system"], "collected");
        assert!(
            manifest["sections"]["config"]
                .as_str()
                .unwrap()
                .contains("GetEffectiveConfig response timed out after 0.02s")
        );
    }

    #[tokio::test]
    async fn a_slow_effective_config_does_not_hold_up_the_health_result() {
        let server = spawn_mock_server(None).await;
        server
            .state
            .effective_config_delay_ms
            .store(600_000, Ordering::SeqCst);
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");
        let options = DoctorOptions {
            output: Some(&bundle_path),
            log_file: None,
            daemon_address: &server.addr,
            token_file_configured: false,
            json: true,
            pre_upgrade: None,
        };
        let health = async {
            while server.state.health_calls.load(Ordering::SeqCst) == 0 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::select! {
            _ = run(connect(&server.addr, None).await, &options) => {
                panic!("doctor ended before the effective config arrived")
            }
            result = tokio::time::timeout(Duration::from_secs(20), health) => {
                result.expect("health waited for the effective config");
            }
        }
    }

    #[tokio::test]
    async fn doctor_keeps_the_validation_checks_and_passes_them_without_ebgp() {
        const IBGP_ONLY: &str =
            "[global]\nasn = 65001\n[[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65001\n";
        let established = rustbgpd_api::proto::SessionState::Established as i32;
        let listed = |asn: u32| {
            let mut state = neighbor("192.0.2.2", established, 60, "");
            state.config.as_mut().unwrap().remote_asn = asn;
            state
        };
        let mut departed = listed(65002);
        departed.retention_only = Some(true);
        for (config, listed, stalled, status) in [
            (IBGP_ONLY, listed(65001), false, "ok"),
            // Gone, with only its routes retained.
            (IBGP_ONLY, departed, false, "ok"),
            // Still connected after its dynamic range was deleted.
            (IBGP_ONLY, listed(65002), false, "warn"),
            // An incomplete neighbor read proves nothing either.
            (IBGP_ONLY, listed(65001), true, "warn"),
            // No readable config proves nothing about the neighbors.
            ("not toml", listed(65001), false, "warn"),
        ] {
            let server = spawn_mock_server(None).await;
            *server.state.config_effective_toml.lock().await = Some(config.to_owned());
            *server.state.list_neighbors_response.lock().await = vec![listed];
            if stalled {
                server
                    .state
                    .list_neighbors_failures_remaining
                    .store(1, Ordering::SeqCst);
            }
            let dir = private_tempdir();
            let bundle_path = dir.path().join("bundle.tar.gz");
            run(
                connect(&server.addr, None).await,
                &DoctorOptions {
                    output: Some(&bundle_path),
                    log_file: None,
                    daemon_address: &server.addr,
                    token_file_configured: false,
                    json: true,
                    pre_upgrade: None,
                },
            )
            .await
            .unwrap();
            let files = extract_bundle(&bundle_path);
            let manifest: serde_json::Value =
                serde_json::from_str(find(&files, "manifest.json")).unwrap();
            for name in ["rpki.invalid_route_policy", "aspa.invalid_route_policy"] {
                let check = manifest["checks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .find(|check| check["name"] == name)
                    .unwrap();
                assert_eq!(check["status"], status, "{check}");
            }
        }
    }

    #[tokio::test]
    async fn doctor_validation_posture_warnings_are_advisory_and_use_one_rpc() {
        let server = spawn_mock_server(None).await;
        let state_dir = private_tempdir();
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n\n\
             [[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65002\n",
            state_dir.path().display()
        ));
        let output_dir = private_tempdir();
        let bundle_path = output_dir.path().join("bundle.tar.gz");
        let code = run(
            connect(&server.addr, None).await,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();

        assert_eq!(code, 0, "policy posture warnings are advisory");
        assert_eq!(
            server
                .state
                .validation_policy_posture_calls
                .load(Ordering::SeqCst),
            1
        );
        let files = extract_bundle(&bundle_path);
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        for name in ["rpki.invalid_route_policy", "aspa.invalid_route_policy"] {
            assert_eq!(manifest_check(&manifest, name)["status"], "warn");
        }
    }

    #[tokio::test]
    async fn doctor_warns_when_mrt_max_files_is_unset() {
        let server = spawn_mock_server(None).await;
        let state_dir = private_tempdir();
        let output_dir = private_tempdir();
        let bundle_path = output_dir.path().join("bundle.tar.gz");

        // 1. [mrt] configured without max_files -> advisory warn, exit 0.
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n\n\
             [mrt]\noutput_dir = \"/var/lib/rustbgpd/mrt\"\n",
            state_dir.path().display()
        ));
        let code = run(
            connect(&server.addr, None).await,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(code, 0, "mrt.retention warning must be advisory");
        let files = extract_bundle(&bundle_path);
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        let check = manifest_check(&manifest, "mrt.retention");
        assert_eq!(check["status"], "warn");
        assert!(
            check["detail"].as_str().unwrap().contains("max_files"),
            "{check}"
        );

        // 2. [mrt] with max_files set -> no mrt.retention warning.
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n\n\
             [mrt]\noutput_dir = \"/var/lib/rustbgpd/mrt\"\nmax_files = 24\n",
            state_dir.path().display()
        ));
        let code = run(
            connect(&server.addr, None).await,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(code, 0);
        let files = extract_bundle(&bundle_path);
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        assert!(
            manifest["checks"]
                .as_array()
                .unwrap()
                .iter()
                .all(|c| c["name"] != "mrt.retention"),
            "max_files set must not warn"
        );
    }

    #[tokio::test]
    async fn doctor_bundle_reports_outbound_registration_as_advisory() {
        const WAIT: &str = "bgp_rib_outbound_registration_pending_peers 1\n\
                            bgp_rib_outbound_registration_pending_oldest_seconds 360\n";
        for (version, metrics) in [
            ("0.50.0", None),
            ("0.45.0", None),
            ("", None),
            ("0.50.0", Some(WAIT)),
        ] {
            let server = spawn_mock_server(None).await;
            *server.state.health_daemon_version.lock().await = Some(version.to_string());
            *server.state.metrics_text.lock().await = metrics.map(str::to_string);
            let dir = private_tempdir();
            *server.state.config_effective_toml.lock().await = Some(format!(
                "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n",
                dir.path().display()
            ));
            let mut missing = neighbor(
                "10.0.0.2",
                rustbgpd_api::proto::SessionState::Established as i32,
                0,
                "",
            );
            missing.uptime_seconds = 301;
            let mut registered = missing.clone();
            registered.config.as_mut().unwrap().address = "10.0.0.3".to_string();
            registered.update_group = "group:0".to_string();
            *server.state.list_neighbors_response.lock().await = vec![missing, registered];
            let bundle_path = dir.path().join("bundle.tar.gz");
            let code = run(
                connect(&server.addr, None).await,
                &DoctorOptions {
                    output: Some(&bundle_path),
                    log_file: None,
                    daemon_address: &server.addr,
                    token_file_configured: false,
                    json: true,
                    pre_upgrade: None,
                },
            )
            .await
            .unwrap();
            assert_eq!(code, 0, "delayed registration is an investigation advisory");
            let files = extract_bundle(&bundle_path);
            let manifest: serde_json::Value =
                serde_json::from_str(find(&files, "manifest.json")).unwrap();
            let warning = manifest_check(&manifest, "peer.10.0.0.2.outbound");
            assert_eq!(warning["status"], "warn");
            let detail = warning["detail"].as_str().unwrap();
            if metrics.is_some() {
                assert!(
                    detail.contains("doctor's earlier metrics read counted 1 Established session(s) awaiting registration, the oldest for 00:06:00)"),
                    "{detail}"
                );
            } else if version == "0.50.0" {
                assert!(detail.contains("absence duration unknown"));
            } else {
                assert!(detail.contains("outbound registration is unknown"));
                assert!(!detail.contains("absent"));
            }
            assert!(
                manifest["checks"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|check| { check["name"] != "peer.10.0.0.3.outbound" }),
                "the successful snapshot must retain a registered peer's group"
            );
        }
    }

    #[tokio::test]
    async fn doctor_bundle_has_v2_layout_and_manifest() {
        let server = spawn_mock_server(None).await;
        let state_dir = private_tempdir();
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nrouter_id = \"192.0.2.1\"\nruntime_state_dir = \"{}\"\n",
            state_dir.path().display()
        ));
        let mut slow = neighbor(
            "10.0.0.2",
            rustbgpd_api::proto::SessionState::Idle as i32,
            FLAP_REPORT_THRESHOLD,
            "core peer",
        );
        slow.slow_peer = true;
        slow.update_group = "slow_peer".to_string();
        slow.is_dynamic = true;
        slow.admin_state = rustbgpd_api::proto::NeighborAdminState::OperatorDisabled as i32;
        slow.accepted_dynamic_range = Some(rustbgpd_api::proto::AcceptedDynamicNeighborRange {
            prefix: "10.0.0.0/24".to_string(),
            peer_group: "ix-members".to_string(),
        });
        *server.state.last_sighup_record.lock().await =
            Some(rustbgpd_api::proto::SighupReloadRecord {
                outcome: "rejected_no_effect".into(),
                failure_bucket: "parse.preflight".into(),
                failure_detail: "private-path/config.toml: compile failed\nprivate-path/member.rpol:6:16: parse-error\nprivate-message".into(),
                ..Default::default()
            });
        *server.state.list_neighbors_response.lock().await = vec![slow];
        *server.state.session_events.lock().await = vec![
            rustbgpd_api::proto::BgpEvent {
                timestamp_unix_ms: i64::try_from(now_unix_seconds()).unwrap() * 1000,
                peer_address: "10.0.0.2".to_string(),
                event_type: rustbgpd_api::proto::BgpEventType::SessionLost as i32,
                summary: "recent session loss".to_string(),
                ..Default::default()
            },
            rustbgpd_api::proto::BgpEvent {
                timestamp_unix_ms: i64::try_from(now_unix_seconds()).unwrap() * 1000,
                peer_address: "10.0.0.2".to_string(),
                event_type: rustbgpd_api::proto::BgpEventType::PeerDisabled as i32,
                summary: "peer disabled after loss".to_string(),
                ..Default::default()
            },
        ];
        *server.state.bfd_sessions.lock().await = vec![rustbgpd_api::proto::BfdSession {
            peer_address: "10.0.0.2".to_string(),
            peer_interface: String::new(),
            state: rustbgpd_api::proto::BfdSessionState::Down as i32,
            diagnostic: "none".to_string(),
            strict: true,
            remote_administrative_down: Some(true),
            multihop: false,
        }];
        let connection = connect(&server.addr, None).await;
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");

        let code = run(
            connection,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();
        // The evidenced recent loss is an unconditional red input; the
        // manifest assertion below is the load-bearing correlation proof even
        // though the independent disabled session verdict is green.
        assert_eq!(code, 2);

        let files = extract_bundle(&bundle_path);
        for expected in [
            "manifest.json",
            "config/effective.toml",
            "peers/bfd.json",
            "peers/dynamic-neighbors.json",
            "peers/neighbors.json",
            "peers/events.json",
            "system/environment.json",
            "system/health.json",
            "system/global.json",
            "system/metrics.prom",
        ] {
            find(&files, expected);
        }

        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        // Pin the complete required manifest floor while allowing future
        // bundle versions to add fields without breaking v2 consumers.
        assert_inventory_json_contract(&manifest, "support-bundle-manifest/2");
        assert_eq!(manifest["format"], 2);
        assert_eq!(manifest["cli_version"], env!("CARGO_PKG_VERSION"));
        assert_eq!(manifest["daemon_version"], "0.0.0-mock");
        assert_eq!(manifest["sections"]["peers"], "collected");
        assert_eq!(manifest["sections"]["dynamic_neighbors"], "collected");
        assert!(
            manifest["sections"]["logs"]
                .as_str()
                .unwrap()
                .contains("stdout/journald"),
            "logs section records the stdout-only default"
        );
        assert!(
            manifest["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| { c["name"] == "daemon.reachable" && c["status"] == "ok" })
        );
        assert!(
            manifest["note"]
                .as_str()
                .unwrap()
                .contains("No daemon config file or bearer token material is copied.")
        );

        let reload: serde_json::Value =
            serde_json::from_str(find(&files, "config/last-reload.json")).unwrap();
        assert_eq!(
            reload["first_rpol_diagnostic"],
            serde_json::json!({"code":"parse-error","line":6,"column":16})
        );
        assert!(!reload.to_string().contains("private-"));
        assert!(!manifest.to_string().contains("private-"));
        // The test server uses TCP. Local counters would describe the CLI host.
        assert!(
            !files
                .iter()
                .any(|(name, _)| name.ends_with("system/local.json"))
        );

        // The effective config is the daemon dump, verbatim.
        assert!(find(&files, "config/effective.toml").contains("asn = 65000"));
        let peers: serde_json::Value =
            serde_json::from_str(find(&files, "peers/neighbors.json")).unwrap();
        let dynamic_neighbors: serde_json::Value =
            serde_json::from_str(find(&files, "peers/dynamic-neighbors.json")).unwrap();
        assert_eq!(dynamic_neighbors, serde_json::json!([]));
        // Load-bearing mutation proof: dropping any shared JsonNeighbor
        // projection from the support snapshot makes its assertion red.
        assert_eq!(peers[0]["slow_peer"], true);
        assert_eq!(peers[0]["is_dynamic"], true);
        assert_eq!(peers[0]["admin_state"], "operator_disabled");
        assert_eq!(
            peers[0]["accepted_dynamic_range"],
            serde_json::json!({
                "prefix": "10.0.0.0/24",
                "peer_group": "ix-members",
            })
        );
        let bfd: serde_json::Value = serde_json::from_str(find(&files, "peers/bfd.json")).unwrap();
        // Load-bearing mutation proof: dropping the field from the doctor
        // projection or defaulting it false/null makes this primary cause
        // assertion red.
        assert_eq!(bfd[0]["remote_administrative_down"], true);
        assert!(manifest["checks"].as_array().unwrap().iter().any(|check| {
            check["name"] == "peer.10.0.0.2.bfd"
                && check["status"] == "warn"
                && check["detail"]
                    .as_str()
                    .is_some_and(|detail| detail.contains("BGP is permitted"))
        }));
        // Load-bearing mutation proof: dropping the live update-group handoff,
        // or disabling the isolation predicate, restores the enable-isolation
        // guidance and makes this exact already-isolated assertion red.
        let slow_check = manifest_check(&manifest, "peer.10.0.0.2.slow_peer");
        assert_eq!(slow_check["status"], "warn");
        assert_eq!(
            slow_check["detail"],
            r#"peer 10.0.0.2 is flagged slow and already isolated from shared update groups: outbound queue persistently backlogged; inspect bgp_peer_outbound_queue_depth{peer="10.0.0.2"} with `rbgp metrics` and troubleshoot the member's receive path"#
        );
        // LAN-668 destructive red proof: the retained disable affects only
        // the session disposition; removing its Ok branch makes this red.
        assert!(manifest["checks"].as_array().unwrap().iter().any(|check| {
            check["name"] == "peer.10.0.0.2.session"
                && check["status"] == "ok"
                && check["detail"]
                    .as_str()
                    .is_some_and(|detail| detail.contains("administratively disabled"))
        }));
        // Load-bearing mutation proof: dropping the event-type correlation,
        // the loss map, its handoff into `peer_checks`, or short-circuiting
        // after the disabled session verdict changes this independently
        // evidenced recent-instability verdict away from red.
        assert!(manifest["checks"].as_array().unwrap().iter().any(|check| {
            check["name"] == "peer.10.0.0.2.flaps"
                && check["status"] == "fail"
                && check["detail"]
                    .as_str()
                    .is_some_and(|detail| detail.contains("retained history shows a session loss"))
        }));
    }

    #[tokio::test]
    async fn doctor_warns_on_unbounded_ebgp_inventory_after_inheritance() {
        let server = spawn_mock_server(None).await;
        let state_dir = private_tempdir();
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n\
             [peer_groups.members]\nmax_prefixes_received_ipv4_unicast = 100\n\
             [[neighbors]]\naddress = \"192.0.2.2\"\nremote_asn = 65000\n\
             [[neighbors]]\naddress = \"192.0.2.4\"\nremote_asn = 65002\npeer_group = \"members\"\n",
            state_dir.path().display()
        ));
        let mut peers: Vec<_> = [
            "192.0.2.2",
            "fe80::1",
            "192.0.2.3",
            "192.0.2.4",
            "192.0.2.5",
        ]
        .into_iter()
        .map(|address| {
            neighbor(
                address,
                rustbgpd_api::proto::SessionState::Established as i32,
                0,
                "",
            )
        })
        .collect();
        // GetGlobal reports 65001; the effective TOML's 65000 must not classify this peer as iBGP.
        peers[0].config.as_mut().unwrap().remote_asn = 65000;
        // An API-added peer need not appear in the effective TOML inventory.
        peers[1].config.as_mut().unwrap().interface = "eth0".to_string();
        peers[2].is_dynamic = true;
        // Only the peer group supplies this received-only bound; no legacy aggregate limit is set.
        peers[3].config.as_mut().unwrap().peer_group = "members".to_string();
        peers[3].inbound_prefix_limits = vec![rustbgpd_api::proto::InboundPrefixLimitState {
            family: "ipv4_unicast".to_string(),
            stage: "received".to_string(),
            limit: 100,
            ..Default::default()
        }];
        peers[4].config.as_mut().unwrap().remote_asn = 65001;
        for peer in &mut peers {
            peer.update_group = "group:1".to_string();
            // An Established session always reports its negotiated families.
            peer.negotiated_session = Some(rustbgpd_api::proto::NegotiatedSessionState {
                families: vec!["ipv4_unicast".to_string()],
                ..Default::default()
            });
        }
        *server.state.list_neighbors_response.lock().await = peers;
        let output_dir = private_tempdir();
        let (code, manifest) =
            run_doctor(&server.addr, &output_dir.path().join("bundle.tar.gz"), None).await;

        assert_eq!(code, 0, "missing inbound bounds are advisory");
        for identity in ["192.0.2.2", "fe80::1%eth0", "192.0.2.3"] {
            let check = manifest_check(&manifest, &format!("peer.{identity}.inbound_prefix_bound"));
            assert_eq!(check["status"], "warn");
            assert!(check["detail"].as_str().unwrap().contains(identity));
        }
        assert_eq!(
            manifest["checks"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|check| check["name"]
                    .as_str()
                    .unwrap()
                    .ends_with(".inbound_prefix_bound"))
                .count(),
            3
        );
        assert_eq!(server.state.global_calls.load(Ordering::SeqCst), 1);
    }

    /// The LLGR warning names the count with the right number, and omits it
    /// for a daemon that does not report one.
    #[test]
    fn llgr_retention_detail_counts_stale_routes() {
        let row = |stale_routes| crate::proto::GracefulRestartRetentionState {
            family: "ipv4_unicast".to_string(),
            phase: "llgr".to_string(),
            remaining_seconds: Some(60),
            stale_routes,
        };
        let detail = |stale_routes| {
            llgr_retention_checks("192.0.2.2", &[row(stale_routes)])
                .remove(0)
                .detail
        };
        let prefix = "peer 192.0.2.2 family ipv4_unicast is in the LLGR stale phase";
        assert_eq!(
            detail(Some(1)),
            format!("{prefix} holding 1 stale route; sweep in 00:01:00")
        );
        assert_eq!(
            detail(Some(2)),
            format!("{prefix} holding 2 stale routes; sweep in 00:01:00")
        );
        assert_eq!(detail(None), format!("{prefix}; sweep in 00:01:00"));
    }

    /// A family held in the LLGR phase is a configured outcome: doctor warns
    /// with the time left and the exit code stays green. A GR-phase family
    /// raises no retention check. Dropping the check loses the warning;
    /// classifying it as a failure turns the exit code red.
    #[tokio::test]
    async fn doctor_warns_llgr_retention_with_remaining_time() {
        let server = spawn_mock_server(None).await;
        let mut peer = neighbor(
            "192.0.2.2",
            rustbgpd_api::proto::SessionState::Established as i32,
            0,
            "",
        );
        peer.update_group = "group:1".to_string();
        peer.config.as_mut().unwrap().max_prefixes = Some(10);
        peer.gr_retention_available = Some(true);
        peer.gr_retention = vec![
            rustbgpd_api::proto::GracefulRestartRetentionState {
                family: "ipv4_unicast".to_string(),
                phase: "llgr".to_string(),
                remaining_seconds: Some(16_416_000),
                stale_routes: Some(42),
            },
            rustbgpd_api::proto::GracefulRestartRetentionState {
                family: "ipv6_unicast".to_string(),
                phase: "gr_awaiting_eor".to_string(),
                remaining_seconds: Some(300),
                stale_routes: None,
            },
        ];
        *server.state.list_neighbors_response.lock().await = vec![peer];
        let output_dir = private_tempdir();
        let (code, manifest) =
            run_doctor(&server.addr, &output_dir.path().join("bundle.tar.gz"), None).await;

        assert_eq!(code, 0, "LLGR retention is advisory");
        let check = manifest_check(&manifest, "peer.192.0.2.2.llgr_retention.ipv4_unicast");
        assert_eq!(check["status"], "warn");
        assert_eq!(
            check["detail"],
            "peer 192.0.2.2 family ipv4_unicast is in the LLGR stale phase holding 42 stale routes; sweep in 190d 0h"
        );
        assert!(!manifest["checks"].as_array().unwrap().iter().any(|check| {
            check["name"]
                .as_str()
                .unwrap()
                .contains("llgr_retention.ipv6_unicast")
        }));
    }

    /// A retention-only row (a down dynamic neighbor whose stale routes the
    /// RIB still retains) has no session or configuration: doctor reports
    /// only its retention and keeps a green exit code. Running the ordinary
    /// per-peer checks on it adds session and policy checks for a peer that
    /// is gone.
    #[tokio::test]
    async fn doctor_reports_only_retention_for_retention_only_neighbor() {
        let server = spawn_mock_server(None).await;
        let row = rustbgpd_api::proto::NeighborState {
            config: Some(rustbgpd_api::proto::NeighborConfig {
                address: "192.0.2.9".to_string(),
                remote_asn: 65009,
                ..Default::default()
            }),
            state: rustbgpd_api::proto::SessionState::Idle as i32,
            retention_only: Some(true),
            gr_retention_available: Some(true),
            gr_retention: vec![rustbgpd_api::proto::GracefulRestartRetentionState {
                family: "ipv4_unicast".to_string(),
                phase: "llgr".to_string(),
                remaining_seconds: Some(3_600),
                stale_routes: None,
            }],
            ..Default::default()
        };
        *server.state.list_neighbors_response.lock().await = vec![row];
        let output_dir = private_tempdir();
        let (code, manifest) =
            run_doctor(&server.addr, &output_dir.path().join("bundle.tar.gz"), None).await;

        assert_eq!(code, 0, "retention is advisory");
        let peer_checks: Vec<&str> = manifest["checks"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|check| check["name"].as_str())
            .filter(|name| name.starts_with("peer.192.0.2.9."))
            .collect();
        assert_eq!(
            peer_checks,
            ["peer.192.0.2.9.llgr_retention.ipv4_unicast"],
            "{manifest}"
        );
        let check = manifest_check(&manifest, "peer.192.0.2.9.llgr_retention.ipv4_unicast");
        assert_eq!(check["status"], "warn");
        // The row is still a neighbor: it counts toward the roster, so the
        // empty-roster result is absent, and the support bundle carries it.
        assert!(
            !manifest["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|check| check["name"] == "peers.configured"),
            "{manifest}"
        );
        let files = extract_bundle(&output_dir.path().join("bundle.tar.gz"));
        let peers: serde_json::Value =
            serde_json::from_str(find(&files, "peers/neighbors.json")).unwrap();
        assert_eq!(peers.as_array().unwrap().len(), 1, "{peers}");
        assert_eq!(peers[0]["address"], "192.0.2.9");
        assert_eq!(peers[0]["retention_only"], true);
        assert_eq!(peers[0]["gr_retention"][0]["phase"], "llgr");
    }

    /// A RIB timeout leaves managed sessions but drops retention-only rows
    /// and RIB-derived fields. Doctor must not report a clean bundle, must
    /// flag the missing retention evidence, and must not invent a zero count.
    #[tokio::test]
    async fn doctor_fails_on_partial_neighbor_page_and_unknown_sent_count() {
        let server = spawn_mock_server(None).await;
        server.state.list_neighbors_pages.lock().await.push_back(
            rustbgpd_api::proto::ListNeighborsResponse {
                neighbors: vec![rustbgpd_api::proto::NeighborState {
                    config: Some(rustbgpd_api::proto::NeighborConfig {
                        address: "192.0.2.2".to_string(),
                        remote_asn: 65002,
                        ..Default::default()
                    }),
                    state: rustbgpd_api::proto::SessionState::Established as i32,
                    prefixes_sent: None,
                    rib_status: rustbgpd_api::proto::NeighborRibStatus::Timeout as i32,
                    ..Default::default()
                }],
                rib_status: rustbgpd_api::proto::NeighborRibStatus::Timeout as i32,
                ..Default::default()
            },
        );
        let output_dir = private_tempdir();
        let bundle_path = output_dir.path().join("bundle.tar.gz");
        let (code, manifest) = run_doctor(&server.addr, &bundle_path, None).await;

        assert_eq!(code, 2, "{manifest}");
        let partial = manifest_check(&manifest, "collect.neighbors");
        assert_eq!(partial["status"], "fail", "{partial}");
        assert!(
            partial["detail"]
                .as_str()
                .unwrap()
                .contains("retention-only neighbors"),
            "{partial}"
        );
        let peers_section = manifest["sections"]["peers"].as_str().unwrap();
        assert!(
            peers_section.starts_with("partial:") && peers_section.contains("RIB summary timeout"),
            "{peers_section}"
        );
        let files = extract_bundle(&bundle_path);
        let peers: serde_json::Value =
            serde_json::from_str(find(&files, "peers/neighbors.json")).unwrap();
        assert_eq!(peers[0]["rib_status"], "timeout", "{peers}");
        assert_eq!(
            peers[0].get("prefixes_sent"),
            Some(&serde_json::Value::Null),
            "{peers}"
        );
    }

    /// An empty partial page may have omitted every retention-only neighbor.
    /// Doctor must fail instead of reporting a clean empty roster.
    #[tokio::test]
    async fn doctor_fails_on_empty_partial_neighbor_page() {
        let server = spawn_mock_server(None).await;
        server.state.list_neighbors_pages.lock().await.push_back(
            rustbgpd_api::proto::ListNeighborsResponse {
                neighbors: Vec::new(),
                rib_status: rustbgpd_api::proto::NeighborRibStatus::Unavailable as i32,
                ..Default::default()
            },
        );
        let output_dir = private_tempdir();
        let (code, manifest) =
            run_doctor(&server.addr, &output_dir.path().join("bundle.tar.gz"), None).await;

        assert_eq!(code, 2, "{manifest}");
        let partial = manifest_check(&manifest, "collect.neighbors");
        assert_eq!(partial["status"], "fail", "{partial}");
        assert!(
            partial["detail"]
                .as_str()
                .unwrap()
                .contains("retention-only neighbors"),
            "{partial}"
        );
        let configured = manifest_check(&manifest, "peers.configured");
        assert!(
            configured["detail"]
                .as_str()
                .unwrap()
                .contains("retention-only neighbors may be missing"),
            "{configured}"
        );
    }

    /// The reason must survive the bundle's redaction, which drops every line
    /// that contains "token".
    #[tokio::test]
    async fn doctor_names_a_repeated_neighbor_page_cursor() {
        let server = spawn_mock_server(None).await;
        for _ in 0..2 {
            server.state.list_neighbors_pages.lock().await.push_back(
                rustbgpd_api::proto::ListNeighborsResponse {
                    next_page_token: "same".to_string(),
                    rib_status: rustbgpd_api::proto::NeighborRibStatus::Available as i32,
                    ..Default::default()
                },
            );
        }
        let output_dir = private_tempdir();
        let (code, manifest) =
            run_doctor(&server.addr, &output_dir.path().join("bundle.tar.gz"), None).await;

        assert_eq!(code, 2, "{manifest}");
        let failed = manifest_check(&manifest, "collect.neighbors");
        assert_eq!(failed["status"], "fail", "{failed}");
        assert!(
            failed["detail"]
                .as_str()
                .unwrap()
                .contains("daemon repeated a ListNeighbors page cursor"),
            "{failed}"
        );
    }

    #[tokio::test]
    async fn doctor_skips_inbound_prefix_bound_without_global_asn() {
        let server = spawn_mock_server(None).await;
        server
            .state
            .global_failures_remaining
            .store(1, Ordering::SeqCst);
        *server.state.list_neighbors_response.lock().await = vec![neighbor(
            "192.0.2.2",
            rustbgpd_api::proto::SessionState::Established as i32,
            0,
            "",
        )];
        let output_dir = private_tempdir();
        let (_, manifest) =
            run_doctor(&server.addr, &output_dir.path().join("bundle.tar.gz"), None).await;
        assert!(!manifest["checks"].as_array().unwrap().iter().any(|check| {
            check["name"]
                .as_str()
                .unwrap()
                .ends_with(".inbound_prefix_bound")
        }));
    }

    /// End-to-end load-bearing proof for the doctor-private neighbor record.
    /// Dropping the blocking check loses exit 2 and its exact scoped check;
    /// dropping the inbound check loses the scoped inbound warning;
    /// serializing the private wrapper instead of its redacted support
    /// projection exposes one of the forbidden internal keys.
    #[tokio::test]
    async fn doctor_reports_scoped_outbound_blocking_without_changing_bundle_shape() {
        let server = spawn_mock_server(None).await;
        let state_dir = private_tempdir();
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n",
            state_dir.path().display()
        ));

        let mut blocked = neighbor(
            "fe80::1",
            rustbgpd_api::proto::SessionState::Connect as i32,
            0,
            "blocked peer",
        );
        blocked.config.as_mut().unwrap().interface = "eth0".to_string();
        blocked.last_error = "token=must-not-escape".to_string();
        blocked.max_prefix_restart_remaining_millis = Some(0);
        blocked.outbound_prefix_limits = vec![rustbgpd_api::proto::OutboundPrefixLimitState {
            family: "ipv4_unicast".to_string(),
            usage: 100,
            limit: Some(100),
            headroom: Some(0),
            blocking: true,
            reason: Some("outbound_prefix_limit_reached".to_string()),
        }];
        blocked.inbound_prefix_limits = vec![rustbgpd_api::proto::InboundPrefixLimitState {
            family: "ipv4_unicast".to_string(),
            stage: "accepted".to_string(),
            usage: 3,
            limit: 3,
            headroom: 0,
            blocking: true,
            reason: Some("inbound_prefix_limit_reached".to_string()),
        }];

        let mut unblocked = neighbor(
            "fe80::1",
            rustbgpd_api::proto::SessionState::Established as i32,
            0,
            "healthy peer",
        );
        unblocked.config.as_mut().unwrap().interface = "eth1".to_string();
        unblocked.outbound_prefix_limits = vec![rustbgpd_api::proto::OutboundPrefixLimitState {
            family: "ipv4_unicast".to_string(),
            usage: 99,
            limit: Some(100),
            headroom: Some(1),
            blocking: false,
            reason: None,
        }];
        unblocked.inbound_prefix_limits = vec![rustbgpd_api::proto::InboundPrefixLimitState {
            family: "ipv4_unicast".to_string(),
            stage: "accepted".to_string(),
            usage: 2,
            limit: 3,
            headroom: 1,
            blocking: false,
            reason: None,
        }];
        *server.state.list_neighbors_response.lock().await = vec![blocked, unblocked];

        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");
        let code = run(
            connect(&server.addr, None).await,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(code, 2, "blocking outbound capacity must exit red");

        let files = extract_bundle(&bundle_path);
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        let blocked_check = manifest_check(
            &manifest,
            "peer.fe80::1%eth0.outbound_prefix_limit.ipv4_unicast",
        );
        assert_eq!(blocked_check["status"], "fail");
        assert!(
            blocked_check["detail"]
                .as_str()
                .unwrap()
                .contains("usage 100, limit 100, reason outbound_prefix_limit_reached")
        );
        assert!(manifest["checks"].as_array().unwrap().iter().all(|check| {
            !check["name"]
                .as_str()
                .unwrap()
                .starts_with("peer.fe80::1%eth1.outbound_prefix_limit")
        }));
        let inbound_check = manifest_check(
            &manifest,
            "peer.fe80::1%eth0.inbound_prefix_limit.ipv4_unicast.accepted",
        );
        assert_eq!(inbound_check["status"], "warn");
        assert!(
            inbound_check["detail"]
                .as_str()
                .unwrap()
                .contains("usage 3, limit 3, reason inbound_prefix_limit_reached")
        );
        assert!(manifest["checks"].as_array().unwrap().iter().all(|check| {
            !check["name"]
                .as_str()
                .unwrap()
                .starts_with("peer.fe80::1%eth1.inbound_prefix_limit")
        }));
        assert_eq!(
            manifest_check(&manifest, "peer.fe80::1%eth0.session")["status"],
            "warn"
        );

        let peers: serde_json::Value =
            serde_json::from_str(find(&files, "peers/neighbors.json")).unwrap();
        assert_eq!(peers[0]["address"], "fe80::1");
        assert_eq!(peers[0]["interface"], "eth0");
        assert_eq!(peers[0]["last_error"], "[REDACTED]");
        for forbidden in [
            "support",
            "identity",
            "update_group",
            "max_prefix_restart_remaining_millis",
            "outbound_prefix_limits",
        ] {
            assert!(
                peers[0].get(forbidden).is_none(),
                "private doctor field {forbidden} leaked into neighbors.json"
            );
        }
    }

    /// Load-bearing zero-inventory proof: omitting the range snapshot removes
    /// the bundle file, while treating a truly unconfigured daemon as healthy
    /// weakens the existing first-deploy warning.
    #[tokio::test]
    async fn doctor_records_zero_live_neighbors_and_zero_dynamic_ranges() {
        let server = spawn_mock_server(None).await;
        *server.state.config_effective_toml.lock().await =
            Some("[global]\nasn = 65000\nrouter_id = \"192.0.2.1\"\n".to_string());
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");

        run(
            connect(&server.addr, None).await,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();

        let files = extract_bundle(&bundle_path);
        let dynamic_neighbors: serde_json::Value =
            serde_json::from_str(find(&files, "peers/dynamic-neighbors.json")).unwrap();
        assert_eq!(dynamic_neighbors, serde_json::json!([]));
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        assert_eq!(manifest["sections"]["dynamic_neighbors"], "collected");
        let inventory = manifest_check(&manifest, "peers.configured");
        assert_eq!(inventory["status"], "warn");
        assert_eq!(
            inventory["detail"],
            "no active neighbor sessions and no dynamic-neighbor ranges configured"
        );
    }

    /// Load-bearing dormant-range proof: deleting the range RPC projection or
    /// correlating only the empty live-neighbor list loses both the redacted
    /// range evidence and the exact configured-range count.
    #[tokio::test]
    async fn doctor_records_dormant_dynamic_neighbor_inventory() {
        let server = spawn_mock_server(None).await;
        *server.state.config_effective_toml.lock().await =
            Some("[global]\nasn = 65000\nrouter_id = \"192.0.2.1\"\n".to_string());
        *server.state.list_dynamic_neighbors_response.lock().await = vec![
            rustbgpd_api::proto::DynamicNeighborRange {
                prefix: "192.0.2.0/24".to_string(),
                peer_group: "edge".to_string(),
                remote_asn: 65002,
                description: "password=must-not-escape".to_string(),
            },
            rustbgpd_api::proto::DynamicNeighborRange {
                prefix: "198.51.100.0/24".to_string(),
                peer_group: "edge".to_string(),
                remote_asn: 65003,
                description: "secondary range".to_string(),
            },
        ];
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");

        run(
            connect(&server.addr, None).await,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();

        let files = extract_bundle(&bundle_path);
        let dynamic_text = find(&files, "peers/dynamic-neighbors.json");
        assert!(!dynamic_text.contains("must-not-escape"));
        let dynamic_neighbors: serde_json::Value = serde_json::from_str(dynamic_text).unwrap();
        assert_eq!(dynamic_neighbors.as_array().unwrap().len(), 2);
        assert_eq!(dynamic_neighbors[0]["prefix"], "192.0.2.0/24");
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        assert!(
            manifest["files"]
                .as_array()
                .unwrap()
                .iter()
                .any(|path| path == "peers/dynamic-neighbors.json")
        );
        let inventory = manifest_check(&manifest, "peers.configured");
        assert_eq!(inventory["status"], "ok");
        let detail = inventory["detail"].as_str().unwrap();
        assert!(detail.contains("2 dynamic-neighbor ranges configured"));
        assert!(detail.contains("remote peer initiates TCP"));
    }

    /// Load-bearing unavailable-evidence proof: converting the range RPC error
    /// to an empty vector fabricates zero inventory and drops the explicit
    /// partial-evidence receipt.
    #[tokio::test]
    async fn doctor_marks_dynamic_neighbor_inventory_rpc_unavailable() {
        let server = spawn_mock_server(None).await;
        *server.state.config_effective_toml.lock().await =
            Some("[global]\nasn = 65000\nrouter_id = \"192.0.2.1\"\n".to_string());
        *server.state.list_dynamic_neighbors_error.lock().await =
            Some((Code::Unavailable, "range inventory offline".to_string()));
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");

        run(
            connect(&server.addr, None).await,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();

        let files = extract_bundle(&bundle_path);
        assert!(
            !files
                .iter()
                .any(|(path, _)| path == "peers/dynamic-neighbors.json")
        );
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        assert!(
            manifest["sections"]["dynamic_neighbors"]
                .as_str()
                .is_some_and(
                    |status| status.contains("unavailable: ListDynamicNeighbors RPC failed")
                )
        );
        let inventory = manifest_check(&manifest, "peers.configured");
        assert_eq!(inventory["status"], "warn");
        let detail = inventory["detail"].as_str().unwrap();
        assert!(detail.contains("no active neighbor sessions"));
        assert!(detail.contains("dynamic-neighbor range inventory unavailable"));
        assert!(!detail.contains("0 dynamic-neighbor"));
    }

    #[tokio::test]
    async fn doctor_reports_why_the_daemon_refused_a_page() {
        let server = spawn_mock_server(None).await;
        *server.state.list_dynamic_neighbors_error.lock().await =
            Some((Code::InvalidArgument, "invalid page_token".to_string()));
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");

        let (_, manifest) = run_doctor(&server.addr, &bundle_path, None).await;

        let check = manifest_check(&manifest, "collect.dynamic_neighbors");
        assert!(
            check["detail"]
                .as_str()
                .is_some_and(|detail| detail.contains("invalid page_token")),
            "{check}"
        );
        assert!(
            manifest["sections"]["dynamic_neighbors"]
                .as_str()
                .is_some_and(|status| status.contains("invalid page_token")),
            "{manifest}"
        );
    }

    #[tokio::test]
    async fn doctor_marks_successful_empty_session_history_as_bounded_unknown() {
        let server = spawn_mock_server(None).await;
        *server.state.list_neighbors_response.lock().await = vec![neighbor(
            "10.0.0.2",
            rustbgpd_api::proto::SessionState::Connect as i32,
            0,
            "peer with no retained transition",
        )];
        let connection = connect(&server.addr, None).await;
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");

        run(
            connection,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();

        let files = extract_bundle(&bundle_path);
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        // Load-bearing mutation proof: conflating an empty successful reply
        // with an RPC failure changes either this collected source status or
        // the bounded-history wording below to "unavailable".
        assert_eq!(manifest["sections"]["session_events"], "collected");
        let peer_session = manifest["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["name"] == "peer.10.0.0.2.session")
            .expect("Connect peer session check");
        assert_eq!(peer_session["status"], "warn");
        let detail = peer_session["detail"].as_str().unwrap();
        assert!(detail.contains("bounded 256-event fleet history"));
        assert!(!detail.contains("unavailable"));
    }

    /// LAN-668 bundle exit proof: retained operator intent must flow through
    /// the real RPC projection and keep an intentionally disabled peer from
    /// manufacturing the process-wide red exit code.
    #[tokio::test]
    async fn doctor_bundle_exits_green_for_scoped_administratively_disabled_peer() {
        let server = spawn_mock_server(None).await;
        let state_dir = private_tempdir();
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n",
            state_dir.path().display()
        ));
        let mut disabled = neighbor(
            "fe80::1",
            rustbgpd_api::proto::SessionState::Idle as i32,
            0,
            "intentionally disabled",
        );
        disabled.config.as_mut().unwrap().interface = "eth0".to_string();
        *server.state.list_neighbors_response.lock().await = vec![disabled];
        *server.state.session_events.lock().await = vec![
            rustbgpd_api::proto::BgpEvent {
                timestamp_unix_ms: 1000,
                peer_address: "fe80::1%eth0".to_string(),
                event_type: rustbgpd_api::proto::BgpEventType::PeerDisabled as i32,
                summary: "peer disabled".to_string(),
                ..Default::default()
            },
            // A later ordinary FSM event must not erase the administrative
            // state retained immediately above.
            rustbgpd_api::proto::BgpEvent {
                timestamp_unix_ms: 2000,
                peer_address: "fe80::1%eth0".to_string(),
                event_type: rustbgpd_api::proto::BgpEventType::SessionStateChanged as i32,
                summary: "transitioned to Idle".to_string(),
                payload: Some(rustbgpd_api::proto::bgp_event::Payload::Session(
                    rustbgpd_api::proto::SessionEvent {
                        new_state: "idle".into(),
                        session_role: "primary".into(),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        ];
        let connection = connect(&server.addr, None).await;
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");

        let code = run(
            connection,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();

        // LAN-668 destructive red proof: replacing `PeerDisabled` above with
        // a normal transition makes the retained admin evidence disappear,
        // turning the ancient Idle transition and this bundle exit assertion
        // red.
        assert_eq!(code, 0, "an intentionally disabled peer must not exit red");
        let files = extract_bundle(&bundle_path);
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        let peer_session = manifest["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["name"] == "peer.fe80::1%eth0.session")
            .expect("scoped disabled-peer session check");
        assert_eq!(peer_session["status"], "ok");
        assert!(
            peer_session["detail"]
                .as_str()
                .unwrap()
                .contains("administratively disabled (state Idle)")
        );
    }

    #[tokio::test]
    async fn doctor_policy_bundle_keeps_scope_and_redaction_when_session_history_fails() {
        let server = spawn_mock_server(None).await;
        *server.state.list_neighbors_response.lock().await = vec![neighbor(
            "10.0.0.2",
            rustbgpd_api::proto::SessionState::Connect as i32,
            0,
            "peer evidence survives",
        )];
        *server.state.session_events_error.lock().await = Some((
            Code::Unavailable,
            "upstream bearer must-not-escape".to_string(),
        ));
        *server.state.policy_events.lock().await = ["eth0", "eth1"]
            .into_iter()
            .map(|interface| rustbgpd_api::proto::BgpEvent {
                timestamp_unix_ms: 200_000,
                peer_address: "fe80::1".to_string(),
                summary: "policy evidence survives".to_string(),
                payload: Some(rustbgpd_api::proto::bgp_event::Payload::Policy(
                    rustbgpd_api::proto::PolicyEvent {
                        peer_address: "fe80::1".into(),
                        peer_interface: interface.into(),
                        reason: "bearer must-not-escape".into(),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            })
            .collect();
        let connection = connect(&server.addr, None).await;
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");

        run(
            connection,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();

        let files = extract_bundle(&bundle_path);
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        let session_status = manifest["sections"]["session_events"].as_str().unwrap();
        // Load-bearing mutation proof: restoring the old `Err(_) => Vec::new()`
        // collapse makes this partial-source assertion red.
        assert!(session_status.contains("partial: ListSessionEvents RPC failed"));
        assert!(session_status.contains("[REDACTED]"));
        assert!(!session_status.contains("must-not-escape"));
        assert_eq!(manifest["sections"]["policy_events"], "collected");
        assert_eq!(manifest["sections"]["peers"], "collected");
        let peers: serde_json::Value =
            serde_json::from_str(find(&files, "peers/neighbors.json")).unwrap();
        assert_eq!(peers[0]["address"], "10.0.0.2");
        let peer_session = manifest["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["name"] == "peer.10.0.0.2.session")
            .expect("Connect peer session check");
        // Load-bearing mutation proof: collapsing the failed RPC to an empty
        // event vector fabricates the old red "no transition" verdict and
        // makes both the warning and unavailable-evidence assertions red.
        assert_eq!(peer_session["status"], "warn");
        assert!(
            peer_session["detail"]
                .as_str()
                .unwrap()
                .contains("session-event history unavailable")
        );
        let events: serde_json::Value =
            serde_json::from_str(find(&files, "peers/events.json")).unwrap();
        // Load-bearing mutation proof: discarding the successful policy
        // vector while the session RPC fails makes this exact evidence
        // assertion red.
        assert_eq!(events["policy"][0]["summary"], "policy evidence survives");
        assert_eq!(events["policy"][0]["peer_address"], "fe80::1%eth0");
        assert_eq!(events["policy"][1]["peer_address"], "fe80::1%eth1");
        assert_eq!(events["policy"][0]["reason"], "[REDACTED]");
        assert!(!find(&files, "peers/events.json").contains("must-not-escape"));
    }

    /// A failed collection RPC is a `collect.*` check naming the RPC and the
    /// missing evidence: red for `GetGlobal` and `ListNeighbors`, yellow for
    /// the optional evidence, with the successful checks and the bundle kept
    /// and the JSON verdict matching the exit code.
    #[tokio::test]
    async fn doctor_reports_failed_collection_rpcs_as_checks() {
        let collect = |manifest: &serde_json::Value| {
            manifest["checks"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|check| check["name"].as_str().unwrap().starts_with("collect."))
                .map(|check| {
                    (
                        check["name"].as_str().unwrap().to_string(),
                        check["status"].as_str().unwrap().to_string(),
                        check["detail"].as_str().unwrap().to_string(),
                    )
                })
                .collect::<Vec<_>>()
        };
        let state_dir = private_tempdir();

        let optional = spawn_mock_server(None).await;
        *optional.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nrouter_id = \"192.0.2.1\"\nruntime_state_dir = \"{}\"\n",
            state_dir.path().display()
        ));
        optional
            .state
            .metrics_failures_remaining
            .store(1, Ordering::SeqCst);
        *optional.state.bfd_error.lock().await =
            Some((Code::Unimplemented, "old daemon".to_string()));
        *optional.state.list_dynamic_neighbors_error.lock().await =
            Some((Code::PermissionDenied, "token lacks read".to_string()));
        *optional.state.session_events_error.lock().await =
            Some((Code::Unavailable, "history offline".to_string()));
        *optional.state.policy_events_error.lock().await =
            Some((Code::Unavailable, "history offline".to_string()));
        let (code, manifest) =
            run_doctor(&optional.addr, &state_dir.path().join("a.tar.gz"), None).await;
        let found = collect(&manifest);
        for (name, rpc) in [
            ("collect.metrics", "GetMetrics"),
            ("collect.bfd", "GetBfdSessions"),
            ("collect.dynamic_neighbors", "ListDynamicNeighbors"),
            ("collect.session_events", "ListSessionEvents"),
            ("collect.policy_events", "ListPolicyEvents"),
        ] {
            let (_, status, detail) = found
                .iter()
                .find(|(found, ..)| found == name)
                .unwrap_or_else(|| panic!("no {name}: {found:?}"));
            assert_eq!(status, "warn", "{name}: {detail}");
            assert!(
                detail.starts_with(&format!("{rpc} RPC failed"))
                    && detail.contains("missing evidence"),
                "{name}: {detail}"
            );
        }
        assert_eq!(found.len(), 5, "{found:?}");
        assert_eq!(code, 0, "optional evidence alone stays green: {manifest}");

        let required = spawn_mock_server(None).await;
        *required.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nrouter_id = \"192.0.2.1\"\nruntime_state_dir = \"{}\"\n",
            state_dir.path().display()
        ));
        required
            .state
            .global_failures_remaining
            .store(1, Ordering::SeqCst);
        required
            .state
            .list_neighbors_failures_remaining
            .store(1, Ordering::SeqCst);
        let bundle = state_dir.path().join("b.tar.gz");
        let (code, manifest) = run_doctor(&required.addr, &bundle, None).await;
        assert_eq!(code, 2, "{manifest}");
        let found = collect(&manifest);
        assert_eq!(
            found
                .iter()
                .map(|(name, status, _)| (name.as_str(), status.as_str()))
                .collect::<Vec<_>>(),
            [("collect.global", "fail"), ("collect.neighbors", "fail")],
            "{found:?}"
        );
        assert!(found[0].2.contains("GetGlobal RPC failed"), "{found:?}");
        assert!(found[1].2.contains("ListNeighbors RPC failed"), "{found:?}");
        // The successful evidence stays in the report and the bundle.
        assert_eq!(manifest_check(&manifest, "daemon.healthy")["status"], "ok");
        let files = extract_bundle(&bundle);
        find(&files, "system/health.json");
        find(&files, "config/effective.toml");
    }

    #[tokio::test]
    async fn doctor_marks_policy_history_failure_independently() {
        let server = spawn_mock_server(None).await;
        *server.state.policy_events_error.lock().await =
            Some((Code::Unavailable, "policy source unavailable".to_string()));
        *server.state.session_events.lock().await = vec![rustbgpd_api::proto::BgpEvent {
            timestamp_unix_ms: 100_000,
            peer_address: "10.0.0.2".to_string(),
            summary: "session evidence survives".to_string(),
            ..Default::default()
        }];
        let connection = connect(&server.addr, None).await;
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");

        run(
            connection,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();

        let files = extract_bundle(&bundle_path);
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        // Load-bearing mutation proof: restoring the old `Err(_) => Vec::new()`
        // collapse makes this independently-named partial-source assertion red.
        assert!(
            manifest["sections"]["policy_events"]
                .as_str()
                .unwrap()
                .contains("partial: ListPolicyEvents RPC failed")
        );
        assert_eq!(manifest["sections"]["session_events"], "collected");
        assert_eq!(manifest["sections"]["peers"], "collected");
        let events: serde_json::Value =
            serde_json::from_str(find(&files, "peers/events.json")).unwrap();
        // Load-bearing mutation proof: discarding the successful session
        // vector while the policy RPC fails makes this exact evidence
        // assertion red.
        assert_eq!(events["session"][0]["summary"], "session evidence survives");
    }

    /// The runtime state dir and its crash reports live on the daemon host:
    /// a remote TCP daemon gets no state-dir or crash checks from the CLI
    /// host's disk, while a Unix socket or loopback address keeps them.
    #[tokio::test]
    async fn doctor_state_dir_and_crash_checks_are_local_only() {
        let server = spawn_mock_server(None).await;
        let state_dir = private_tempdir();
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n",
            state_dir.path().display()
        ));
        for (address, local) in [
            ("unix:///run/rustbgpd/grpc.sock", true),
            ("http://127.0.0.1:50051", true),
            ("http://[::1]:50051", true),
            ("http://198.51.100.9:50051", false),
        ] {
            let bundle_path = state_dir.path().join("bundle.tar.gz");
            run(
                connect(&server.addr, None).await,
                &DoctorOptions {
                    output: Some(&bundle_path),
                    log_file: None,
                    daemon_address: address,
                    token_file_configured: false,
                    json: true,
                    pre_upgrade: None,
                },
            )
            .await
            .unwrap();
            let files = extract_bundle(&bundle_path);
            let manifest: serde_json::Value =
                serde_json::from_str(find(&files, "manifest.json")).unwrap();
            let names: Vec<&str> = manifest["checks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|check| check["name"].as_str().unwrap())
                .collect();
            for name in ["state_dir.writable", "state_dir.disk", "crashes.recent"] {
                assert_eq!(names.contains(&name), local, "{address}: {name}");
            }
            let crashes = manifest["sections"]["crashes"].as_str().unwrap();
            assert_eq!(
                crashes.starts_with("skipped: remote daemon"),
                !local,
                "{address}: {crashes}"
            );
        }
    }

    #[tokio::test]
    async fn doctor_config_dir_disk_check_emits_for_a_separate_config_folder() {
        let server = spawn_mock_server(None).await;
        let root = private_tempdir();
        let config = root.path().join("router.toml");
        fs::write(&config, "").unwrap();
        let mut child = std::process::Command::new("tail")
            .arg("-f")
            .arg(&config)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .expect("spawn tail");
        let process = crate::connection::LocalProcess::capture_for_test(child.id())
            .expect("capture child process identity");
        async fn doctor_names(
            server: &crate::test_support::MockServerHandle,
            process: crate::connection::LocalProcess,
            bundle: &Path,
            state: &Path,
        ) -> Vec<(String, String)> {
            *server.state.config_effective_toml.lock().await = Some(format!(
                "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n",
                state.display()
            ));
            let connection = connect(&server.addr, None).await.unwrap();
            connection.set_local_process_for_test(Some(process));
            run(
                Ok(connection),
                &DoctorOptions {
                    output: Some(bundle),
                    log_file: None,
                    daemon_address: "unix:///run/rustbgpd/grpc.sock",
                    token_file_configured: false,
                    json: true,
                    pre_upgrade: None,
                },
            )
            .await
            .unwrap();
            let files = extract_bundle(bundle);
            let manifest: serde_json::Value =
                serde_json::from_str(find(&files, "manifest.json")).unwrap();
            manifest["checks"]
                .as_array()
                .unwrap()
                .iter()
                .map(|check| {
                    (
                        check["name"].as_str().unwrap().to_string(),
                        check["detail"].as_str().unwrap_or("").to_string(),
                    )
                })
                .collect()
        }
        let missing_bundle = root.path().join("missing.tar.gz");
        let missing_names = doctor_names(
            &server,
            process,
            &missing_bundle,
            &root.path().join("missing-state"),
        )
        .await;
        let same_bundle = root.path().join("same.tar.gz");
        let same_names = doctor_names(&server, process, &same_bundle, root.path()).await;
        let _ = child.kill();
        let _ = child.wait();
        let missing_config = missing_names
            .iter()
            .find(|(name, _)| name == "config_dir.disk")
            .unwrap_or_else(|| panic!("separate config folder check missing: {missing_names:?}"));
        assert!(
            missing_config.1.contains(root.path().to_str().unwrap()),
            "{missing_config:?}"
        );
        assert!(!missing_config.1.contains("/proc/"), "{missing_config:?}");
        assert!(
            !missing_names
                .iter()
                .any(|(name, _)| name == "state_dir.disk")
        );
        assert!(
            same_names.iter().any(|(name, _)| name == "state_dir.disk"),
            "state dir check missing: {same_names:?}"
        );
        assert!(
            !same_names.iter().any(|(name, _)| name == "config_dir.disk"),
            "same filesystem must produce one line: {same_names:?}"
        );
    }

    /// A remote-daemon run proves dependency connects describe the rbgp
    /// process's network vantage, not daemon-side reachability. Restoring
    /// `Fail` for a refused dependency makes the exit-code assertion red;
    /// removing the vantage wording makes the exact detail assertion red.
    #[tokio::test]
    async fn doctor_remote_daemon_dependency_probes_are_cli_vantage_warnings() {
        let live = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let live_port = live.local_addr().unwrap().port();
        let dead_socket = tokio::net::TcpSocket::new_v4().unwrap();
        dead_socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let dead = dead_socket.local_addr().unwrap();

        let server = spawn_mock_server(None).await;
        let state_dir = private_tempdir();
        *server.state.config_effective_toml.lock().await = Some(format!(
            r#"[global]
asn = 65000
router_id = "192.0.2.1"
runtime_state_dir = "{state}"

[rpki]
[[rpki.cache_servers]]
address = "127.0.0.1:{live_port}"
[[rpki.cache_servers]]
address = "{dead}"

[bmp]
[[bmp.collectors]]
address = "{dead}"

[gnmi_dialout]
[[gnmi_dialout.targets]]
name = "central"
address = "{dead}"
paths = ["x"]
"#,
            state = state_dir.path().display()
        ));
        *server.state.metrics_text.lock().await =
            Some("bgp_rpki_vrps{afi=\"ipv4\"} 0\nbgp_rpki_vrps{afi=\"ipv6\"} 0\n".to_string());
        let connection = connect(&server.addr, None).await;
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");

        let code = run(
            connection,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: "http://198.51.100.9:50051",
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(code, 0, "CLI-vantage dependency failures must not exit red");

        let files = extract_bundle(&bundle_path);
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        assert_eq!(
            manifest["sections"]["probes"],
            "collected (targets from effective config)"
        );
        let checks = manifest["checks"].as_array().unwrap();
        let status_of = |name: &str| -> &str {
            checks
                .iter()
                .find(|c| c["name"] == name)
                .unwrap_or_else(|| panic!("missing check {name}"))["status"]
                .as_str()
                .unwrap()
        };
        let detail_of = |name: &str| -> &str {
            checks
                .iter()
                .find(|c| c["name"] == name)
                .unwrap_or_else(|| panic!("missing check {name}"))["detail"]
                .as_str()
                .unwrap()
        };
        assert_eq!(
            status_of(&format!(
                "rpki.cache.127.0.0.1:{live_port}.reachable_from_cli"
            )),
            "ok"
        );
        // Red proof: removing effective-config/metrics wiring removes this check.
        assert_eq!(status_of("rpki.vrp_table"), "warn");
        assert_eq!(
            status_of(&format!("rpki.cache.{dead}.reachable_from_cli")),
            "warn"
        );
        assert_eq!(
            status_of(&format!("bmp.collector.{dead}.reachable_from_cli")),
            "warn"
        );
        assert_eq!(status_of("gnmi_dialout.central.reachable_from_cli"), "warn");
        assert_eq!(status_of("host.run_context"), "ok");
        assert_eq!(
            detail_of(&format!("rpki.cache.{dead}.reachable_from_cli")),
            format!(
                "RTR cache {dead} unreachable from the rbgp CLI network vantage \
                 (Connection refused (os error 111)) — this is not daemon-side connectivity \
                 evidence; inspect the daemon-side rpki.cache.<addr>.session and \
                 rpki.vrp_table checks for actual cache state; troubleshoot the CLI path only when rbgp and rustbgpd \
                 are expected to share a network vantage"
            )
        );
        assert_eq!(
            detail_of(&format!("bmp.collector.{dead}.reachable_from_cli")),
            format!(
                "BMP collector {dead} unreachable from the rbgp CLI network vantage \
                 (Connection refused (os error 111)) — this is not daemon-side connectivity \
                 evidence; inspect rustbgpd and collector logs for actual export state; \
                 troubleshoot the CLI path only when rbgp and rustbgpd are expected to share \
                 a network vantage"
            )
        );
        assert_eq!(
            detail_of("gnmi_dialout.central.reachable_from_cli"),
            format!(
                "gNMI dial-out collector central {dead} unreachable from the rbgp CLI network \
                 vantage (Connection refused (os error 111)) — this is not daemon-side \
                 connectivity evidence; inspect the daemon-side gnmi_dialout_connected metric \
                 and logs for actual dial-out state; troubleshoot the CLI path only when rbgp \
                 and rustbgpd are expected to share a network vantage"
            )
        );
    }

    /// An interface-only neighbor is checked under its learned address on
    /// its interface; an unbound one has no session to report stuck.
    #[tokio::test]
    async fn doctor_checks_interface_only_neighbors_by_their_endpoint() {
        let server = spawn_mock_server(None).await;
        let state_dir = private_tempdir();
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n",
            state_dir.path().display()
        ));
        let interface_only = |interface: &str, learned: &str, state: i32, discovery| {
            let mut row = neighbor("", state, 0, "fabric");
            row.config.as_mut().unwrap().interface = interface.to_string();
            row.learned_peer_address = learned.to_string();
            row.discovery_state = discovery as i32;
            row
        };
        use rustbgpd_api::proto::NeighborDiscoveryState as D;
        let mut excluded = interface_only("swp1", "fe80::2", 6, D::Bound);
        excluded.bmp_identity_excluded = true;
        let mut refused = interface_only("swp3", "", 1, D::AwaitingDiscovery);
        refused.last_error =
            "bmp_identity_conflict: learned address fe80::2 refused, held by swp1".to_string();
        let mut held_operator = interface_only("swp4", "fe80::4", 1, D::Bound);
        held_operator.admin_state =
            rustbgpd_api::proto::NeighborAdminState::OperatorDisabled as i32;
        let mut held_config = interface_only("swp5", "fe80::5", 1, D::Bound);
        held_config.admin_state = rustbgpd_api::proto::NeighborAdminState::ConfigAdminDown as i32;
        let mut held_crash = interface_only("swp6", "", 1, D::AwaitingDiscovery);
        held_crash.admin_state =
            rustbgpd_api::proto::NeighborAdminState::SessionCrashLatched as i32;
        held_crash.last_error = "token=must-not-escape".to_string();
        *server.state.list_neighbors_response.lock().await = vec![
            excluded,
            interface_only("swp2", "", 1, D::AwaitingDiscovery),
            refused,
            held_operator,
            held_config,
            held_crash,
        ];
        let connection = connect(&server.addr, None).await;
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");
        run(
            connection,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();
        let files = extract_bundle(&bundle_path);
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        let names: Vec<&str> = manifest["checks"]
            .as_array()
            .unwrap()
            .iter()
            .filter_map(|check| check["name"].as_str())
            .collect();
        // Mutation-red: keying by the empty address names it `peer.%swp1`,
        // and checking the unbound row reports it stuck in Idle.
        assert!(names.contains(&"peer.fe80::2%swp1.session"), "{names:?}");
        assert!(
            !names
                .iter()
                .any(|name| name.contains("%swp1.") && !name.contains("fe80::2")),
            "{names:?}"
        );
        assert!(
            !names
                .iter()
                .any(|name| name.contains("swp2") && name.ends_with(".session")),
            "{names:?}"
        );
        // ADR-0142 BMP exclusions are reported with the neighbor's other
        // interface-only findings: the excluded bound neighbor, and the one
        // whose learned address was refused, in place of discovery hints.
        // Mutation-red: naming the exclusion by the endpoint reports
        // `peer.fe80::2%swp1.bmp`, and ignoring the refusal reports swp3 as
        // waiting for an RA.
        assert!(names.contains(&"interface_only.swp1.bmp"), "{names:?}");
        assert!(!names.contains(&"peer.fe80::2%swp1.bmp"), "{names:?}");
        assert!(names.contains(&"interface_only.swp3.bmp"), "{names:?}");
        assert!(
            !names.contains(&"interface_only.swp3.discovery"),
            "{names:?}"
        );
        // A bound interface-only neighbor held by the operator or config gets
        // one session check: the per-peer one.
        for (interface, peer) in [("swp4", "fe80::4%swp4"), ("swp5", "fe80::5%swp5")] {
            let session = format!("peer.{peer}.session");
            assert_eq!(
                names.iter().filter(|&&name| name == session).count(),
                1,
                "{interface}: {names:?}"
            );
            assert!(
                !names.contains(&format!("interface_only.{interface}.session").as_str()),
                "{interface}: {names:?}"
            );
        }
        let crash = manifest["checks"]
            .as_array()
            .unwrap()
            .iter()
            .find(|check| check["name"] == "interface_only.swp6.session")
            .unwrap_or_else(|| panic!("no crash latch check: {names:?}"));
        let detail = crash["detail"].as_str().unwrap();
        assert!(detail.contains("[REDACTED]"), "{detail}");
        assert!(detail.contains("repeated session task crashes"), "{detail}");
        assert!(!detail.contains("must-not-escape"), "{detail}");
        assert!(!find(&files, "manifest.json").contains("must-not-escape"));
    }

    #[tokio::test]
    async fn doctor_flags_stuck_peer_and_exits_red() {
        let server = spawn_mock_server(None).await;
        *server.state.health_uptime_seconds.lock().await = Some(600);
        let old = i64::try_from(now_unix_seconds() - 300).unwrap() * 1000;
        let state_dir = private_tempdir();
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n",
            state_dir.path().display()
        ));
        // State 2 = Connect with a genuinely old retained transition => red.
        let mut stuck = neighbor("10.0.0.9", 2, 0, "stuck peer");
        stuck.last_error =
            "sent NOTIFICATION 2/7 (Unsupported Capability)\ntoken=must-not-escape".to_string();
        *server.state.list_neighbors_response.lock().await = vec![stuck];
        *server.state.session_events.lock().await = vec![
            rustbgpd_api::proto::BgpEvent {
                timestamp_unix_ms: old,
                peer_address: "10.0.0.9".to_string(),
                event_type: rustbgpd_api::proto::BgpEventType::PeerDisabled as i32,
                summary: "old incarnation disabled".to_string(),
                ..Default::default()
            },
            rustbgpd_api::proto::BgpEvent {
                timestamp_unix_ms: old,
                peer_address: "10.0.0.9".to_string(),
                event_type: rustbgpd_api::proto::BgpEventType::PeerEnabled as i32,
                summary: "replacement incarnation added enabled".to_string(),
                ..Default::default()
            },
            rustbgpd_api::proto::BgpEvent {
                timestamp_unix_ms: old,
                peer_address: "10.0.0.9".to_string(),
                event_type: rustbgpd_api::proto::BgpEventType::SessionStateChanged as i32,
                summary: "old transition".to_string(),
                payload: Some(rustbgpd_api::proto::bgp_event::Payload::Session(
                    rustbgpd_api::proto::SessionEvent {
                        new_state: "connect".into(),
                        session_role: "primary".into(),
                        ..Default::default()
                    },
                )),
                ..Default::default()
            },
        ];
        let connection = connect(&server.addr, None).await;
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");

        let code = run(
            connection,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();
        // LAN-668 delete/re-add red proof: deleting the replacement
        // incarnation's `PeerEnabled` publication above leaves the old
        // `PeerDisabled` current, fabricates a green session verdict, and
        // makes this expected red exit assertion fail.
        assert_eq!(code, 2, "stuck peer must produce the red exit code");

        let files = extract_bundle(&bundle_path);
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        assert!(manifest["checks"].as_array().unwrap().iter().any(|c| {
            c["name"] == "peer.10.0.0.9.session"
                && c["status"] == "fail"
                && c["detail"].as_str().unwrap().contains("in Connect")
                && c["detail"]
                    .as_str()
                    .unwrap()
                    .contains("Unsupported Capability")
                && c["detail"].as_str().unwrap().contains("[REDACTED]")
        }));
        let peers: serde_json::Value =
            serde_json::from_str(find(&files, "peers/neighbors.json")).unwrap();
        assert_eq!(
            peers[0]["last_error"],
            "sent NOTIFICATION 2/7 (Unsupported Capability)\n[REDACTED]"
        );
        assert!(!find(&files, "manifest.json").contains("must-not-escape"));
    }

    /// LAN-324 scope item 5: a seeded `md5_password` value and a bearer
    /// token must never appear anywhere in a produced bundle. Secrets are
    /// pushed through every client-side collection path (metrics text,
    /// neighbor description, event free text, crash reports, the log
    /// tail), the tar is extracted, and every file is grepped.
    #[tokio::test]
    async fn seeded_secrets_never_appear_anywhere_in_the_bundle() {
        const MD5_SECRET: &str = "hunter2-md5-seekrit";
        const BEARER_SECRET: &str = "tok-sekrit-bearer-value";

        let server = spawn_mock_server(None).await;
        let state_dir = private_tempdir();
        // Crash report a hostile/buggy panic message could have produced.
        let crash_dir = state_dir.path().join("crash");
        fs::create_dir_all(&crash_dir).unwrap();
        fs::write(
            crash_dir.join("panic-0000000001-000.toml"),
            format!(
                "message = \"config md5_password {MD5_SECRET} echoed\"\nlocation = \"x:1:1\"\n"
            ),
        )
        .unwrap();
        // The daemon redacts the effective config itself; what doctor must
        // guarantee is that the raw file (with the real md5_password) is
        // never read. Serve the daemon-redacted form.
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n\n[[neighbors]]\naddress = \"192.0.2.2\"\nmd5_password = \"<redacted>\"\n",
            state_dir.path().display()
        ));
        *server.state.metrics_text.lock().await = Some(format!(
            "bgp_peers_total 1\ndebug_password_echo{{password=\"{MD5_SECRET}\"}} 1\n"
        ));
        *server.state.list_neighbors_response.lock().await = vec![neighbor(
            "192.0.2.2",
            6,
            0,
            &format!("md5_password={MD5_SECRET} for this peer"),
        )];
        *server.state.session_events.lock().await = vec![rustbgpd_api::proto::BgpEvent {
            timestamp_unix_ms: 100_000,
            peer_address: "192.0.2.2".to_string(),
            summary: format!("peer offered bearer {BEARER_SECRET}"),
            ..Default::default()
        }];
        // Operator-tailed log file carrying a token line.
        let log_file = state_dir.path().join("daemon.jsonl");
        fs::write(
            &log_file,
            format!("{{\"msg\":\"ok\"}}\n{{\"msg\":\"auth\",\"token\":\"{BEARER_SECRET}\"}}\n"),
        )
        .unwrap();

        let connection = connect(&server.addr, None).await;
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");
        run(
            connection,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: Some(&log_file),
                daemon_address: &server.addr,
                token_file_configured: true,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();

        let files = extract_bundle(&bundle_path);
        // The seeded material took its intended paths...
        find(&files, "crashes/panic-0000000001-000.toml");
        find(&files, "logs/tail-1000.jsonl");
        // ...and no file in the bundle carries either secret.
        for (path, contents) in &files {
            assert!(
                !contents.contains(MD5_SECRET),
                "md5 secret leaked into {path}:\n{contents}"
            );
            assert!(
                !contents.contains(BEARER_SECRET),
                "bearer token leaked into {path}:\n{contents}"
            );
        }
    }

    #[tokio::test]
    async fn doctor_against_down_daemon_still_produces_a_bundle() {
        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");
        let absent = dir.path().join("nobody-home.sock");
        let addr = format!("unix://{}", absent.display());
        let connection = connect(&addr, None).await;
        assert!(connection.is_err(), "precondition: daemon is down");

        let code = run(
            connection,
            &DoctorOptions {
                output: Some(&bundle_path),
                log_file: None,
                daemon_address: &addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();
        assert_eq!(code, 2, "unreachable daemon is a red check");

        let files = extract_bundle(&bundle_path);
        find(&files, "system/environment.json");
        let manifest: serde_json::Value =
            serde_json::from_str(find(&files, "manifest.json")).unwrap();
        assert_inventory_json_contract(&manifest, "support-bundle-manifest/2");
        assert_eq!(manifest["daemon_version"], serde_json::Value::Null);
        assert_eq!(
            manifest["sections"]["config"],
            "unavailable: daemon unreachable"
        );
        assert_eq!(
            manifest["sections"]["peers"],
            "unavailable: daemon unreachable"
        );
        assert_eq!(
            manifest["sections"]["dynamic_neighbors"],
            "unavailable: daemon unreachable"
        );
        assert!(
            manifest["checks"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| { c["name"] == "daemon.reachable" && c["status"] == "fail" })
        );
        // No daemon-backed files sneak in.
        assert!(!files.iter().any(|(p, _)| p == "config/effective.toml"));
        assert!(!files.iter().any(|(p, _)| p == "peers/neighbors.json"));
    }

    // ---- pre-upgrade mode ---------------------------------------------

    fn mock_confirmation(
        status: rustbgpd_api::proto::ConfigTransactionConfirmationStatus,
        confirm_id: &str,
        deadline_unix_seconds: u64,
        human_text: &str,
    ) -> rustbgpd_api::proto::ConfigTransactionConfirmation {
        rustbgpd_api::proto::ConfigTransactionConfirmation {
            status: status as i32,
            confirm_id: confirm_id.to_string(),
            timeout_seconds: 0,
            deadline_unix_seconds,
            committed_sections: Vec::new(),
            runtime_snapshot_token: String::new(),
            human_text: human_text.to_string(),
        }
    }

    fn status_response(
        status: ConfigTransactionConfirmationStatus,
        confirm_id: &str,
        deadline_unix_seconds: u64,
        human_text: &str,
    ) -> Result<ConfigTransactionStatusResponse, tonic::Status> {
        Ok(ConfigTransactionStatusResponse {
            confirmation: Some(crate::proto::ConfigTransactionConfirmation {
                status: status as i32,
                confirm_id: confirm_id.to_string(),
                timeout_seconds: 0,
                deadline_unix_seconds,
                committed_sections: Vec::new(),
                runtime_snapshot_token: String::new(),
                human_text: human_text.to_string(),
            }),
            human_text: format!("{human_text}\n"),
        })
    }

    fn assert_detail_mentions(check: &Check, fragments: &[&str]) {
        for fragment in fragments {
            assert!(
                check.detail.contains(fragment),
                "{} detail lacks {fragment:?}: {}",
                check.name,
                check.detail
            );
        }
    }

    #[test]
    fn released_v087_v089_v090_panic_reports_attach_for_doctor() {
        for version in ["0.87.0", "0.89.1", "0.90.4"] {
            let state = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("../../tests/fixtures/state/v{version}"));
            assert!(
                matches!(
                    last_persist_marker(&state),
                    Some(FreshnessReference::Exact(_))
                ),
                "{version}: old config-last-persist marker did not parse"
            );
            let crash = state.join("crash");
            let mut bundle = Bundle { files: Vec::new() };
            let (status, detail) = sweep_crash_reports(&crash, &mut bundle);
            assert_eq!(status, CheckStatus::Fail, "{version}: {detail}");
            assert!(
                detail.contains("1 panic report(s) found"),
                "{version}: {detail}"
            );
            assert!(detail.contains("1 attached"), "{version}: {detail}");
            assert_eq!(bundle.files.len(), 1, "{version}");
            let (rel_path, bytes) = &bundle.files[0];
            assert!(
                rel_path.starts_with("crashes/panic-"),
                "{version}: {rel_path}"
            );
            let text = String::from_utf8_lossy(bytes);
            assert!(
                text.contains("message = \"injected lease expiry task panic\""),
                "{version}: {text}"
            );
            assert!(text.contains("location = "), "{version}: {text}");
            assert!(text.contains("thread = "), "{version}: {text}");
            assert!(
                text.contains(&format!("version = \"{version}\"")),
                "{version}: {text}"
            );
            assert!(
                text.contains("timestamp_unix_seconds = "),
                "{version}: {text}"
            );
        }
    }

    #[tokio::test]
    async fn doctor_fails_for_oversized_panic_even_without_attachment() {
        let (server, dir, _) = green_pre_upgrade_lab().await;
        let crash = dir.path().join("crash");
        fs::create_dir(&crash).unwrap();
        fs::write(
            crash.join("panic-123.toml"),
            format!("#{}\n", "x".repeat(65536)),
        )
        .unwrap();
        let path = dir.path().join("bundle.tar.gz");
        let (code, manifest) = run_doctor(&server.addr, &path, None).await;
        assert_eq!(code, 2);
        assert_eq!(
            manifest_check(&manifest, "crashes.recent")["status"],
            "fail"
        );
        assert!(
            manifest["sections"]["crashes"]
                .as_str()
                .unwrap()
                .contains("0 attached")
        );
    }

    #[tokio::test]
    async fn doctor_cannot_enumerate_crashes_is_unknown() {
        let (server, dir, _) = green_pre_upgrade_lab().await;
        fs::write(dir.path().join("crash"), "not a directory").unwrap();
        let (_, manifest) = run_doctor(&server.addr, &dir.path().join("bundle.tar.gz"), None).await;
        assert_eq!(
            manifest_check(&manifest, "crashes.recent")["status"],
            "warn"
        );
        assert!(
            manifest["sections"]["crashes"]
                .as_str()
                .unwrap()
                .contains("unknown")
        );
    }

    #[tokio::test]
    async fn doctor_isolation_failure_survives_unavailable_config() {
        let (server, dir, _) = green_pre_upgrade_lab().await;
        *server.state.config_effective_error.lock().await =
            Some((tonic::Code::Internal, "failed".into()));
        *server.state.metrics_text.lock().await = Some(
            "evpn_es_core_isolation_state{interface=\"bond0\",state=\"action_failed\"} 1\n\
             evpn_es_core_isolation_state{interface=\"bond1\",state=\"ownership_ambiguous\"} 1\n"
                .into(),
        );
        let (code, manifest) =
            run_doctor(&server.addr, &dir.path().join("bundle.tar.gz"), None).await;
        assert_eq!(code, 2);
        assert_eq!(
            manifest_check(&manifest, "evpn.es.bond0.core_isolation")["status"],
            "fail"
        );
        let check = manifest_check(&manifest, "evpn.es.bond1.core_isolation");
        assert_eq!(check["status"], "fail");
        let detail = check["detail"].as_str().unwrap();
        assert!(
            detail.contains("unknown, check the instance's runtime_state_dir"),
            "{detail}"
        );
        assert!(
            !detail.contains(DEFAULT_STATE_DIR) && !detail.contains("--release-core-isolation"),
            "{detail}"
        );
    }

    #[test]
    fn pre_upgrade_failed_undo_follows_daemon_advice_without_inventing_commands() {
        use ConfigTransactionConfirmationStatus as S;
        for status in [S::AbortFailed, S::AutoRevertFailed] {
            for advice in [
                "Recovery is required. Config mutations are fenced. Retrying abort or confirming will not help.",
                "The transaction is still pending: retry abort, confirm, or restart to boot-revert.",
                "",
            ] {
                let response = status_response(status, "deploy-1", 1800, advice);
                let check = upgrade_transaction_check(Some(&response));
                assert_eq!(check.status, CheckStatus::Fail);
                let expected = if advice.is_empty() {
                    "rbgp config status"
                } else {
                    advice
                };
                assert_detail_mentions(&check, &["deploy-1", expected]);
                assert!(!check.detail.contains("rbgp config abort"), "{check:?}");
                assert!(!check.detail.contains("rbgp config confirm"), "{check:?}");
            }
        }
    }

    #[test]
    fn pre_upgrade_transaction_check_fails_closed_on_every_nonterminal_or_unavailable_state() {
        use ConfigTransactionConfirmationStatus as S;
        let quiet = "No confirmed config transaction is pending.";
        // Green: an empty "none" record or a terminal outcome, never claiming quiescence.
        for (response, fragment) in [
            (
                status_response(S::None, "", 0, quiet),
                "no pending confirmed config transaction",
            ),
            (
                status_response(S::Confirmed, "deploy-1", 0, "confirmed"),
                "terminal (confirmed)",
            ),
            (
                status_response(S::Aborted, "deploy-1", 0, "aborted"),
                "terminal (aborted)",
            ),
            (
                status_response(S::AutoReverted, "deploy-1", 0, "reverted"),
                "terminal (auto_reverted)",
            ),
        ] {
            let check = upgrade_transaction_check(Some(&response));
            assert_eq!(check.status, CheckStatus::Ok, "{}", check.detail);
            assert_detail_mentions(&check, &[fragment, "not a fence"]);
        }
        // Red: every nonterminal state names the exact operator action.
        let cases: [(Result<_, tonic::Status>, &[&str]); 5] = [
            (
                status_response(S::Pending, "deploy-1", u64::MAX, "awaiting confirmation"),
                &[
                    "pending until unix 18446744073709551615",
                    "awaiting confirmation",
                    "rbgp config confirm deploy-1",
                    "rbgp config abort deploy-1",
                    "never confirms, aborts, or rewrites",
                ],
            ),
            (
                status_response(
                    S::Pending,
                    "deploy-1",
                    1800,
                    "Confirmed config transaction timed out at unix 1800; its automatic \
                     rollback is waiting for the runtime-config coordinator and runs as soon \
                     as the current owner finishes, with no action required. A confirm or \
                     abort issued now waits behind it for the same owner and may time out as \
                     coordinator busy.",
                ),
                &[
                    "at or past its deadline",
                    "waiting for the runtime-config coordinator",
                    "rbgp config status",
                    "never confirms, aborts, or rewrites",
                ],
            ),
            (
                status_response(
                    S::Pending,
                    "deploy-1",
                    0,
                    "Confirmed config transaction is applying.",
                ),
                &[
                    "still applying",
                    "rbgp config confirm deploy-1",
                    "rbgp config abort deploy-1",
                ],
            ),
            (
                status_response(
                    S::None,
                    "deploy-1",
                    0,
                    "failed with an ambiguous outcome; config mutations are blocked",
                ),
                &[
                    "ambiguous outcome",
                    "config mutations are blocked",
                    "Restart rustbgpd to boot-revert",
                ],
            ),
            (
                status_response(S::Unspecified, "", 0, ""),
                &["unrecognized confirmation status 0", "never a green"],
            ),
        ];
        for (response, fragments) in &cases {
            let check = upgrade_transaction_check(Some(response));
            assert_eq!(check.status, CheckStatus::Fail, "{}", check.detail);
            assert_detail_mentions(&check, fragments);
        }
        let overdue = upgrade_transaction_check(Some(&cases[1].0));
        assert!(!overdue.detail.contains("rbgp config confirm"));
        assert!(!overdue.detail.contains("rbgp config abort"));
        // Red: missing evidence is incomplete, never green.
        let unreachable = upgrade_transaction_check(None);
        assert_eq!(unreachable.status, CheckStatus::Fail);
        assert_detail_mentions(&unreachable, &["daemon unreachable", "never a green"]);
        let empty: Result<_, tonic::Status> = Ok(ConfigTransactionStatusResponse::default());
        let no_record = upgrade_transaction_check(Some(&empty));
        assert_eq!(no_record.status, CheckStatus::Fail);
        assert_detail_mentions(&no_record, &["no confirmation record", "never a green"]);
        for (error, fragments) in [
            (
                tonic::Status::permission_denied("principal reader lacks sensitive_read"),
                vec![
                    "denied GetConfigTransactionStatus",
                    "principal reader lacks sensitive_read",
                    "never a green",
                ],
            ),
            (
                tonic::Status::unauthenticated("bad token"),
                vec!["rejected this connection's credentials", "bad token"],
            ),
            (
                tonic::Status::unimplemented("no such method"),
                vec!["does not implement GetConfigTransactionStatus", "predates"],
            ),
            (
                tonic::Status::deadline_exceeded(
                    "GetConfigTransactionStatus response timed out after 30s",
                ),
                vec!["timed out after 30s", "never a green"],
            ),
        ] {
            let failed: Result<ConfigTransactionStatusResponse, _> = Err(error);
            let check = upgrade_transaction_check(Some(&failed));
            assert_eq!(check.status, CheckStatus::Fail, "{}", check.detail);
            assert_detail_mentions(&check, &fragments);
        }
    }

    #[test]
    fn pre_upgrade_settlement_check_reads_the_watchdog_gauge() {
        let idle = "# HELP bgp_peers_total peers\nbgp_peers_total 3\n";
        let check = upgrade_settlement_check(Ok(idle));
        assert_eq!(check.status, CheckStatus::Ok, "{}", check.detail);
        assert_detail_mentions(
            &check,
            &["no active runtime-config settlement owner", "not a fence"],
        );

        let zero = "bgp_runtime_config_settlement_active{fence_reason=\"none\",kind=\"apply\",phase=\"settled\",response_attached=\"attached\"} 0\n";
        assert_eq!(upgrade_settlement_check(Ok(zero)).status, CheckStatus::Ok);

        let reload = "bgp_runtime_config_settlement_active{fence_reason=\"none\",kind=\"sighup_reload\",phase=\"mutating\",response_attached=\"detached\"} 1\n";
        let check = upgrade_settlement_check(Ok(reload));
        assert_eq!(check.status, CheckStatus::Fail, "{}", check.detail);
        assert_detail_mentions(
            &check,
            &[
                "kind=sighup_reload",
                "phase=mutating",
                "fence_reason=none",
                "wait until bgp_runtime_config_settlement_active clears",
            ],
        );

        let fenced = "bgp_runtime_config_settlement_active{fence_reason=\"known_divergence\",kind=\"apply\",phase=\"mutating\",response_attached=\"attached\"} 1\nbgp_runtime_config_settlement_fail_stops_total{fence_reason=\"known_divergence\",kind=\"apply\",phase=\"mutating\",response_attached=\"attached\"} 1\n";
        let check = upgrade_settlement_check(Ok(fenced));
        assert_eq!(check.status, CheckStatus::Fail);
        assert_detail_mentions(&check, &["fence_reason=known_divergence", "exit 70"]);

        for sample in [
            "\t1",
            " 1 1700000000000",
            "{kind=\"apply\"}\t1\t1700000000000",
        ] {
            let text = format!("{SETTLEMENT_ACTIVE_METRIC}{sample}\n");
            let check = upgrade_settlement_check(Ok(&text));
            assert_eq!(check.status, CheckStatus::Fail);
            assert_detail_mentions(&check, &["active runtime-config settlement owner"]);
        }
        let idle = format!("{SETTLEMENT_ACTIVE_METRIC}\t0\t1700000000000\n");
        assert_eq!(upgrade_settlement_check(Ok(&idle)).status, CheckStatus::Ok);

        // A different series sharing the prefix is not the gauge.
        let lookalike = "bgp_runtime_config_settlement_active_total 1\n";
        assert_eq!(
            upgrade_settlement_check(Ok(lookalike)).status,
            CheckStatus::Ok
        );

        let check = upgrade_settlement_check(Err("metrics RPC failed: status: Unavailable"));
        assert_eq!(check.status, CheckStatus::Fail);
        assert_detail_mentions(&check, &["metrics RPC failed", "never a green"]);
    }

    #[test]
    fn pre_upgrade_settlement_check_rejects_malformed_metric_lines() {
        for metrics in [
            "bgp_runtime_config_settlement_active{fence_reason=\"none\",kind=\"apply\",phase=\"mutating\"} garbage\n",
            "bgp_runtime_config_settlement_active garbage\n",
            "bgp_runtime_config_settlement_active{fence_reason=\"none\" 0\n",
            "bgp_runtime_config_settlement_active{fence_reason=\"none\"} 0\n\
             bgp_runtime_config_settlement_active garbage\n",
            "bgp_runtime_config_settlement_active\n",
            "bgp_runtime_config_settlement_active\tgarbage\n",
            "bgp_runtime_config_settlement_active 0 garbage\n",
            "bgp_runtime_config_settlement_active{kind=\"apply\"} 0 garbage\n",
            "bgp_runtime_config_settlement_active 0 1700000000000 extra\n",
            "bgp_runtime_config_settlement_active{kind=\"apply\"}0\n",
            "bgp_runtime_config_settlement_active NaN\n",
        ] {
            let check = upgrade_settlement_check(Ok(metrics));
            assert_eq!(check.status, CheckStatus::Fail, "{metrics:?}: {check:?}");
            assert!(
                check.detail.contains("malformed settlement metric"),
                "{metrics:?}: {check:?}"
            );
        }
    }

    #[test]
    fn rfc8212_posture_resolves_omitted_and_explicit_pairs() {
        let resolve = |text: &str| rfc8212_posture(&toml::from_str(text).unwrap());
        assert_eq!(
            resolve("[global]\nasn = 1\n").unwrap(),
            Rfc8212Posture {
                epoch: 1,
                epoch_source: "omitted",
                policy: false,
                policy_source: "legacy_omission"
            }
        );
        assert_eq!(
            resolve("config_epoch = 2\n[global]\nasn = 1\n").unwrap(),
            Rfc8212Posture {
                epoch: 2,
                epoch_source: "explicit",
                policy: true,
                policy_source: "epoch_2_default"
            }
        );
        assert_eq!(
            resolve("config_epoch = 2\n[global]\nebgp_requires_policy = false\n").unwrap(),
            Rfc8212Posture {
                epoch: 2,
                epoch_source: "explicit",
                policy: false,
                policy_source: "explicit"
            }
        );
        assert_eq!(
            resolve("[global]\nebgp_requires_policy = true\n").unwrap(),
            Rfc8212Posture {
                epoch: 1,
                epoch_source: "omitted",
                policy: true,
                policy_source: "explicit"
            }
        );
        assert!(
            resolve("config_epoch = 3\n")
                .unwrap_err()
                .contains("must be 1 or 2")
        );
        assert!(
            resolve("[global]\nebgp_requires_policy = \"yes\"\n")
                .unwrap_err()
                .contains("must be a boolean")
        );
        assert_eq!(
            resolve("config_epoch = 2\n").unwrap().to_string(),
            "config_epoch = 2 (explicit), ebgp_requires_policy = true (epoch_2_default)"
        );
    }

    #[cfg(unix)]
    #[test]
    fn pre_upgrade_posture_accepts_explicit_pipe() {
        let dir = private_tempdir();
        let candidate = dir.path().join("candidate");
        nix::unistd::mkfifo(
            &candidate,
            nix::sys::stat::Mode::S_IRUSR | nix::sys::stat::Mode::S_IWUSR,
        )
        .unwrap();
        let config = "config_epoch = 2\n[global]\nasn = 65000\n";
        let live = toml::from_str(config).unwrap();
        let path = candidate.clone();
        let writer = std::thread::spawn(move || fs::write(path, config));
        let check = upgrade_posture_check(&candidate, Ok(&live));
        assert_eq!(check.status, CheckStatus::Ok, "{}", check.detail);
        writer.join().unwrap().unwrap();

        #[cfg(target_os = "linux")]
        {
            use std::os::fd::AsRawFd as _;
            let (read, mut write) = std::io::pipe().unwrap();
            std::io::Write::write_all(&mut write, config.as_bytes()).unwrap();
            drop(write);
            let path = format!("/dev/fd/{}", read.as_raw_fd());
            let check = upgrade_posture_check(Path::new(&path), Ok(&live));
            assert_eq!(check.status, CheckStatus::Ok, "{}", check.detail);
        }
    }

    #[test]
    fn pre_upgrade_posture_check_reports_mismatch_without_rewriting() {
        let dir = private_tempdir();
        let candidate = dir.path().join("edge router.toml");
        let strict = format!("rustbgpd --check --strict '{}'", candidate.display());
        let live_legacy =
            "config_epoch = 1\n\n[global]\nasn = 65000\nebgp_requires_policy = false\n";

        // Staged epoch-2 file against a legacy daemon: the restart would
        // activate the secure default, so the check is red and names both
        // the policy route and the offline pin, and the file is untouched.
        let staged = "config_epoch = 2\n\n[global]\nasn = 65000\n";
        fs::write(&candidate, staged).unwrap();
        let check = upgrade_posture_check(&candidate, Ok(&toml::from_str(live_legacy).unwrap()));
        assert_eq!(check.status, CheckStatus::Fail, "{}", check.detail);
        assert_detail_mentions(
            &check,
            &[
                "ebgp_requires_policy = true (epoch_2_default)",
                "ebgp_requires_policy = false (explicit)",
                "changes the RFC 8212 posture",
                &strict,
                &format!(
                    "--migrate-config pin-legacy --offline '{}'",
                    candidate.display()
                ),
                "rewrote nothing",
            ],
        );
        assert_eq!(
            fs::read_to_string(&candidate).unwrap(),
            staged,
            "the check must not rewrite"
        );

        // Legacy omission on disk matches a materialized epoch-1 daemon.
        fs::write(&candidate, "[global]\nasn = 65000\n").unwrap();
        let check = upgrade_posture_check(&candidate, Ok(&toml::from_str(live_legacy).unwrap()));
        assert_eq!(check.status, CheckStatus::Ok, "{}", check.detail);
        assert_detail_mentions(
            &check,
            &[
                "legacy_omission",
                "matches the sample",
                "nothing was rewritten",
            ],
        );

        // An explicit epoch-2 opt-out keeps its stated meaning.
        fs::write(
            &candidate,
            "config_epoch = 2\n\n[global]\nebgp_requires_policy = false\n",
        )
        .unwrap();
        let live_optout =
            "config_epoch = 2\n\n[global]\nasn = 65000\nebgp_requires_policy = false\n";
        assert_eq!(
            upgrade_posture_check(&candidate, Ok(&toml::from_str(live_optout).unwrap())).status,
            CheckStatus::Ok
        );

        // Missing or unreadable evidence is red, never green.
        let check = upgrade_posture_check(&candidate, Err("effective-config RPC failed: denied"));
        assert_eq!(check.status, CheckStatus::Fail);
        assert_detail_mentions(
            &check,
            &["effective-config RPC failed: denied", "never a green"],
        );
        let check = upgrade_posture_check(
            &candidate,
            Err("invalid effective-config TOML; source text omitted"),
        );
        assert_eq!(check.status, CheckStatus::Fail);
        assert_detail_mentions(&check, &["invalid effective-config TOML"]);
        let check = upgrade_posture_check(
            &dir.path().join("absent.toml"),
            Ok(&toml::from_str(live_legacy).unwrap()),
        );
        assert_eq!(check.status, CheckStatus::Fail);
        assert_detail_mentions(
            &check,
            &[
                "cannot read candidate config",
                "--pre-upgrade",
                "never a green",
            ],
        );
        fs::write(&candidate, "config_epoch = 3\n").unwrap();
        let check = upgrade_posture_check(&candidate, Ok(&toml::from_str(live_legacy).unwrap()));
        assert_eq!(check.status, CheckStatus::Fail);
        assert_detail_mentions(&check, &["must be 1 or 2", &strict]);
    }

    #[test]
    fn pre_upgrade_mismatch_restores_every_supported_live_tuple() {
        let dir = private_tempdir();
        let candidate = dir.path().join("config.toml");
        for (epoch, policy) in [(1, false), (1, true), (2, false), (2, true)] {
            fs::write(
                &candidate,
                format!(
                    "config_epoch = {epoch}\n[global]\nebgp_requires_policy = {}\n",
                    !policy
                ),
            )
            .unwrap();
            let live =
                format!("config_epoch = {epoch}\n[global]\nebgp_requires_policy = {policy}\n");
            let check = upgrade_posture_check(&candidate, Ok(&toml::from_str(&live).unwrap()));
            assert_eq!(check.status, CheckStatus::Fail);
            match (epoch, policy) {
                (1, false) => assert!(
                    check
                        .detail
                        .contains("--migrate-config pin-legacy --offline")
                ),
                (2, true) => assert!(
                    check
                        .detail
                        .contains("--migrate-config prepare-secure --offline")
                ),
                _ => {
                    assert!(!check.detail.contains("--migrate-config"));
                    assert!(check.detail.contains(&format!("config_epoch = {epoch}` and `[global] ebgp_requires_policy = {policy}` explicitly")));
                }
            }
            assert!(check.detail.contains("after any rewrite"));
        }
    }

    #[tokio::test]
    async fn pre_upgrade_candidate_errors_redact_source_from_every_report() {
        let (server, dir, candidate) = green_pre_upgrade_lab().await;
        let secret = "dummy-secret-do-not-report";
        let documents = [
            format!("[global]\nmd5_password = \"{secret}\\q\"\n"),
            format!("config_epoch = \"{secret}\"\n"),
            format!("[global]\nebgp_requires_policy = {{ secret = \"{secret}\" }}\n"),
        ];
        for (index, document) in documents.iter().enumerate() {
            fs::write(&candidate, document).unwrap();
            let bundle_path = dir.path().join(format!("redacted-{index}.tar.gz"));
            let (code, manifest) = run_doctor(&server.addr, &bundle_path, Some(&candidate)).await;
            assert_eq!(code, 2);
            let reported = manifest_check(&manifest, "upgrade.posture");
            assert_eq!(reported["status"], "fail");
            let check = Check {
                name: "upgrade.posture".to_string(),
                status: CheckStatus::Fail,
                detail: reported["detail"].as_str().unwrap().to_string(),
            };
            let human = check.human_text();
            assert!(human.contains("FAIL"));
            assert!(!human.contains(secret));
            let json = json_report(&bundle_path, true, &[check], &BTreeMap::new(), None).unwrap();
            assert_eq!(json["ok"], false);
            assert!(!json.to_string().contains(secret));
            for (path, contents) in extract_bundle(&bundle_path) {
                assert!(!contents.contains(secret), "secret leaked into {path}");
            }
            assert_eq!(fs::read_to_string(&candidate).unwrap(), *document);
        }
    }

    #[test]
    fn json_report_adds_pre_upgrade_only_in_that_mode() {
        let bundle = Path::new("/tmp/bundle.tar.gz");
        let checks = vec![Check {
            name: "daemon.reachable".to_string(),
            status: CheckStatus::Ok,
            detail: "ok".to_string(),
        }];
        let sections = BTreeMap::from([("config", "collected".to_string())]);
        let plain = json_report(bundle, false, &checks, &sections, None).unwrap();
        let mut keys: Vec<_> = plain.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            ["bundle", "checks", "ok", "sections"],
            "plain doctor JSON is unchanged"
        );

        let summary = PreUpgradeSummary {
            candidate_config: "/etc/rustbgpd/config.toml".to_string(),
            observation_started_at_unix_seconds: 1600,
            observed_at_unix_seconds: 1700,
            ok: true,
        };
        let report = json_report(bundle, false, &checks, &sections, Some(&summary)).unwrap();
        assert_eq!(
            report["pre_upgrade"]["observation_started_at_unix_seconds"],
            1600
        );
        assert_eq!(report["pre_upgrade"]["observed_at_unix_seconds"], 1700);
        assert_eq!(
            report["pre_upgrade"]["candidate_config"],
            "/etc/rustbgpd/config.toml"
        );
        assert_eq!(report["pre_upgrade"]["ok"], true);
        let text = summary.human_text();
        assert!(text.contains("from unix 1600 through unix 1700"), "{text}");
        assert!(text.contains("not a fence"), "{text}");
        assert!(text.contains("coordinated stop"), "{text}");
        assert!(!text.to_lowercase().contains("safe to upgrade"), "{text}");
        let red = PreUpgradeSummary {
            ok: false,
            ..summary
        }
        .human_text();
        assert!(
            red.contains("FAIL") && red.contains("rerun `rbgp doctor --pre-upgrade"),
            "{red}"
        );
    }

    /// A mock daemon whose ordinary doctor checks are green, so the exit
    /// codes below are decided by the pre-upgrade checks alone. Mirrors the
    /// disabled-peer seeding of the plain green bundle test.
    async fn green_pre_upgrade_lab() -> (
        crate::test_support::MockServerHandle,
        tempfile::TempDir,
        PathBuf,
    ) {
        let server = spawn_mock_server(None).await;
        let dir = private_tempdir();
        *server.state.config_effective_toml.lock().await = Some(format!(
            "config_epoch = 1\n\n[global]\nasn = 65000\nebgp_requires_policy = false\nruntime_state_dir = \"{}\"\n",
            dir.path().display()
        ));
        let mut disabled = neighbor(
            "fe80::1",
            rustbgpd_api::proto::SessionState::Idle as i32,
            0,
            "intentionally disabled",
        );
        disabled.config.as_mut().unwrap().interface = "eth0".to_string();
        *server.state.list_neighbors_response.lock().await = vec![disabled];
        *server.state.session_events.lock().await = vec![rustbgpd_api::proto::BgpEvent {
            timestamp_unix_ms: 1000,
            peer_address: "fe80::1%eth0".to_string(),
            event_type: rustbgpd_api::proto::BgpEventType::PeerDisabled as i32,
            summary: "peer disabled".to_string(),
            ..Default::default()
        }];
        let candidate = dir.path().join("config.toml");
        fs::write(
            &candidate,
            "[global]\nasn = 65000\nrouter_id = \"192.0.2.1\"\n",
        )
        .unwrap();
        (server, dir, candidate)
    }

    #[tokio::test]
    async fn doctor_window_includes_local_panic_inventory() {
        let (server, dir, candidate) = green_pre_upgrade_lab().await;
        let crash = dir.path().join("crash");
        fs::create_dir(&crash).unwrap();
        fs::write(crash.join("panic-123.toml"), "# panic").unwrap();
        let path = dir.path().join("bundle.tar.gz");
        let (code, manifest) = INVENTORY_CLOCK
            .scope(
                std::cell::Cell::new(1000),
                run_doctor(&server.addr, &path, Some(&candidate)),
            )
            .await;
        assert_eq!(code, 2);
        assert_eq!(
            manifest_check(&manifest, "crashes.recent")["status"],
            "fail"
        );
        let window = "samples from unix 1000 through unix 1001";
        let section = &manifest["sections"]["pre_upgrade"];
        assert!(section.as_str().unwrap().contains(window), "{section}");
        for (_, _, detail) in upgrade_checks(&manifest) {
            assert!(detail.contains(window), "{detail}");
        }
    }

    #[tokio::test]
    async fn doctor_dates_only_the_matching_scoped_crash_hold() {
        use rustbgpd_api::peer_types::{SESSION_CRASH_LATCHED, SESSION_CRASHED_AT};
        use rustbgpd_api::proto::{
            BgpEvent, BgpEventType, NeighborAdminState, SessionEvent, bgp_event::Payload,
        };
        let (server, dir, _) = green_pre_upgrade_lab().await;
        *server.state.health_uptime_seconds.lock().await = Some(600);
        let old = i64::try_from(now_unix_seconds() - 300).unwrap() * 1000;
        // The daemon builds its message from the same two parts.
        let reason = format!(
            "{SESSION_CRASHED_AT}1 (panic), 3 times in 10 minutes{SESSION_CRASH_LATCHED} run 'rbgp neighbor fe80::1%eth0 enable' to restart it"
        );
        let reason = reason.as_str();
        let event = |kind: BgpEventType, interface: &str, reason: &str| BgpEvent {
            timestamp_unix_ms: old,
            peer_address: "fe80::1".into(),
            event_type: kind as i32,
            payload: Some(Payload::Session(SessionEvent {
                peer_interface: interface.into(),
                reason: reason.into(),
                ..Default::default()
            })),
            ..Default::default()
        };
        let disabled = BgpEventType::PeerDisabled;
        let latch = event(disabled, "eth0", reason);
        let redacted = reason.replace("panic", "secret-value");
        let mut transition = event(BgpEventType::SessionStateChanged, "eth0", "");
        if let Some(Payload::Session(session)) = &mut transition.payload {
            session.new_state = "idle".into();
        }
        let mut later = event(disabled, "eth0", "peer disabled");
        later.timestamp_unix_ms = i64::try_from(now_unix_seconds()).unwrap() * 1000;
        let path = dir.path().join("bundle.tar.gz");
        for (case, error, events, expected) in [
            (
                "other scope",
                reason,
                vec![event(disabled, "eth1", reason)],
                0,
            ),
            (
                "different crash",
                reason,
                vec![event(
                    disabled,
                    "eth0",
                    &reason.replace("panic", "cancelled"),
                )],
                0,
            ),
            (
                "redacted",
                redacted.as_str(),
                vec![event(disabled, "eth0", &redacted)],
                0,
            ),
            (
                "enabled",
                reason,
                vec![latch.clone(), event(BgpEventType::PeerEnabled, "eth0", "")],
                0,
            ),
            (
                "removed",
                reason,
                vec![latch.clone(), event(BgpEventType::PeerRemoved, "eth0", "")],
                0,
            ),
            (
                "replacement",
                reason,
                vec![latch.clone(), event(BgpEventType::PeerAdded, "eth0", "")],
                0,
            ),
            ("ordinary disable", reason, vec![latch, later], 2),
            ("Idle alone", reason, vec![transition], 0),
        ] {
            {
                let mut rows = server.state.list_neighbors_response.lock().await;
                rows[0].admin_state = NeighborAdminState::SessionCrashLatched as i32;
                error.clone_into(&mut rows[0].last_error);
            }
            *server.state.session_events.lock().await = events;
            let (code, manifest) = run_doctor(&server.addr, &path, None).await;
            let check = manifest_check(&manifest, "peer.fe80::1%eth0.session");
            assert_eq!(code, expected, "{case}: {check}");
            assert_eq!(
                check["status"],
                if expected == 2 { "fail" } else { "warn" },
                "{case}"
            );
            let detail = check["detail"].as_str().unwrap();
            assert_eq!(
                detail.contains("unknown duration"),
                expected == 0,
                "{case}: {detail}"
            );
            if expected == 2 {
                assert!(!detail.contains("in Idle"), "{case}: {detail}");
            }
            if case == "redacted" {
                let files = extract_bundle(&path);
                assert!(!find(&files, "peers/events.json").contains("secret-value"));
                assert!(!detail.contains("secret-value"));
            }
        }
    }

    /// Ring eviction and a later disable leave no usable state transition,
    /// but the loss that the breach caused still dates the hold. A loss from
    /// before the peer ran again belongs to an earlier hold or session.
    #[tokio::test]
    async fn doctor_dates_a_max_prefix_hold_from_its_loss() {
        use rustbgpd_api::proto::{
            BgpEvent, BgpEventType, NeighborAdminState, SessionEvent, bgp_event::Payload,
        };
        let (server, dir, _) = green_pre_upgrade_lab().await;
        *server.state.health_uptime_seconds.lock().await = Some(600);
        let peer = "10.0.0.9";
        let mut row = neighbor(peer, 1, 1, "");
        row.admin_state = NeighborAdminState::MaxPrefixLatched as i32;
        *server.state.list_neighbors_response.lock().await = vec![row];
        *server.state.session_events_evicted.lock().await = 1;
        let event = |kind: BgpEventType, seconds: u64, new_state: &str| BgpEvent {
            timestamp_unix_ms: i64::try_from(seconds).unwrap() * 1000,
            peer_address: peer.into(),
            event_type: kind as i32,
            payload: Some(Payload::Session(SessionEvent {
                new_state: new_state.into(),
                ..Default::default()
            })),
            ..Default::default()
        };
        let now = now_unix_seconds();
        let old_loss = event(BgpEventType::SessionLost, now - 300, "idle");
        let disabled = event(BgpEventType::PeerDisabled, now, "");
        let changed = BgpEventType::SessionStateChanged;
        let path = dir.path().join("bundle.tar.gz");
        for (case, events, status) in [
            ("old hold", vec![old_loss.clone(), disabled.clone()], "fail"),
            (
                "still idle",
                vec![old_loss.clone(), event(changed, now, "idle")],
                "fail",
            ),
            (
                "new hold",
                vec![
                    event(BgpEventType::SessionLost, now, "idle"),
                    disabled.clone(),
                ],
                "warn",
            ),
            ("no loss", vec![disabled], "warn"),
            (
                "enabled",
                vec![old_loss.clone(), event(BgpEventType::PeerEnabled, now, "")],
                "warn",
            ),
            (
                "removed",
                vec![old_loss.clone(), event(BgpEventType::PeerRemoved, now, "")],
                "warn",
            ),
            (
                "added",
                vec![
                    old_loss.clone(),
                    event(BgpEventType::PeerAdded, now, "idle"),
                ],
                "warn",
            ),
            (
                "established",
                vec![
                    old_loss.clone(),
                    event(BgpEventType::SessionEstablished, now, "established"),
                ],
                "warn",
            ),
            (
                "connecting",
                vec![old_loss, event(changed, now, "connect")],
                "warn",
            ),
        ] {
            *server.state.session_events.lock().await = events;
            let (code, manifest) = run_doctor(&server.addr, &path, None).await;
            let check = manifest_check(&manifest, "peer.10.0.0.9.session");
            assert_eq!(check["status"], status, "{case}: {check}");
            assert_eq!(code, if status == "fail" { 2 } else { 0 }, "{case}");
        }
    }

    #[tokio::test]
    async fn doctor_counts_a_loss_after_collection_started() {
        use rustbgpd_api::proto::{BgpEvent, BgpEventType};
        let (server, dir, _) = green_pre_upgrade_lab().await;
        let peer = "10.0.0.9";
        let loss = now_unix_seconds();
        *server.state.list_neighbors_response.lock().await =
            vec![neighbor(peer, 6, FLAP_REPORT_THRESHOLD, "")];
        *server.state.session_events.lock().await = vec![BgpEvent {
            timestamp_unix_ms: i64::try_from(loss).unwrap() * 1000,
            peer_address: peer.into(),
            event_type: BgpEventType::SessionLost as i32,
            ..Default::default()
        }];
        let path = dir.path().join("bundle.tar.gz");
        let code = run_with_deadlines(
            connect(&server.addr, None).await,
            &DoctorOptions {
                output: Some(&path),
                log_file: None,
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
            READ_RPC_TIMEOUT,
            EFFECTIVE_CONFIG_RPC_TIMEOUT,
            HEALTH_RETRY_DELAY,
            loss - 1,
        )
        .await
        .unwrap();
        assert_eq!(code, 2);
        let files = extract_bundle(&path);
        let manifest = serde_json::from_str(find(&files, "manifest.json")).unwrap();
        assert_eq!(
            manifest_check(&manifest, "peer.10.0.0.9.flaps")["status"],
            "fail"
        );
    }

    #[tokio::test]
    async fn doctor_does_not_date_a_fresh_outage_to_the_epoch() {
        use rustbgpd_api::proto::{BgpEvent, BgpEventType, SessionEvent, bgp_event::Payload};
        let (server, dir, _) = green_pre_upgrade_lab().await;
        let peer = "10.0.0.9";
        *server.state.list_neighbors_response.lock().await = vec![neighbor(peer, 2, 0, "")];
        *server.state.session_events.lock().await = vec![BgpEvent {
            timestamp_unix_ms: 8_000,
            peer_address: peer.into(),
            event_type: BgpEventType::SessionStateChanged as i32,
            payload: Some(Payload::Session(SessionEvent {
                new_state: "connect".into(),
                ..Default::default()
            })),
            ..Default::default()
        }];
        let path = dir.path().join("bundle.tar.gz");
        let (code, manifest) = run_doctor(&server.addr, &path, None).await;
        let session = manifest_check(&manifest, "peer.10.0.0.9.session");
        assert_eq!(session["status"], "warn", "{session}");
        assert!(
            session["detail"]
                .as_str()
                .unwrap()
                .contains("unknown duration")
        );
        assert_eq!(code, 0);
    }

    #[tokio::test]
    async fn doctor_does_not_age_sessions_across_a_backward_clock_step() {
        use rustbgpd_api::proto::{BgpEvent, BgpEventType, SessionEvent, bgp_event::Payload};
        let (server, dir, _) = green_pre_upgrade_lab().await;
        *server.state.health_uptime_seconds.lock().await = Some(7200);
        let now = i64::try_from(now_unix_seconds()).unwrap() * 1000;
        let peer = "10.0.0.9";
        let disabled = "10.0.0.8";
        *server.state.list_neighbors_response.lock().await = vec![
            neighbor(peer, 1, FLAP_REPORT_THRESHOLD, ""),
            neighbor(disabled, 1, 0, ""),
        ];
        let event = |address: &str, kind: BgpEventType, time, state: &str| BgpEvent {
            timestamp_unix_ms: time,
            peer_address: address.into(),
            event_type: kind as i32,
            payload: Some(Payload::Session(SessionEvent {
                new_state: state.into(),
                session_role: "primary".into(),
                ..Default::default()
            })),
            ..Default::default()
        };
        // All peers share the manager's clock. These events straddle a
        // backward step, not an hour-long outage.
        *server.state.session_events.lock().await = vec![
            event(disabled, BgpEventType::PeerDisabled, now, ""),
            event(peer, BgpEventType::SessionLost, now - 3_600_000, "idle"),
        ];
        let path = dir.path().join("bundle.tar.gz");
        let (code, manifest) = run_doctor(&server.addr, &path, None).await;
        let session = manifest_check(&manifest, "peer.10.0.0.9.session");
        assert_eq!(session["status"], "warn", "{session}");
        let detail = session["detail"].as_str().unwrap();
        assert!(detail.contains("unknown duration"), "{detail}");
        let flaps = manifest_check(&manifest, "peer.10.0.0.9.flaps");
        assert!(flaps["detail"].as_str().unwrap().contains("clock"));
        assert_eq!(
            manifest_check(&manifest, "peer.10.0.0.8.session")["status"],
            "ok"
        );
        assert_eq!(code, 0);
    }

    #[tokio::test]
    async fn doctor_does_not_date_connect_from_an_old_loss() {
        use rustbgpd_api::proto::{BgpEvent, BgpEventType, SessionEvent, bgp_event::Payload};
        let (server, dir, _) = green_pre_upgrade_lab().await;
        let peer = "10.0.0.9";
        *server.state.list_neighbors_response.lock().await = vec![neighbor(peer, 2, 0, "")];
        for (state, evicted) in [("idle", 0), ("idle", 1), ("connect", 1)] {
            *server.state.session_events_evicted.lock().await = evicted;
            *server.state.session_events.lock().await = vec![BgpEvent {
                timestamp_unix_ms: 1000,
                peer_address: peer.into(),
                event_type: BgpEventType::SessionLost as i32,
                payload: Some(Payload::Session(SessionEvent {
                    new_state: state.into(),
                    session_role: "primary".into(),
                    ..Default::default()
                })),
                ..Default::default()
            }];
            let (_, manifest) =
                run_doctor(&server.addr, &dir.path().join("bundle.tar.gz"), None).await;
            let check = manifest_check(&manifest, "peer.10.0.0.9.session");
            assert_eq!(check["status"], "warn", "{check}");
            assert!(
                check["detail"]
                    .as_str()
                    .unwrap()
                    .contains("unknown duration")
            );
        }
    }

    #[tokio::test]
    async fn malformed_effective_document_keeps_bundle_but_cannot_pass_pre_upgrade() {
        let (server, dir, candidate) = green_pre_upgrade_lab().await;
        let malformed = "invalid = = TOML";
        *server.state.config_effective_toml.lock().await = Some(malformed.to_string());
        let bundle_path = dir.path().join("malformed.tar.gz");
        let (code, manifest) = run_doctor(&server.addr, &bundle_path, Some(&candidate)).await;
        assert_eq!(code, 2);
        let check = manifest_check(&manifest, "deploy.config_parse");
        assert_eq!(check["status"], "fail");
        assert!(!check["detail"].as_str().unwrap().contains(malformed));
        assert_eq!(
            manifest_check(&manifest, "upgrade.posture")["status"],
            "fail"
        );
        assert_eq!(
            manifest["sections"]["probes"],
            "skipped: invalid config document"
        );
        assert_eq!(
            find(&extract_bundle(&bundle_path), "config/effective.toml"),
            malformed
        );
    }

    #[tokio::test]
    async fn pre_upgrade_explicit_listener_passes_and_failed_bind_stays_red() {
        let (server, dir, candidate) = green_pre_upgrade_lab().await;
        let bind_ip = doctor_listener_test_ip();
        let listener = tokio::net::TcpListener::bind((bind_ip, 0)).await.unwrap();
        let address = listener.local_addr().unwrap();
        // Reserve a distinct non-listening socket before either doctor run.
        // Releasing and reacquiring the live port races other tests and TCP state.
        let unbound = tokio::net::TcpSocket::new_v4().unwrap();
        unbound.bind(std::net::SocketAddr::new(bind_ip, 0)).unwrap();
        let dead = unbound.local_addr().unwrap();
        server
            .state
            .config_effective_toml
            .lock()
            .await
            .as_mut()
            .unwrap()
            .push_str(&format!(
                "listen_port = {}\nlisten_addresses = ['{bind_ip}']\n",
                address.port()
            ));
        let (code, manifest) = run_doctor(
            &server.addr,
            &dir.path().join("healthy.tar.gz"),
            Some(&candidate),
        )
        .await;
        assert_eq!(code, 0, "{manifest}");
        let check = manifest_check(&manifest, "bgp.listener");
        assert_eq!(check["status"], "ok", "{check}");
        assert!(
            check["detail"]
                .as_str()
                .unwrap()
                .contains(&address.to_string())
        );
        assert!(!check["detail"].as_str().unwrap().contains("127.0.0.1:"));
        {
            let mut effective = server.state.config_effective_toml.lock().await;
            let text = effective.as_mut().unwrap();
            *text = text.replace(
                &format!("listen_port = {}\n", address.port()),
                &format!("listen_port = {}\n", dead.port()),
            );
        }
        let (code, manifest) = run_doctor(
            &server.addr,
            &dir.path().join("failed.tar.gz"),
            Some(&candidate),
        )
        .await;
        assert_eq!(code, 2, "{manifest}");
        assert_eq!(manifest_check(&manifest, "bgp.listener")["status"], "fail");
        assert!(
            upgrade_checks(&manifest)
                .iter()
                .all(|(_, status, _)| status == "ok")
        );
    }

    async fn run_doctor(
        addr: &str,
        bundle_path: &Path,
        pre_upgrade: Option<&Path>,
    ) -> (i32, serde_json::Value) {
        let code = run(
            connect(addr, None).await,
            &DoctorOptions {
                output: Some(bundle_path),
                log_file: None,
                daemon_address: addr,
                token_file_configured: false,
                json: true,
                pre_upgrade,
            },
        )
        .await
        .unwrap();
        let files = extract_bundle(bundle_path);
        let manifest = serde_json::from_str(find(&files, "manifest.json")).unwrap();
        (code, manifest)
    }

    fn upgrade_checks(manifest: &serde_json::Value) -> Vec<(String, String, String)> {
        manifest["checks"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|check| check["name"].as_str().unwrap().starts_with("upgrade."))
            .map(|check| {
                (
                    check["name"].as_str().unwrap().to_string(),
                    check["status"].as_str().unwrap().to_string(),
                    check["detail"].as_str().unwrap().to_string(),
                )
            })
            .collect()
    }

    fn assert_upgrade_check(
        manifest: &serde_json::Value,
        name: &str,
        status: &str,
        fragments: &[&str],
    ) {
        let check = manifest_check(manifest, name);
        assert_eq!(check["status"], status, "{name}: {}", check["detail"]);
        let detail = check["detail"].as_str().unwrap();
        for fragment in fragments {
            assert!(
                detail.contains(fragment),
                "{name} detail lacks {fragment:?}: {detail}"
            );
        }
        assert!(
            !detail.to_lowercase().contains("safe to upgrade")
                && !detail.to_lowercase().contains("quiescen"),
            "{name} must never claim quiescence: {detail}"
        );
    }

    #[tokio::test]
    async fn pre_upgrade_pending_confirmation_exits_red_with_confirm_abort_guidance() {
        use rustbgpd_api::proto::ConfigTransactionConfirmationStatus as S;
        let (server, dir, candidate) = green_pre_upgrade_lab().await;
        *server.state.config_status_confirmation.lock().await = Some(mock_confirmation(
            S::Pending,
            "deploy-20260907-1",
            now_unix_seconds() + 600,
            "Confirmed config transaction is awaiting confirmation.",
        ));
        let before = fs::read(&candidate).unwrap();
        let bundle_path = dir.path().join("bundle.tar.gz");

        let (code, manifest) = run_doctor(&server.addr, &bundle_path, Some(&candidate)).await;

        assert_eq!(
            code, 2,
            "a pending confirmation is a red pre-upgrade verdict"
        );
        assert_upgrade_check(
            &manifest,
            "upgrade.transaction",
            "fail",
            &[
                "deploy-20260907-1 is pending until unix",
                "rbgp config confirm deploy-20260907-1",
                "rbgp config abort deploy-20260907-1",
                "before the coordinated stop",
            ],
        );
        assert_upgrade_check(
            &manifest,
            "upgrade.settlement",
            "ok",
            &["samples from unix"],
        );
        assert_upgrade_check(
            &manifest,
            "upgrade.posture",
            "ok",
            &["legacy_omission", "matches"],
        );
        // Nothing was resolved on the operator's behalf.
        assert_eq!(server.state.config_confirm_calls.load(Ordering::SeqCst), 0);
        assert_eq!(server.state.config_abort_calls.load(Ordering::SeqCst), 0);
        assert_eq!(fs::read(&candidate).unwrap(), before, "no file rewrite");
        assert!(
            manifest["sections"]["pre_upgrade"]
                .as_str()
                .unwrap()
                .contains("separate samples, not a fence")
        );
    }

    #[tokio::test]
    async fn pre_upgrade_unavailable_evidence_is_red() {
        let (server, dir, candidate) = green_pre_upgrade_lab().await;
        *server.state.config_status_error.lock().await =
            Some((Code::Unimplemented, "unknown method".to_string()));
        server
            .state
            .metrics_failures_remaining
            .store(1, Ordering::SeqCst);
        *server.state.config_effective_error.lock().await = Some((
            Code::Unavailable,
            "effective config export busy".to_string(),
        ));
        let bundle_path = dir.path().join("bundle.tar.gz");

        let (code, manifest) = run_doctor(&server.addr, &bundle_path, Some(&candidate)).await;

        assert_eq!(code, 2);
        assert_upgrade_check(
            &manifest,
            "upgrade.transaction",
            "fail",
            &[
                "does not implement GetConfigTransactionStatus",
                "never a green",
            ],
        );
        assert_upgrade_check(
            &manifest,
            "upgrade.settlement",
            "fail",
            &["metrics RPC failed", "never a green"],
        );
        assert_upgrade_check(
            &manifest,
            "upgrade.posture",
            "fail",
            &[
                "effective-config RPC failed",
                "effective config export busy",
                "never a green",
            ],
        );
        assert!(
            upgrade_checks(&manifest)
                .iter()
                .all(|(_, status, _)| status == "fail"),
            "missing evidence never yields a green upgrade check"
        );
    }

    #[tokio::test]
    async fn pre_upgrade_permission_denied_is_red() {
        let (server, dir, candidate) = green_pre_upgrade_lab().await;
        *server.state.config_status_error.lock().await = Some((
            Code::PermissionDenied,
            "principal reader lacks sensitive_read".to_string(),
        ));
        *server.state.config_effective_error.lock().await = Some((
            Code::PermissionDenied,
            "principal reader lacks sensitive_read".to_string(),
        ));
        let bundle_path = dir.path().join("bundle.tar.gz");

        let (code, manifest) = run_doctor(&server.addr, &bundle_path, Some(&candidate)).await;

        assert_eq!(code, 2);
        assert_upgrade_check(
            &manifest,
            "upgrade.transaction",
            "fail",
            &[
                "denied GetConfigTransactionStatus (sensitive_read)",
                "principal reader lacks sensitive_read",
                "rerun with a principal permitted",
            ],
        );
        assert_upgrade_check(
            &manifest,
            "upgrade.posture",
            "fail",
            &[
                "does not have permission",
                "principal reader lacks sensitive_read",
                "never a green",
            ],
        );
    }

    #[tokio::test]
    async fn pre_upgrade_rejected_credentials_are_red() {
        let server = spawn_mock_server(Some("expected-token")).await;
        let dir = private_tempdir();
        let candidate = dir.path().join("config.toml");
        fs::write(&candidate, "[global]\nasn = 65000\n").unwrap();
        let bundle_path = dir.path().join("bundle.tar.gz");

        // No token: every RPC is Unauthenticated, so every upgrade check is red.
        let (code, manifest) = run_doctor(&server.addr, &bundle_path, Some(&candidate)).await;

        assert_eq!(code, 2);
        let checks = upgrade_checks(&manifest);
        assert_eq!(checks.len(), 3, "{checks:?}");
        assert!(
            checks.iter().all(|(_, status, _)| status == "fail"),
            "{checks:?}"
        );
        assert_upgrade_check(
            &manifest,
            "upgrade.transaction",
            "fail",
            &["rejected this connection's credentials", "never a green"],
        );
    }

    #[tokio::test]
    async fn pre_upgrade_refused_connection_is_red() {
        let dir = private_tempdir();
        let candidate = dir.path().join("config.toml");
        fs::write(&candidate, "[global]\nasn = 65000\n").unwrap();
        let bundle_path = dir.path().join("bundle.tar.gz");
        let addr = format!("unix://{}", dir.path().join("nobody-home.sock").display());

        let (code, manifest) = run_doctor(&addr, &bundle_path, Some(&candidate)).await;

        assert_eq!(code, 2);
        for name in [
            "upgrade.transaction",
            "upgrade.settlement",
            "upgrade.posture",
        ] {
            assert_upgrade_check(
                &manifest,
                name,
                "fail",
                &["daemon unreachable", "never a green"],
            );
        }
        assert!(manifest["sections"]["pre_upgrade"].is_string());
    }

    #[tokio::test]
    async fn pre_upgrade_observation_is_stale_once_a_transaction_starts() {
        use rustbgpd_api::proto::ConfigTransactionConfirmationStatus as S;
        let (server, dir, candidate) = green_pre_upgrade_lab().await;
        let first = dir.path().join("first.tar.gz");
        let second = dir.path().join("second.tar.gz");

        // A green collection cannot establish an atomic point-in-time result.
        let (code, manifest) = run_doctor(&server.addr, &first, Some(&candidate)).await;
        let section = manifest["sections"]["pre_upgrade"].as_str().unwrap();
        assert!(
            section.contains("from unix") && section.contains("through unix"),
            "{section}"
        );
        for (_, _, detail) in upgrade_checks(&manifest) {
            assert!(
                !detail.contains("as of unix") && !detail.contains("one instant"),
                "{detail}"
            );
        }
        assert_eq!(code, 0, "{:?}", manifest["checks"]);
        assert_upgrade_check(
            &manifest,
            "upgrade.transaction",
            "ok",
            &["no pending confirmed config transaction", "not a fence"],
        );
        assert_upgrade_check(&manifest, "upgrade.settlement", "ok", &["not a fence"]);
        assert_upgrade_check(&manifest, "upgrade.posture", "ok", &["matches the sample"]);

        // ...grants nothing: a transaction that starts afterwards makes the
        // same command red, so the earlier observation is stale.
        *server.state.config_status_confirmation.lock().await = Some(mock_confirmation(
            S::Pending,
            "late-window",
            now_unix_seconds() + 600,
            "Confirmed config transaction is awaiting confirmation.",
        ));
        let (code, manifest) = run_doctor(&server.addr, &second, Some(&candidate)).await;
        assert_eq!(
            code, 2,
            "a transaction starting after the observation invalidates it"
        );
        assert_upgrade_check(
            &manifest,
            "upgrade.transaction",
            "fail",
            &[
                "late-window is pending",
                "rbgp config confirm late-window",
                "rbgp config abort late-window",
            ],
        );
        assert_eq!(server.state.config_status_calls.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn plain_doctor_distinguishes_deadlines_from_completed_work() {
        use ConfigTransactionConfirmationStatus as S;
        let check =
            |s, deadline| transaction_check(&status_response(s, "change", deadline, ""), 5000);
        for (status, deadline, fragment) in [
            (S::Pending, 0, "still applying"),
            (S::Pending, 5001, "until unix 5001"),
            (S::Pending, 5000, "check rollback progress"),
            (S::AutoReverted, 1400, "automatically rolled back"),
            (S::AutoRevertFailed, 100, "rollback failed"),
            (S::AbortFailed, 100, "rollback failed"),
            (S::None, 0, "ambiguous"),
        ] {
            let row = check(status, deadline).unwrap();
            assert_detail_mentions(&row, &[fragment, "rbgp config status"]);
            assert_eq!(row.status, CheckStatus::Warn);
        }
        for status in [S::Confirmed, S::Aborted] {
            assert!(check(status, 4999).is_none());
        }
        assert!(check(S::AutoReverted, 1399).is_none());
        assert!(check(S::AutoReverted, 5001).is_none());
        assert!(transaction_check(&status_response(S::None, "", 0, ""), 5000).is_none());
    }

    #[test]
    fn future_policy_load_is_clock_evidence_not_a_measurement_of_skew() {
        assert!(clock_check(0, 10).is_none());
        assert!(clock_check(310, 10).is_none());
        let row = clock_check(86_410, 10).unwrap();
        assert_eq!(row.status, CheckStatus::Warn);
        assert_detail_mentions(&row, &["86410", "CLI clock", "date -u"]);
    }

    #[test]
    fn cache_near_expiry_joins_the_same_cache_at_the_alert_boundary() {
        let check = |age, address| {
            rpki_cache_record_checks(
                &["[2001:db8::1]:3323".into()],
                Some(&format!(
                    "bgp_rpki_cache_end_of_data_age_seconds{{cache=\"[2001:db8::1]:3323\"}} {age}\n\
                 bgp_rpki_cache_effective_expire_seconds{{cache=\"{address}\"}} 120"
                )),
            )
        };
        assert!(check(90, "[2001:db8::1]:3323").is_empty());
        assert!(check(91, "[2001:db8::2]:3323").is_empty());
        let rows = check(91, "[2001:db8::1]:3323");
        assert_eq!(rows[0].status, CheckStatus::Warn);
        assert_detail_mentions(
            &rows[0],
            &["[2001:db8::1]", "91s", "120s", "rbgp rpki caches"],
        );
    }

    #[test]
    fn reflector_roles_distinguish_a_mesh_and_dormant_clients() {
        let mesh = toml::Value::Table(toml::Table::new());
        let cluster = "[global]\ncluster_id = '192.0.2.1'";
        let rr = toml::from_str(cluster).unwrap();
        let dynamic = toml::from_str(&format!("{cluster}\n[peer_groups.edges]\nroute_reflector_client = true\n[[dynamic_neighbors]]\npeer_group = 'edges'")).unwrap();
        let peer = |addr: &str, client| crate::proto::NeighborState {
            config: Some(crate::proto::NeighborConfig {
                address: addr.into(),
                remote_asn: 64512,
                ..Default::default()
            }),
            route_reflector_client: client,
            ..Default::default()
        };
        let mut peers = vec![peer("192.0.2.2", false), peer("192.0.2.3", false)];
        let check = |doc: &toml::Value, rows: &[crate::proto::NeighborState]| {
            reflector_check(Some(doc), rows, Some(64512))
        };
        assert!(check(&mesh, &peers).is_none());
        assert_eq!(check(&dynamic, &peers).unwrap().status, CheckStatus::Ok);
        let row = check(&rr, &peers).unwrap();
        assert_eq!(row.status, CheckStatus::Warn);
        assert_detail_mentions(
            &row,
            &["no clients", "192.0.2.2", "192.0.2.3", "rbgp -j neighbor"],
        );
        let mut retained = peer("192.0.2.4", true);
        retained.retention_only = Some(true);
        peers.push(retained);
        assert!(check(&mesh, &peers).is_none());
        peers[2].retention_only = None;
        assert_eq!(check(&rr, &peers).unwrap().status, CheckStatus::Ok);
        peers[0].route_reflector_client = true;
        assert!(check(&rr, &peers).is_none());

        let mut non_clients: Vec<_> = (1..=11)
            .map(|n| peer(&format!("192.0.2.{n}"), false))
            .collect();
        non_clients[0].retention_only = Some(true);
        let row = check(&rr, &non_clients).unwrap();
        assert_detail_mentions(&row, &["10 iBGP non-clients", "192.0.2.11"]);
    }

    #[tokio::test]
    async fn plain_doctor_reports_a_pending_confirmation_without_failing() {
        use rustbgpd_api::proto::ConfigTransactionConfirmationStatus as S;
        let (server, dir, _candidate) = green_pre_upgrade_lab().await;
        *server.state.config_status_confirmation.lock().await = Some(mock_confirmation(
            S::Pending,
            "deploy-20260907-1",
            now_unix_seconds() + 600,
            "Confirmed config transaction is awaiting confirmation.",
        ));
        let bundle_path = dir.path().join("bundle.tar.gz");

        let (code, manifest) = run_doctor(&server.addr, &bundle_path, None).await;

        assert_eq!(
            code, 0,
            "a healthy pending-confirm window is not a plain doctor failure"
        );
        assert!(
            upgrade_checks(&manifest).is_empty(),
            "no upgrade checks outside the mode"
        );
        assert!(manifest["sections"].get("pre_upgrade").is_none());
        let check = manifest_check(&manifest, "config.transaction");
        assert_eq!(check["status"], "warn");
        assert!(
            check["detail"]
                .as_str()
                .unwrap()
                .contains("deploy-20260907-1")
        );
        assert!(
            check["detail"]
                .as_str()
                .unwrap()
                .contains("rbgp config status")
        );
    }

    #[test]
    fn evpn_inbound_prefix_bound_unit_matrix() {
        let evpn_peer = |remote_asn: u32,
                         rr_client: bool,
                         configured: &[&str],
                         negotiated: Option<&[&str]>,
                         bounds: &[(&str, &str)]| {
            crate::proto::NeighborState {
                config: Some(crate::proto::NeighborConfig {
                    remote_asn,
                    families: configured.iter().map(ToString::to_string).collect(),
                    ..Default::default()
                }),
                route_reflector_client: rr_client,
                reconnect_in_seconds: Some(0),
                state: if negotiated.is_some() {
                    crate::proto::SessionState::Established as i32
                } else {
                    crate::proto::SessionState::Active as i32
                },
                negotiated_session: negotiated.map(|families| {
                    crate::proto::NegotiatedSessionState {
                        families: families.iter().map(ToString::to_string).collect(),
                        ..Default::default()
                    }
                }),
                inbound_prefix_limits: bounds
                    .iter()
                    .map(|(family, stage)| crate::proto::InboundPrefixLimitState {
                        family: (*family).to_string(),
                        stage: (*stage).to_string(),
                        limit: 500,
                        ..Default::default()
                    })
                    .collect(),
                ..Default::default()
            }
        };

        // 1. eBGP non-client with EVPN -> excluded (covered by `inbound_prefix_bound`).
        let ebgp = evpn_peer(65002, false, &["l2vpn_evpn"], Some(&["l2vpn_evpn"]), &[]);
        assert!(evpn_inbound_prefix_bound_check("10.0.0.2", &ebgp, Some(65001), None).is_none());

        // 2. iBGP negotiating EVPN without limit -> warns.
        let ibgp_neg = evpn_peer(65001, false, &["l2vpn_evpn"], Some(&["l2vpn_evpn"]), &[]);
        let check =
            evpn_inbound_prefix_bound_check("10.0.0.3", &ibgp_neg, Some(65001), None).unwrap();
        assert_eq!(check.name, "peer.10.0.0.3.evpn_prefix_bound");
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(check.detail.contains("iBGP"), "{}", check.detail);
        assert!(
            check.detail.contains("negotiates l2vpn_evpn"),
            "{}",
            check.detail
        );
        assert!(
            check.detail.contains("max_prefixes_l2vpn_evpn"),
            "{}",
            check.detail
        );

        // 2b. `remote_asn = "internal"` configuring EVPN while Active -> warns.
        let mut internal_cfg = evpn_peer(0, false, &["l2vpn_evpn"], None, &[]);
        internal_cfg.config.as_mut().unwrap().remote_asn_mode =
            crate::proto::RemoteAsnMode::Internal as i32;
        let check = evpn_inbound_prefix_bound_check("10.0.0.4", &internal_cfg, None, None).unwrap();
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check.detail.contains("configures l2vpn_evpn"),
            "{}",
            check.detail
        );

        // 3. Route-reflector client (even when local_asn is unknown) -> warns.
        let rr_client = evpn_peer(65001, true, &["l2vpn_evpn"], Some(&["l2vpn_evpn"]), &[]);
        let check = evpn_inbound_prefix_bound_check("10.0.0.5", &rr_client, None, None).unwrap();
        assert_eq!(check.status, CheckStatus::Warn);
        assert!(
            check.detail.contains("route-reflector client"),
            "{}",
            check.detail
        );

        // 4. EVPN off -> no warning.
        let evpn_off = evpn_peer(65001, true, &["ipv4_unicast"], Some(&["ipv4_unicast"]), &[]);
        assert!(
            evpn_inbound_prefix_bound_check("10.0.0.6", &evpn_off, Some(65001), None).is_none()
        );

        // 5. Direct EVPN limit (`l2vpn_evpn` scope) -> protected, no warning.
        let direct_limit = evpn_peer(
            65001,
            true,
            &["l2vpn_evpn"],
            Some(&["l2vpn_evpn"]),
            &[("l2vpn_evpn", "accepted")],
        );
        assert!(
            evpn_inbound_prefix_bound_check("10.0.0.7", &direct_limit, Some(65001), None).is_none()
        );

        // 6. Aggregate limit only (`config.max_prefixes` or `"aggregate"` scope) -> protected.
        let mut agg_cfg = ibgp_neg.clone();
        agg_cfg.config.as_mut().unwrap().max_prefixes = Some(10_000);
        assert!(evpn_inbound_prefix_bound_check("10.0.0.8", &agg_cfg, Some(65001), None).is_none());
        let agg_scope = evpn_peer(
            65001,
            true,
            &["l2vpn_evpn"],
            Some(&["l2vpn_evpn"]),
            &[("aggregate", "accepted")],
        );
        assert!(
            evpn_inbound_prefix_bound_check("10.0.0.9", &agg_scope, Some(65001), None).is_none()
        );

        // Unrelated family limit only (`ipv4_unicast`) does not protect EVPN.
        let v4_only = evpn_peer(
            65001,
            false,
            &["ipv4_unicast", "l2vpn_evpn"],
            Some(&["ipv4_unicast", "l2vpn_evpn"]),
            &[("ipv4_unicast", "accepted")],
        );
        assert!(
            evpn_inbound_prefix_bound_check("10.0.0.10", &v4_only, Some(65001), None).is_some()
        );

        // Stale snapshot is excluded.
        let mut stale = ibgp_neg.clone();
        stale.stale = true;
        assert!(evpn_inbound_prefix_bound_check("10.0.0.11", &stale, Some(65001), None).is_none());

        // Administratively disabled peers (operator-disabled or config admin_down) are skipped.
        for admin_state in [
            crate::proto::NeighborAdminState::OperatorDisabled as i32,
            crate::proto::NeighborAdminState::ConfigAdminDown as i32,
        ] {
            let mut disabled = ibgp_neg.clone();
            disabled.admin_state = admin_state;
            assert!(
                evpn_inbound_prefix_bound_check("10.0.0.12", &disabled, Some(65001), None)
                    .is_none(),
                "admin_state {admin_state} must be skipped"
            );
        }

        // Latched-down peers are not administratively disabled and still warn.
        let mut crashed = ibgp_neg.clone();
        crashed.admin_state = crate::proto::NeighborAdminState::SessionCrashLatched as i32;
        assert!(
            evpn_inbound_prefix_bound_check("10.0.0.13", &crashed, Some(65001), None).is_some()
        );

        // Advice text checks across max_prefix_action modes.
        for action in ["", "shutdown", "restart"] {
            let mut peer = ibgp_neg.clone();
            peer.max_prefix_action = action.to_string();
            let check =
                evpn_inbound_prefix_bound_check("10.0.0.14", &peer, Some(65001), None).unwrap();
            assert!(
                check.detail.contains("tears down the session"),
                "action={action:?}: {}",
                check.detail
            );
            assert!(
                check.detail.contains("current EVPN route count"),
                "action={action:?}: {}",
                check.detail
            );
            assert!(
                check.detail.contains("not \"block\""),
                "action={action:?}: {}",
                check.detail
            );
        }

        let mut block_peer = ibgp_neg.clone();
        block_peer.max_prefix_action = "block".to_string();
        let block_check =
            evpn_inbound_prefix_bound_check("10.0.0.15", &block_peer, Some(65001), None).unwrap();
        assert!(
            block_check.detail.contains("max_prefixes_l2vpn_evpn"),
            "{}",
            block_check.detail
        );
        assert!(
            block_check.detail.contains("current EVPN route count"),
            "{}",
            block_check.detail
        );
        assert!(
            !block_check
                .detail
                .contains("configure max_prefixes_l2vpn_evpn or")
                && block_check
                    .detail
                    .contains("aggregate max_prefixes is rejected in block mode"),
            "{}",
            block_check.detail
        );

        let mut warn_peer = ibgp_neg;
        warn_peer.max_prefix_action = "warning".to_string();
        let warn_check =
            evpn_inbound_prefix_bound_check("10.0.0.16", &warn_peer, Some(65001), None).unwrap();
        assert!(
            warn_check.detail.contains("without capping routes"),
            "{}",
            warn_check.detail
        );
        assert!(
            warn_check.detail.contains("tears down the session"),
            "{}",
            warn_check.detail
        );
    }

    #[test]
    fn evpn_inbound_prefix_bound_unbound_interface_only_checks_effective_config_and_group() {
        let doc: toml::Value = toml::from_str(
            "[peer_groups.evpn-bounded]\nmax_prefixes_l2vpn_evpn = 5000\n\
             [peer_groups.evpn-zero]\nmax_prefixes_l2vpn_evpn = 0\n\
             [peer_groups.evpn-unbounded]\n\
             [[neighbors]]\ninterface = \"eth0\"\nremote_asn = 65001\nfamilies = [\"l2vpn_evpn\"]\npeer_group = \"evpn-bounded\"\n\
             [[neighbors]]\ninterface = \"eth1\"\nremote_asn = 65001\nfamilies = [\"l2vpn_evpn\"]\npeer_group = \"evpn-unbounded\"\n\
             [[neighbors]]\ninterface = \"eth2\"\nremote_asn = 65001\nfamilies = [\"l2vpn_evpn\"]\nmax_prefixes_l2vpn_evpn = 1000\n\
             [[neighbors]]\ninterface = \"eth3\"\nremote_asn = 65001\nfamilies = [\"l2vpn_evpn\"]\nmax_prefixes_l2vpn_evpn = 0\n\
             [[neighbors]]\ninterface = \"eth4\"\nremote_asn = 65001\nfamilies = [\"l2vpn_evpn\"]\npeer_group = \"evpn-zero\"\n\
             [[neighbors]]\ninterface = \"eth5\"\nremote_asn = 65001\nfamilies = [\"l2vpn_evpn\"]\nmax_prefixes = 0\n",
        )
        .unwrap();
        let unbound = |iface: &str, group: &str| crate::proto::NeighborState {
            reconnect_in_seconds: Some(0),
            config: Some(crate::proto::NeighborConfig {
                interface: iface.to_string(),
                remote_asn: 65001,
                peer_group: group.to_string(),
                families: vec!["l2vpn_evpn".to_string()],
                ..Default::default()
            }),
            discovery_state: crate::proto::NeighborDiscoveryState::AwaitingDiscovery as i32,
            state: crate::proto::SessionState::Idle as i32,
            ..Default::default()
        };

        // Group-inherited limit on unbound interface-only peer -> no warning.
        assert!(
            evpn_inbound_prefix_bound_check(
                "eth0",
                &unbound("eth0", "evpn-bounded"),
                Some(65001),
                Some(&doc),
            )
            .is_none()
        );
        // Direct limit on unbound interface-only peer -> no warning.
        assert!(
            evpn_inbound_prefix_bound_check("eth2", &unbound("eth2", ""), Some(65001), Some(&doc))
                .is_none()
        );
        // Zero-valued direct/inherited EVPN or aggregate limit is still finite -> no warning.
        assert!(
            evpn_inbound_prefix_bound_check("eth3", &unbound("eth3", ""), Some(65001), Some(&doc))
                .is_none()
        );
        assert!(
            evpn_inbound_prefix_bound_check(
                "eth4",
                &unbound("eth4", "evpn-zero"),
                Some(65001),
                Some(&doc),
            )
            .is_none()
        );
        assert!(
            evpn_inbound_prefix_bound_check("eth5", &unbound("eth5", ""), Some(65001), Some(&doc))
                .is_none()
        );
        // Unbounded group on unbound interface-only peer -> warns.
        let check = evpn_inbound_prefix_bound_check(
            "eth1",
            &unbound("eth1", "evpn-unbounded"),
            Some(65001),
            Some(&doc),
        )
        .unwrap();
        assert_eq!(check.name, "peer.eth1.evpn_prefix_bound");
        assert_eq!(check.status, CheckStatus::Warn);
        // Missing effective config on unbound interface-only peer -> skips rather than false-warn.
        assert!(
            evpn_inbound_prefix_bound_check(
                "eth1",
                &unbound("eth1", "evpn-unbounded"),
                Some(65001),
                None,
            )
            .is_none()
        );
    }

    #[tokio::test]
    async fn doctor_warns_on_unbounded_ibgp_and_rr_client_evpn_peers_end_to_end() {
        let server = spawn_mock_server(None).await;
        let state_dir = private_tempdir();
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65001\nruntime_state_dir = \"{}\"\n\
             [peer_groups.evpn-limited]\nmax_prefixes_l2vpn_evpn = 5000\n\
             [[neighbors]]\naddress = \"192.0.2.10\"\nremote_asn = 65001\nfamilies = [\"l2vpn_evpn\"]\n\
             [[neighbors]]\naddress = \"192.0.2.11\"\nremote_asn = 65001\nroute_reflector_client = true\nfamilies = [\"l2vpn_evpn\"]\n\
             [[neighbors]]\naddress = \"192.0.2.12\"\nremote_asn = 65001\npeer_group = \"evpn-limited\"\nfamilies = [\"l2vpn_evpn\"]\n\
             [[neighbors]]\naddress = \"192.0.2.13\"\nremote_asn = 65001\nmax_prefixes = 2000\nfamilies = [\"l2vpn_evpn\"]\n\
             [[neighbors]]\naddress = \"192.0.2.14\"\nremote_asn = 65002\nfamilies = [\"l2vpn_evpn\"]\n\
             [[neighbors]]\naddress = \"192.0.2.15\"\nremote_asn = 65001\nfamilies = [\"ipv4_unicast\"]\n",
            state_dir.path().display()
        ));

        let make_peer = |addr: &str, asn: u32, rr: bool, fams: &[&str]| {
            let mut p = neighbor(
                addr,
                rustbgpd_api::proto::SessionState::Established as i32,
                0,
                "",
            );
            p.update_group = "group:1".to_string();
            p.route_reflector_client = rr;
            let cfg = p.config.as_mut().unwrap();
            cfg.remote_asn = asn;
            cfg.families = fams.iter().map(ToString::to_string).collect();
            p.negotiated_session = Some(rustbgpd_api::proto::NegotiatedSessionState {
                families: fams.iter().map(ToString::to_string).collect(),
                ..Default::default()
            });
            p
        };

        // 192.0.2.10: unbounded iBGP EVPN -> warn
        let p_ibgp = make_peer("192.0.2.10", 65001, false, &["l2vpn_evpn"]);
        // 192.0.2.11: unbounded RR-client EVPN -> warn
        let p_rr = make_peer("192.0.2.11", 65001, true, &["l2vpn_evpn"]);
        // 192.0.2.12: iBGP EVPN with peer-group inherited max_prefixes_l2vpn_evpn -> ok
        let mut p_group = make_peer("192.0.2.12", 65001, false, &["l2vpn_evpn"]);
        p_group.config.as_mut().unwrap().peer_group = "evpn-limited".to_string();
        p_group.inbound_prefix_limits = vec![rustbgpd_api::proto::InboundPrefixLimitState {
            family: "l2vpn_evpn".to_string(),
            stage: "accepted".to_string(),
            limit: 5000,
            ..Default::default()
        }];
        // 192.0.2.13: iBGP EVPN with aggregate max_prefixes only -> ok
        let mut p_agg = make_peer("192.0.2.13", 65001, false, &["l2vpn_evpn"]);
        p_agg.config.as_mut().unwrap().max_prefixes = Some(2000);
        // 192.0.2.14: eBGP EVPN -> not warned by evpn_prefix_bound (covered by inbound_prefix_bound)
        let p_ebgp = make_peer("192.0.2.14", 65002, false, &["l2vpn_evpn"]);
        // 192.0.2.15: iBGP without EVPN -> ok
        let p_no_evpn = make_peer("192.0.2.15", 65001, false, &["ipv4_unicast"]);
        // 192.0.2.16: administratively disabled iBGP EVPN -> skipped
        let mut p_disabled = make_peer("192.0.2.16", 65001, false, &["l2vpn_evpn"]);
        p_disabled.admin_state = rustbgpd_api::proto::NeighborAdminState::ConfigAdminDown as i32;

        *server.state.list_neighbors_response.lock().await =
            vec![p_ibgp, p_rr, p_group, p_agg, p_ebgp, p_no_evpn, p_disabled];

        let output_dir = private_tempdir();
        let (code, manifest) =
            run_doctor(&server.addr, &output_dir.path().join("bundle.tar.gz"), None).await;

        assert_eq!(code, 0, "EVPN prefix-bound warnings are advisory");
        for identity in ["192.0.2.10", "192.0.2.11"] {
            let check = manifest_check(&manifest, &format!("peer.{identity}.evpn_prefix_bound"));
            assert_eq!(check["status"], "warn");
            assert!(check["detail"].as_str().unwrap().contains(identity));
        }
        assert_eq!(
            manifest["checks"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|check| check["name"]
                    .as_str()
                    .unwrap()
                    .ends_with(".evpn_prefix_bound"))
                .count(),
            2
        );
    }

    #[tokio::test]
    async fn doctor_short_log_tail_reports_partial_window() {
        let server = spawn_mock_server(None).await;
        let dir = private_tempdir();
        let log_file = dir.path().join("daemon.log");
        let half = "x".repeat((LOG_TAIL_MAX_BYTES as usize / 2) + 10);
        fs::write(&log_file, format!("{half}\n{half}\n")).unwrap();
        let bundle_path = dir.path().join("bundle.tar.gz");
        let (_, manifest) = run_doctor_with_log(&server, &log_file, &bundle_path).await;
        let logs = manifest["sections"]["logs"].as_str().unwrap();
        assert!(logs.contains("needs more than 4 MiB"), "{logs}");
        assert!(logs.contains("collected ("), "{logs}");
    }

    async fn run_doctor_with_log(
        server: &crate::test_support::MockServerHandle,
        log_file: &Path,
        bundle_path: &Path,
    ) -> (i32, serde_json::Value) {
        let code = run(
            connect(&server.addr, None).await,
            &DoctorOptions {
                output: Some(bundle_path),
                log_file: Some(log_file),
                daemon_address: &server.addr,
                token_file_configured: false,
                json: true,
                pre_upgrade: None,
            },
        )
        .await
        .unwrap();
        let files = extract_bundle(bundle_path);
        let manifest = serde_json::from_str(find(&files, "manifest.json")).unwrap();
        (code, manifest)
    }

    #[tokio::test]
    async fn doctor_reports_partial_bfd_and_partial_rib_together() {
        let server = spawn_mock_server(None).await;
        let state_dir = private_tempdir();
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n",
            state_dir.path().display()
        ));
        *server.state.bfd_error.lock().await = Some((Code::Unavailable, "bfd unavailable".into()));
        server.state.list_neighbors_pages.lock().await.push_back(
            rustbgpd_api::proto::ListNeighborsResponse {
                neighbors: vec![neighbor(
                    "192.0.2.2",
                    rustbgpd_api::proto::SessionState::Idle as i32,
                    0,
                    "",
                )],
                rib_status: rustbgpd_api::proto::NeighborRibStatus::Timeout as i32,
                ..Default::default()
            },
        );
        let dir = private_tempdir();
        let (code, manifest) =
            run_doctor(&server.addr, &dir.path().join("bundle.tar.gz"), None).await;
        assert_eq!(code, 2);
        assert_eq!(
            manifest["sections"]["peers"],
            "partial: BFD RPC failed; RIB summary timeout; retention-only neighbors may be missing"
        );
    }

    #[tokio::test]
    async fn doctor_rejects_repeated_neighbor_page_token_and_pages_dynamic_ranges() {
        let server = spawn_mock_server(None).await;
        let state_dir = private_tempdir();
        *server.state.config_effective_toml.lock().await = Some(format!(
            "[global]\nasn = 65000\nruntime_state_dir = \"{}\"\n",
            state_dir.path().display()
        ));
        for _ in 0..2 {
            server.state.list_neighbors_pages.lock().await.push_back(
                rustbgpd_api::proto::ListNeighborsResponse {
                    neighbors: Vec::new(),
                    next_page_token: "repeated-token".to_string(),
                    rib_status: rustbgpd_api::proto::NeighborRibStatus::Available as i32,
                    ..Default::default()
                },
            );
        }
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
        *server.state.list_dynamic_neighbors_page_size.lock().await = Some(1);

        let dir = private_tempdir();
        let bundle_path = dir.path().join("bundle.tar.gz");
        let (_, manifest) = run_doctor(&server.addr, &bundle_path, None).await;
        let neighbors = manifest_check(&manifest, "collect.neighbors");
        assert_eq!(neighbors["status"], "fail");
        assert!(
            neighbors["detail"]
                .as_str()
                .unwrap()
                .contains("daemon repeated a ListNeighbors page cursor"),
            "{neighbors}"
        );
        assert_eq!(
            server.state.list_neighbors_calls.load(Ordering::SeqCst),
            2,
            "repeated page token must stop the walk"
        );
        let files = extract_bundle(&bundle_path);
        let dynamic: serde_json::Value =
            serde_json::from_str(find(&files, "peers/dynamic-neighbors.json")).unwrap();
        assert_eq!(dynamic.as_array().unwrap().len(), 2);
        assert_eq!(
            server
                .state
                .list_dynamic_neighbors_calls
                .load(Ordering::SeqCst),
            2
        );
    }
}
