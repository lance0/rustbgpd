//! `rbgp config import` — a deliberately bounded structural importer
//! for BIRD 2/3, FRR (vtysh running-config style), and `GoBGP` TOML
//! configurations.
//!
//! The importer translates a bounded structural subset: local AS, router-id,
//! neighbors (address, local address, remote AS, description), peer groups,
//! route reflector clients and cluster ID, address families (FRR also VPN, labeled-unicast
//! and EVPN), hold timers, graceful-restart settings and FRR timers,
//! max-prefix limits and actions, administrative-down state, and BIRD
//! route-server client and interpret-communities switches. It never guesses at
//! policy: BIRD filters, FRR
//! route-maps/prefix-lists, and `GoBGP` policy-definitions are listed —
//! with source line numbers — in the import report for hand-translation
//! to `.rpol`. Secrets are never imported: MD5/auth *presence* is
//! flagged (report warning + commented placeholder in the emitted
//! config), the secret itself never leaves the source file.
//!
//! Exit-code ladder (mirrors the `rs-config-render` distinct-exit-code
//! convention):
//!
//! | code | meaning                                                    |
//! |------|------------------------------------------------------------|
//! | 0    | clean full structural translation (no warnings or skips)   |
//! | 1    | error: unreadable source, unrecognized format, parse error |
//! | 2    | translated with warnings/skips (config written; review it) |
//! | 3    | refused: no translatable BGP structure in the source       |
//!
//! A line that behaves differently in rustbgpd is a skip or a warning, so it
//! makes the exit code 2. A line that asks for what rustbgpd always does is
//! neither. The report also compares source defaults with rustbgpd. Those notes
//! apply even to a clean structural translation and do not change its exit code.

pub mod bird;
pub mod frr;
pub mod gobgp;

use std::fmt::Write as _;
use std::io::Write as IoWrite;
use std::net::IpAddr;

use serde::Serialize;

/// Guidance attached to every skipped policy stanza.
pub const RPOL_GUIDANCE: &str = "hand-translate to .rpol; see docs/reference/rpol-language.md";
/// Guidance for structural stanzas outside the bounded subset.
pub const GENERIC_GUIDANCE: &str = "outside the structural subset; carry over by hand if needed";

const DYNAMIC_GUIDANCE: &str = "declare [[dynamic_neighbors]] by hand. Copy any fixed peer-group \
    AS to remote_asn on the range; the imported group does not store it and 0 is a wildcard";
const RS_GUIDANCE: &str = "review route_server_client on eBGP neighbors by hand; the importer \
    does not enable transparent route serving. GoBGP relays control communities between clients; \
    set rs_control_communities = false for transparent relay";
const RPKI_GUIDANCE: &str = "configure the RPKI cache by hand in [rpki] [[rpki.cache_servers]] \
    (address accepts numeric IP:port or hostname:port), and translate the policies that match \
    validation state; a cache alone rejects and prefers no route";
const VRF_GUIDANCE: &str = "rustbgpd can run BGP neighbors in a Linux VRF (alpha, IPv4 and IPv6 \
    unicast). Add [[vrfs]] with name, device and table_id (`ip -d link show type vrf` shows both), \
    set vrf on each [[neighbors]] entry, and add a [[fib_tables]] entry with vrf to install the \
    routes. Routes do not leave the VRF. First read \"BGP neighbors in a VRF\" in \
    docs/reference/configuration.md";
const HELPER_GUIDANCE: &str = "rustbgpd has no helper-only mode; leave graceful_restart on to keep \
    a restarting peer's routes (it then lists GR families itself), or set it to false to do neither";
const RETAIN_GUIDANCE: &str = "to retain pre-policy unicast routes, review retain_pre_policy and \
    received-prefix limits by hand (extra memory for operational state)";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum SourceFormat {
    Bird,
    Frr,
    Gobgp,
}

impl SourceFormat {
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            SourceFormat::Bird => "BIRD 2/3",
            SourceFormat::Frr => "FRR",
            SourceFormat::Gobgp => "GoBGP",
        }
    }
}

/// One source stanza the importer refused to translate.
#[derive(Debug, Clone, Serialize)]
pub struct Skip {
    /// 1-based source line, when the format preserves one.
    pub line: Option<usize>,
    /// The stanza (or its header line) as it appears in the source.
    pub stanza: String,
    /// What to do instead.
    pub guidance: String,
}

/// Intermediate parse result shared by the three format frontends.
#[derive(Debug, Default)]
pub struct Model {
    pub local_asn: Option<u32>,
    pub multipath_relax: bool,
    /// Canonical `address/length`, without duplicates.
    pub networks: Vec<String>,
    /// Networks with attributes of their own.
    pub attributed_networks: Vec<Network>,
    pub bfd_profiles: Vec<BfdProfile>,
    pub bmp_collectors: Vec<BmpCollector>,
    pub rpki_caches: Vec<RpkiCache>,
    pub router_id: Option<String>,
    pub cluster_id: Option<String>,
    /// FRR's instance-wide graceful restart mode and timers. The timers have no
    /// per-neighbor form there.
    pub frr_gr_mode: Option<bool>,
    pub gr_restart_time: Option<u16>,
    pub gr_stale_routes_time: Option<u64>,
    pub groups: Vec<Group>,
    pub neighbors: Vec<Neighbor>,
    pub skips: Vec<Skip>,
    pub warnings: Vec<String>,
    /// The source has a route-server client or role.
    pub route_server: bool,
}

/// Normalize an IPv4 dotted-quad or 32-bit decimal cluster ID into IPv4 form.
fn normalize_cluster_id(raw: &str) -> String {
    raw.parse::<u32>().map_or_else(
        |_| raw.to_owned(),
        |id| std::net::Ipv4Addr::from(id).to_string(),
    )
}

/// BIRD and `GoBGP` set the cluster ID per client, by default the router ID.
/// rustbgpd has one for the daemon.
fn resolve_cluster_id(model: &mut Model, clients: &[(String, Option<String>)]) {
    model.cluster_id = clients.iter().find_map(|(_, id)| id.clone());
    let Some(kept) = &model.cluster_id else {
        return;
    };
    let others = clients
        .iter()
        .filter(|(_, id)| id.as_ref().or(model.router_id.as_ref()) != Some(kept))
        .map(|(peer, id)| format!("{peer} {}", id.as_deref().unwrap_or("the router ID")))
        .collect::<Vec<_>>();
    if !others.is_empty() {
        model.warnings.push(format!(
            "rustbgpd has one cluster ID for all clients; set to {kept}, but the source uses \
             another for: {}. Choose the value of [global] cluster_id",
            others.join(", ")
        ));
    }
}

/// Action taken when a peer's max-prefix limit is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MaxPrefixAction {
    Shutdown,
    Block,
    Warning,
}

impl MaxPrefixAction {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shutdown => "shutdown",
            Self::Block => "block",
            Self::Warning => "warning",
        }
    }
}

/// Deferred per-family limit diagnostic, rendered only after inheritance and
/// conflict resolution so advice matches the emitted `max_prefix_action`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LimitNote {
    /// BIRD `action restart` — no fixed delay to translate.
    BirdRestart { line: usize, limit: u32 },
    /// BIRD unrecognized trailing tokens on `import limit`.
    BirdUnknownTail { line: usize, tail: String },
    /// FRR extra trailing options on `maximum-prefix`.
    FrrExtraOptions { line: usize, dropped: String },
}

/// Per-family max-prefix limit and its requested action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FamilyLimit {
    pub limit: u32,
    /// 1-based source line of the limiting statement (0 when unknown).
    pub line: usize,
    /// `Some(action)` when the source sets or defaults an explicit action (all
    /// BIRD `import limit` statements, FRR `warning-only`, `GoBGP`).
    /// `None` when the source sets a count whose action inherits from the same
    /// family on its peer group (FRR `maximum-prefix <N>` without
    /// `warning-only`), defaulting to `Shutdown` if no group sets one.
    pub action: Option<MaxPrefixAction>,
    pub note: Option<LimitNote>,
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum FamilySource {
    #[default]
    Unspecified,
    Supported,
    UnsupportedOnly,
}

/// A static peer can require a specific AS or accept any non-local AS.
/// Neither an unresolved AS nor numeric zero means external.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RemoteAsn {
    Number(u32),
    External,
}

impl std::fmt::Display for RemoteAsn {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Number(asn) => write!(f, "{asn}"),
            Self::External => f.write_str("\"external\""),
        }
    }
}

const SOURCE_GUIDANCE: &str = "set local_address by hand to one usable IP in the peer's address \
    family; it also restricts the inbound destination";

/// An untranslated override must not silently fall back to a group's address.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum LocalAddress {
    #[default]
    Inherit,
    Bind(IpAddr),
    Skipped,
}

impl LocalAddress {
    fn set(&mut self, literal: Option<&str>) -> bool {
        // Match the daemon's local_address restrictions, not next-hop rules.
        if let Some(ip) = literal.and_then(|s| s.parse::<IpAddr>().ok())
            && (*self == Self::Inherit || *self == Self::Bind(ip))
            && !ip.is_unspecified()
            && !ip.is_multicast()
            && !matches!(ip, IpAddr::V4(v4) if v4.is_broadcast())
            && !matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some() || v6.is_unicast_link_local())
        {
            *self = Self::Bind(ip);
            true
        } else {
            *self = Self::Skipped;
            false
        }
    }
}

/// Session settings that translate one to one. `None`: not in the source.
#[derive(Clone, Copy, Debug, Default)]
pub struct Options {
    pub allow_own_as: Option<u8>,
    pub as_override: Option<bool>,
    pub remote_port: Option<u16>,
    pub passive: Option<bool>,
    pub connect_retry_time: Option<u16>,
    /// Accepted distance in hops; also turns `ttl_security` on.
    pub ttl_security_hops: Option<u8>,
}

impl Options {
    fn inherit(&mut self, parent: Self) {
        self.allow_own_as = self.allow_own_as.or(parent.allow_own_as);
        self.as_override = self.as_override.or(parent.as_override);
        self.remote_port = self.remote_port.or(parent.remote_port);
        self.passive = self.passive.or(parent.passive);
        self.connect_retry_time = self.connect_retry_time.or(parent.connect_retry_time);
        self.ttl_security_hops = self.ttl_security_hops.or(parent.ttl_security_hops);
    }

    fn write(self, out: &mut String) {
        if let Some(times) = self.allow_own_as {
            let _ = writeln!(out, "allow_own_as = {times}");
        }
        if let Some(on) = self.as_override {
            let _ = writeln!(out, "as_override = {on}");
        }
        if let Some(port) = self.remote_port {
            let _ = writeln!(out, "remote_port = {port}");
        }
        if let Some(on) = self.passive {
            let _ = writeln!(out, "passive = {on}");
        }
        if let Some(secs) = self.connect_retry_time {
            let _ = writeln!(out, "connect_retry_time = {secs}");
        }
        if let Some(hops) = self.ttl_security_hops {
            let _ = writeln!(out, "ttl_security = true\nttl_security_hops = {hops}");
        }
    }

    /// Takes over a fixed retry interval, which rustbgpd uses as the first
    /// wait. False if the value is not a number of seconds.
    fn set_connect_retry_time(&mut self, secs: Option<u32>, warnings: &mut Vec<String>) -> bool {
        let Some(secs) = secs.filter(|&secs| secs != 0) else {
            return false;
        };
        self.connect_retry_time = Some(u16::try_from(secs).unwrap_or(300).min(300));
        let warning = "connect_retry_time: rustbgpd doubles this wait after repeated failures, \
                       up to 300 seconds; the source retries at a fixed interval";
        if !warnings.iter().any(|w| w == warning) {
            warnings.push(warning.to_string());
        }
        true
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Network {
    pub prefix: String,
    pub communities: Vec<String>,
    pub local_pref: Option<u32>,
    pub med: Option<u32>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BfdProfile {
    pub name: String,
    pub min_tx_interval: u32,
    pub min_rx_interval: u32,
    pub multiplier: u8,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BfdAttachment {
    pub profile: String,
    /// Emitted as `enabled = false`.
    pub shutdown: bool,
    pub multihop: bool,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BmpCollector {
    pub address: String,
    pub monitor: Vec<&'static str>,
    pub reconnect_interval: u64,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RpkiCache {
    pub address: String,
    pub refresh_interval: Option<u64>,
    pub retry_interval: Option<u64>,
    pub expire_interval: Option<u64>,
}

/// Format an RPKI cache endpoint, or `None` if `rustbgpd --check` refuses the
/// host. The daemon's rule is `validate_dns_hostname` in `src/rpki_address.rs`;
/// `rpki_host_names_match_rustbgpd_check` compares the two.
pub(crate) fn host_port(host: &str, port: u16) -> Option<String> {
    let host = host.trim().trim_matches('"');
    if let Ok(ip) = host.parse::<IpAddr>() {
        return Some(std::net::SocketAddr::new(ip, port).to_string());
    }
    let name = host.strip_suffix('.').unwrap_or(host);
    let valid = name.len() <= 253
        && !name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
        && name.split('.').all(|label| {
            (1..=63).contains(&label.len())
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    valid.then(|| format!("{host}:{port}"))
}

#[derive(Debug, Default)]
pub struct Group {
    pub name: String,
    /// Optional parent template (`template bgp child from base` in BIRD).
    pub parent_group: Option<String>,
    pub bird_communities: bird::Communities,
    /// Group-level remote AS (FRR peer-groups, `GoBGP` peer-groups).
    /// rustbgpd has no group-level `remote_asn`, so this is resolved
    /// down onto member neighbors at emit time.
    pub remote_asn: Option<RemoteAsn>,
    pub local_asn: Option<u32>,
    pub local_asn_mode: Option<String>,
    pub options: Options,
    pub local_address: LocalAddress,
    pub route_reflector_client: Option<bool>,
    pub cluster_id: Option<String>,
    pub graceful_restart: Option<bool>,
    pub hold_time: Option<u16>,
    pub keepalive: Option<u32>,
    pub families: Vec<String>,
    pub family_source: FamilySource,
    /// The source active family list cannot be inherited safely; emit none and
    /// write each member's exact list instead.
    pub omit_families: bool,
    /// A member cannot inherit the address. Emit it only on compatible members.
    pub omit_local_address: bool,
    pub ipv4_limit: Option<FamilyLimit>,
    pub ipv6_limit: Option<FamilyLimit>,
    pub max_prefix_action: Option<MaxPrefixAction>,
    /// Source configures MD5/auth on the group. Never carries the secret.
    pub auth_present: bool,
    /// Source keeps the group's sessions administratively down.
    pub admin_down: Option<bool>,
    /// Shutdown message configured with the administrative down.
    pub admin_down_reason: Option<String>,
}

#[derive(Debug, Default)]
pub struct Neighbor {
    pub address: String,
    /// 1-based source line the neighbor was declared on (0 = unknown).
    pub source_line: usize,
    pub remote_asn: Option<RemoteAsn>,
    pub local_asn: Option<u32>,
    pub local_asn_mode: Option<String>,
    pub options: Options,
    pub local_address: LocalAddress,
    pub route_reflector_client: Option<bool>,
    pub cluster_id: Option<String>,
    pub graceful_restart: Option<bool>,
    pub description: Option<String>,
    pub peer_group: Option<String>,
    pub bird_communities: bird::Communities,
    pub hold_time: Option<u16>,
    pub keepalive: Option<u32>,
    pub max_prefixes_ipv4_unlimited: bool,
    pub max_prefixes_ipv6_unlimited: bool,
    pub families: Vec<String>,
    pub family_source: FamilySource,
    /// Source protocol name used by BIRD diagnostics.
    pub source_name: Option<String>,
    pub ipv4_limit: Option<FamilyLimit>,
    pub ipv6_limit: Option<FamilyLimit>,
    pub max_prefix_action: Option<MaxPrefixAction>,
    /// Source configures MD5/auth for this session. Never carries the secret.
    pub auth_present: bool,
    /// Source keeps this session administratively down (BIRD `disabled`,
    /// FRR `neighbor X shutdown`, `GoBGP` `admin-down`).
    pub admin_down: Option<bool>,
    /// Shutdown message configured with the administrative down.
    pub admin_down_reason: Option<String>,
    /// Effective attachment, with any peer group's settings already applied.
    pub bfd: Option<BfdAttachment>,
}

#[derive(Debug)]
pub enum ImportError {
    /// Source unreadable. Exit 1.
    Read(String),
    /// Source format could not be determined. Exit 1.
    Format(String),
    /// Source is not parseable as the (detected or forced) format. Exit 1.
    Parse(String),
    /// No translatable BGP structure (no local AS / no neighbors). Exit 3.
    Empty(Vec<String>),
}

impl ImportError {
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        match self {
            ImportError::Read(_) | ImportError::Format(_) | ImportError::Parse(_) => 1,
            ImportError::Empty(_) => 3,
        }
    }
}

impl std::fmt::Display for ImportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ImportError::Read(msg) => write!(f, "cannot read source: {msg}"),
            ImportError::Format(msg) => write!(f, "cannot determine source format: {msg}"),
            ImportError::Parse(msg) => write!(f, "source parse error: {msg}"),
            ImportError::Empty(items) => {
                writeln!(f, "import refused — no translatable BGP structure:")?;
                for item in items {
                    writeln!(f, "  - {item}")?;
                }
                write!(f, "nothing written")
            }
        }
    }
}

impl std::error::Error for ImportError {}

/// The import report — the honesty half of the product. Serialized as
/// JSON under `--json`, rendered as text otherwise.
#[derive(Debug, Serialize)]
pub struct Report {
    pub source_format: &'static str,
    pub source_path: String,
    pub local_asn: u32,
    pub router_id: String,
    /// True when the source carried no router-id and a documentation
    /// placeholder (192.0.2.1) was emitted instead.
    pub router_id_placeholder: bool,
    pub neighbor_count: usize,
    pub peer_group_count: usize,
    /// The emitted `[global]` sets `ebgp_requires_policy = true`. Reported
    /// because it changes runtime behavior: it is not a knob the source
    /// config asked for, and a daemon that carries no routes until policy
    /// exists must not be a surprise after an import.
    pub ebgp_requires_policy: bool,
    /// Source defaults to compare even on a clean structural translation.
    pub defaults: Vec<&'static str>,
    /// Guide for the role found in the source.
    pub guide: &'static str,
    pub warnings: Vec<String>,
    pub skipped: Vec<Skip>,
    pub exit_code: i32,
}

impl Report {
    #[must_use]
    pub fn exit_code(&self) -> i32 {
        if self.skipped.is_empty() && self.warnings.is_empty() {
            0
        } else {
            2
        }
    }

    #[must_use]
    pub fn render_text(&self) -> String {
        let mut out = String::new();
        let _ = writeln!(
            out,
            "import report — {} source {}",
            self.source_format, self.source_path
        );
        let _ = writeln!(
            out,
            "translated: local AS {}, router-id {}{}, {} neighbor(s), {} peer group(s)",
            self.local_asn,
            self.router_id,
            if self.router_id_placeholder {
                " (PLACEHOLDER — source had none; set before deploying)"
            } else {
                ""
            },
            self.neighbor_count,
            self.peer_group_count,
        );
        if self.ebgp_requires_policy {
            out.push_str(
                "\nfail-closed: the importer sets ebgp_requires_policy = true even if\n\
                 the source config did not ask for it. Configure policy in each eBGP\n\
                 direction to pass routes (RFC 8212). Removing the setting permits all\n\
                 routes by default and requires a restart.\n",
            );
        }
        if !self.warnings.is_empty() {
            let _ = writeln!(out, "\nwarnings:");
            for warning in &self.warnings {
                let _ = writeln!(out, "  - {warning}");
            }
        }
        if !self.skipped.is_empty() {
            let _ = writeln!(
                out,
                "\nnot translated (policy is never guessed; hand-translate, then re-run \
                 `rustbgpd --check`):"
            );
            for skip in &self.skipped {
                match skip.line {
                    Some(line) => {
                        let _ = writeln!(out, "  line {line}: {} — {}", skip.stanza, skip.guidance);
                    }
                    None => {
                        let _ = writeln!(out, "  {} — {}", skip.stanza, skip.guidance);
                    }
                }
            }
        }
        let _ = writeln!(
            out,
            "\nDefaults to check before cutover (guide: {}):",
            self.guide
        );
        for note in &self.defaults {
            let _ = writeln!(out, "  - {note}");
        }
        let _ = writeln!(
            out,
            "\nresult: {} (exit {})",
            match self.exit_code() {
                0 => "clean full structural translation",
                _ => "translated with warnings/skips; review required",
            },
            self.exit_code()
        );
        out
    }
}

#[derive(Debug)]
pub struct Imported {
    pub config_toml: String,
    pub report: Report,
}

/// Detect the source format from content (extension is only a hint —
/// FRR and BIRD both conventionally use `.conf`).
///
/// # Errors
///
/// Returns [`ImportError::Format`] if neither the lowercase `.toml` suffix
/// nor the supported configuration markers identify a format.
#[expect(
    clippy::case_sensitive_file_extension_comparisons,
    reason = "preserve the lowercase .toml hint; broadening it changes detection precedence over content"
)]
pub fn detect_format(path: &str, contents: &str) -> Result<SourceFormat, ImportError> {
    if path.ends_with(".toml") || contents.contains("[global.config]") {
        return Ok(SourceFormat::Gobgp);
    }
    if contents
        .lines()
        .any(|l| l.trim().starts_with("router bgp "))
    {
        return Ok(SourceFormat::Frr);
    }
    if contents.contains("protocol bgp") || contents.contains("template bgp") {
        return Ok(SourceFormat::Bird);
    }
    Err(ImportError::Format(format!(
        "{path} does not look like BIRD 2/3 (`protocol bgp`), FRR (`router bgp`), or GoBGP \
         TOML (`[global.config]`); pass --format to force one. OpenBGPD has no importer; use \
         the manual mapping in docs/cookbook/route-server-migration.md"
    )))
}

// FRR's top-level AAA and SNMP directives keep their secret after `key` or
// `community`, not after the words handled for every config format.
fn starts_frr_credential_directive(line: &str) -> bool {
    let line = line.trim_start();
    ["tacacs-server", "radius-server", "snmp-server"]
        .iter()
        .any(|prefix| {
            line.as_bytes()
                .get(..prefix.len())
                .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
                && line.get(prefix.len()..).is_none_or(|tail| {
                    tail.chars()
                        .next()
                        .is_none_or(|c| !c.is_alphanumeric() && !matches!(c, '_' | '-'))
                })
        })
}

// Include punctuation boundaries for quoted values and backtick-wrapped diagnostics.
// Keep identifiers such as md5_password and auth-password intact.
fn redact_secret_line(line: &mut String) {
    let frr_credential = starts_frr_credential_directive(line);
    let boundary = |c: char| !c.is_alphanumeric() && !matches!(c, '_' | '-');
    let mut start = 0;
    for part in line.split_inclusive(boundary) {
        let word = part.trim_end_matches(boundary);
        let secret_word = ["password", "secret", "key-string"]
            .iter()
            .any(|key| word.eq_ignore_ascii_case(key))
            || (frr_credential
                && (word.eq_ignore_ascii_case("key") || word.eq_ignore_ascii_case("community")));
        if secret_word {
            line.truncate(start + word.len());
            line.push_str(" <redacted>");
            return;
        }
        start += part.len();
    }
}

/// Parse and translate one source. `source_path` is used only for
/// labels in the emitted header and report.
///
/// # Errors
///
/// Returns [`ImportError::Parse`] for invalid TOML, or [`ImportError::Empty`]
/// when the source has no local AS or no translatable neighbors.
pub fn import_source(
    format: SourceFormat,
    source_path: &str,
    contents: &str,
) -> Result<Imported, ImportError> {
    let model = match format {
        SourceFormat::Bird => bird::parse(contents),
        SourceFormat::Frr => frr::parse(contents),
        SourceFormat::Gobgp => gobgp::parse(contents)?,
    };
    // Both renderers consume the same report. Refusals also carry frontend warnings.
    let mut result = finish(format, source_path, model);
    let warnings = match &mut result {
        Ok(Imported { report, .. }) => {
            redact_secret_line(&mut report.router_id);
            for skip in &mut report.skipped {
                redact_secret_line(&mut skip.stanza);
                redact_secret_line(&mut skip.guidance);
            }
            &mut report.warnings
        }
        Err(ImportError::Empty(items)) => items,
        Err(_) => return result,
    };
    for warning in warnings {
        redact_secret_line(warning);
    }
    result
}

/// Refresh, retry and expire interval of a cache. rustbgpd's defaults are those of FRR and BIRD.
fn rpki_cache(
    warnings: &mut Vec<String>,
    address: String,
    refresh_name: &str,
    [mut refresh, retry, mut expire]: [Option<u64>; 3],
) -> RpkiCache {
    let (period, limit) = (refresh.unwrap_or(3600), expire.unwrap_or(7200));
    if period > limit {
        let warning = format!(
            "RPKI {refresh_name} {period} is longer than the expire interval {limit}, which \
             rustbgpd refuses; emitted neither. Set refresh_interval and expire_interval by hand"
        );
        if !warnings.contains(&warning) {
            warnings.push(warning);
        }
        (refresh, expire) = (None, None);
    }
    RpkiCache {
        address,
        refresh_interval: refresh,
        retry_interval: retry,
        expire_interval: expire,
    }
}

fn refusal(reason: String, model: Model) -> ImportError {
    let mut items = vec![reason];
    items.extend(model.warnings);
    // A skipped BGP instance or neighbor can be the reason there is no
    // output. Keep the guidance, not arbitrary source text or policy bodies.
    for skip in model.skips {
        if skip.guidance == GENERIC_GUIDANCE || skip.guidance == RPOL_GUIDANCE {
            continue;
        }
        items.push(match skip.line {
            Some(line) => format!("line {line}: {}", skip.guidance),
            None => skip.guidance,
        });
    }
    ImportError::Empty(items)
}

#[expect(
    clippy::too_many_lines,
    reason = "ordered validation keeps neighbor inheritance, refusal, and report emission together"
)]
fn finish(
    format: SourceFormat,
    source_path: &str,
    mut model: Model,
) -> Result<Imported, ImportError> {
    let Some(local_asn) = model.local_asn else {
        let expected = match format {
            SourceFormat::Bird => "`local as N` with a decimal AS number",
            SourceFormat::Frr => "`router bgp N` with a decimal AS number, not ASDOT",
            SourceFormat::Gobgp => "an integer `as` in top-level `[global.config]`",
        };
        return Err(refusal(
            format!(
                "no local AS found in the {} source; expected {expected}",
                format.name()
            ),
            model,
        ));
    };
    if local_asn == 0 {
        model.warnings.push(
            "local AS 0 is reserved; emitted verbatim — `rustbgpd --check` rejects this \
             config until a non-zero ASN is configured"
                .to_owned(),
        );
    }

    normalize_mapped_neighbor_addresses(&mut model.neighbors, &mut model.warnings);

    // Resolve chained templates (`template bgp child from base`) first so
    // groups carry their full inherited families, limits, and attributes
    // before neighbors inherit from them.
    resolve_group_chains(&mut model.groups, &mut model.warnings);

    // Resolve remote AS down from groups (rustbgpd peer groups carry no
    // remote_asn) and drop neighbors that cannot be emitted, moving
    // each to the skip list — a neighbor silently dropped would be a
    // lie, a neighbor emitted without a remote AS fails `--check`.
    let mut neighbors = Vec::new();
    let mut clients = Vec::new();
    let mut seen_neighbor_addresses = std::collections::HashSet::new();
    for mut neighbor in std::mem::take(&mut model.neighbors) {
        let Ok(address) = neighbor.address.parse::<std::net::IpAddr>() else {
            model.skips.push(Skip {
                line: line_opt(neighbor.source_line),
                stanza: format!("neighbor {}", neighbor.address),
                guidance: "address is not an IP literal (unresolved peer-group reference or \
                           interface peer?); declare the session by hand"
                    .to_owned(),
            });
            continue;
        };
        let mut group = neighbor
            .peer_group
            .as_ref()
            .and_then(|name| model.groups.iter_mut().find(|group| &group.name == name));
        let inherited = group
            .as_ref()
            .map_or(LocalAddress::Inherit, |g| g.local_address);
        let source = match neighbor.local_address {
            LocalAddress::Inherit => inherited,
            explicit => explicit,
        };
        if let LocalAddress::Bind(ip) = source
            && (ip.is_ipv4() != address.is_ipv4()
                || matches!(address, IpAddr::V6(v6) if v6.is_unicast_link_local()))
        {
            model.warnings.push(format!(
                "neighbor {address}: omitted incompatible local_address {ip}; use a matching \
                 address family and no local_address on link-local peers"
            ));
            neighbor.local_address = LocalAddress::Skipped;
        }
        if neighbor.local_address == LocalAddress::Skipped
            && let Some(group) = &mut group
        {
            group.omit_local_address = true;
        }
        let group = group.as_deref();
        let own_remote_asn = neighbor.remote_asn;
        if neighbor.remote_asn.is_none() {
            neighbor.remote_asn = group.and_then(|group| group.remote_asn);
        }
        if format == SourceFormat::Gobgp
            && let Some(group) = group
        {
            let group_name = &group.name;
            // GoBGP replaces the entire AFI-SAFI entry. rustbgpd inherits
            // limits separately, even when the member replaces `families`.
            for (family, explicit_zero, own_limit, group_limit) in [
                (
                    "ipv4_unicast",
                    neighbor.max_prefixes_ipv4_unlimited,
                    &neighbor.ipv4_limit,
                    group.ipv4_limit.is_some(),
                ),
                (
                    "ipv6_unicast",
                    neighbor.max_prefixes_ipv6_unlimited,
                    &neighbor.ipv6_limit,
                    group.ipv6_limit.is_some(),
                ),
            ] {
                if group_limit
                    && own_limit.is_none()
                    && neighbor.families.iter().any(|name| name == family)
                {
                    let setting = if explicit_zero {
                        "max-prefixes = 0"
                    } else {
                        "an afi-safi without max-prefixes"
                    };
                    model.warnings.push(format!(
                        "neighbor {}: {setting} for {family} means unlimited in GoBGP, but \
                         rustbgpd inherits the limit from peer group {group_name} and can shut \
                         the session down. Move this neighbor to a group without that limit",
                        neighbor.address
                    ));
                }
            }
        }
        if format == SourceFormat::Frr
            && let (Some(own), Some(group)) = (own_remote_asn, group)
            && let Some(group_asn) = group.remote_asn
            && own != group_asn
        {
            let group_name = &group.name;
            // FRR 10.2 peer_remote_as rejects an own remote-as after joining
            // a group that has an AS (BGP_ERR_PEER_GROUP_MEMBER), and the
            // running-config writer prints a member's own remote-as only for
            // an AS_UNSPECIFIED group, before its peer-group line. A saved
            // config therefore never puts an operator-chosen own AS after a
            // configured group AS; no line-order comparison is needed here.
            model.warnings.push(format!(
                "neighbor {}: line {}: source sets remote-as {own} and joins peer group \
                 {group_name} with remote-as {group_asn}; FRR's peer-group join replaces the \
                 neighbor's AS (the running config shows remote-as {group_asn}) while the \
                 importer keeps remote_asn {own} — verify the intended AS by hand",
                neighbor.address, neighbor.source_line
            ));
        }
        if neighbor.remote_asn.is_none() {
            model.skips.push(Skip {
                line: line_opt(neighbor.source_line),
                stanza: format!("neighbor {}", neighbor.address),
                guidance: "remote AS is not determinable from the source (rustbgpd requires \
                           `remote_asn`); declare the session by hand"
                    .to_owned(),
            });
            continue;
        }
        if address.is_unspecified() {
            model.warnings.push(format!(
                "neighbor {} has an unspecified address; `rustbgpd --check` rejects this \
                 config until you supply the peer's actual address",
                neighbor.address
            ));
        }
        if matches!(address, std::net::IpAddr::V6(ip) if ip.is_unicast_link_local()) {
            model.warnings.push(format!(
                "neighbor {} is IPv6 link-local, but the importer cannot preserve its \
                 required interface scope; emitted without an interface — `rustbgpd \
                 --check` rejects this config until the interface is added",
                neighbor.address
            ));
        }
        if !seen_neighbor_addresses.insert(address) {
            model.warnings.push(format!(
                "duplicate neighbor {} resolves to the same IP address as an earlier \
                 neighbor; emitted verbatim — `rustbgpd --check` rejects duplicate \
                 neighbor identities until one is removed",
                neighbor.address
            ));
        }
        if neighbor.remote_asn == Some(RemoteAsn::Number(0)) {
            model.warnings.push(format!(
                "neighbor {}: remote AS 0 is reserved; emitted verbatim — `rustbgpd \
                 --check` rejects this config until a non-zero remote_asn is configured",
                neighbor.address
            ));
        }
        if format == SourceFormat::Bird {
            if let Some(group) = group {
                neighbor.bird_communities.inherit(group.bird_communities);
            }
            if neighbor.bird_communities.rs_client == Some(true)
                && neighbor.remote_asn == Some(RemoteAsn::Number(local_asn))
            {
                model.warnings.push(format!(
                    "neighbor {}: BIRD rs client requires eBGP; not enabling route_server_client on iBGP",
                    neighbor.address
                ));
                neighbor.bird_communities.rs_client = None;
            }
        }
        if matches!(format, SourceFormat::Bird | SourceFormat::Gobgp) {
            let effective_local_asn = neighbor
                .local_asn
                .or_else(|| group.and_then(|g| g.local_asn))
                // GoBGP reads 0 as the global AS.
                .filter(|las| *las != 0 || format == SourceFormat::Bird);
            let effective_rr = neighbor
                .route_reflector_client
                .or_else(|| group.and_then(|g| g.route_reflector_client))
                == Some(true);
            neighbor.local_asn = match effective_local_asn {
                Some(las) if las != local_asn => {
                    if las == 0
                        || neighbor.remote_asn == Some(RemoteAsn::Number(las))
                        || neighbor.remote_asn == Some(RemoteAsn::Number(local_asn))
                        || effective_rr
                    {
                        model.warnings.push(format!(
                            "neighbor {}: local AS {las} differs from global AS {local_asn} on an internal/RR session; rustbgpd `local_asn` is eBGP-only — run a separate daemon for AS {las} or adjust remote_asn by hand (emitted without local_asn)",
                            neighbor.address
                        ));
                        None
                    } else {
                        Some(las)
                    }
                }
                _ => None,
            };
        } else {
            let group_local_asn = group.and_then(|g| g.local_asn);
            let effective_local_asn = neighbor.local_asn.or(group_local_asn);
            let effective_rr = neighbor
                .route_reflector_client
                .or_else(|| group.and_then(|g| g.route_reflector_client))
                == Some(true);
            if let Some(las) = effective_local_asn {
                let is_internal_or_rr = las == 0
                    || neighbor.remote_asn == Some(RemoteAsn::Number(las))
                    || neighbor.remote_asn == Some(RemoteAsn::Number(local_asn))
                    || effective_rr;
                if is_internal_or_rr {
                    if neighbor.local_asn.is_some() {
                        model.warnings.push(format!(
                            "neighbor {}: local-as {las} on an internal/RR session (global AS {local_asn}) is not supported; rustbgpd `local_asn` is eBGP-only — run a separate daemon for AS {las} or adjust remote_asn by hand (emitted without local_asn)",
                            neighbor.address
                        ));
                        neighbor.local_asn = None;
                        neighbor.local_asn_mode = None;
                    } else {
                        model.warnings.push(format!(
                            "neighbor {}: inherits peer-group local_asn {las} on an internal/RR session (global AS {local_asn}); rustbgpd `local_asn` is eBGP-only — move this neighbor to a group without local_asn before running `rustbgpd --check`",
                            neighbor.address
                        ));
                    }
                }
            }
        }
        let overrides = (neighbor.options.as_override)
            .or_else(|| group.and_then(|g| g.options.as_override))
            == Some(true);
        if overrides && neighbor.remote_asn == Some(RemoteAsn::Number(local_asn)) {
            model.warnings.push(format!(
                "neighbor {}: AS override has no use on iBGP; not enabling as_override",
                neighbor.address
            ));
            neighbor.options.as_override = Some(false);
        } else if overrides
            && format == SourceFormat::Frr
            && let Some(las) = (neighbor.local_asn).or_else(|| group.and_then(|g| g.local_asn))
        {
            // The FRR parser leaves out a local-as equal to the global AS.
            model.warnings.push(format!(
                "neighbor {}: as-override with local-as {las}: FRR puts the router bgp AS \
                 {local_asn} in place of the neighbor's AS, rustbgpd puts {las}. Check what \
                 receivers expect, such as origin validation",
                neighbor.address
            ));
        }
        if neighbor
            .route_reflector_client
            .or_else(|| group.and_then(|g| g.route_reflector_client))
            == Some(true)
        {
            if neighbor.remote_asn == Some(RemoteAsn::Number(local_asn)) {
                let id = neighbor
                    .cluster_id
                    .as_deref()
                    .or_else(|| group.and_then(|g| g.cluster_id.as_deref()));
                clients.push((neighbor.address.clone(), id.map(normalize_cluster_id)));
            } else {
                model.warnings.push(format!(
                    "neighbor {}: only an iBGP neighbor can be a route reflector client; not \
                     enabling route_reflector_client",
                    neighbor.address
                ));
                neighbor.route_reflector_client = Some(false);
            }
        }
        if format == SourceFormat::Gobgp
            && neighbor.graceful_restart.is_none()
            && group.is_none_or(|g| g.graceful_restart.is_none())
        {
            neighbor.graceful_restart = Some(false);
        }
        let hold = neighbor
            .hold_time
            .or_else(|| group.and_then(|g| g.hold_time));
        let keepalive = neighbor
            .keepalive
            .or_else(|| group.and_then(|g| g.keepalive));
        if matches!(format, SourceFormat::Bird | SourceFormat::Gobgp)
            && let Some(keepalive) = keepalive
        {
            let keepalive_source = if neighbor.keepalive.is_some() {
                "the protocol".to_string()
            } else if let Some(group) = group {
                let name = &group.name;
                if format == SourceFormat::Bird {
                    format!("template {name}")
                } else {
                    format!("peer group {name}")
                }
            } else {
                "the source".to_string()
            };
            let hold_source = if neighbor.hold_time.is_some() {
                "the protocol".to_string()
            } else if let Some(group) = group {
                let name = &group.name;
                if format == SourceFormat::Bird {
                    format!("template {name}")
                } else {
                    format!("peer group {name}")
                }
            } else {
                "the source".to_string()
            };
            let direct_bird = format == SourceFormat::Bird
                && neighbor.hold_time.is_some()
                && neighbor.keepalive.is_some();
            if let Some(hold) = hold {
                if keepalive != u32::from(hold / 3) && !direct_bird {
                    model.warnings.push(format!(
                        "neighbor {}: keepalive {keepalive}s (from {keepalive_source}) is not \
                         hold/3 ({hold}/3 from {hold_source}); rustbgpd always derives \
                         keepalive as hold_time/3",
                        neighbor.address
                    ));
                }
            } else if format == SourceFormat::Gobgp {
                model.warnings.push(format!(
                    "neighbor {}: timers.config.keepalive-interval without a usable hold-time is \
                     not translated (got {keepalive}s); rustbgpd derives keepalive as \
                     hold_time/3",
                    neighbor.address
                ));
            } else {
                model.warnings.push(format!(
                    "neighbor {} (line {}): `keepalive time {keepalive}` from {keepalive_source} \
                     has no explicit hold time and is not translated; review `hold_time` \
                     (BIRD default 240s). rustbgpd derives keepalive as hold_time/3",
                    neighbor.address, neighbor.source_line
                ));
            }
        }
        if format == SourceFormat::Bird && hold.is_none() {
            neighbor.hold_time = Some(240);
        }
        if let Some(hold) = neighbor.hold_time
            && hold != 0
            && hold < 3
        {
            model.warnings.push(format!(
                "neighbor {}: hold time {hold} raised to the protocol minimum 3",
                neighbor.address
            ));
            neighbor.hold_time = Some(3);
        }
        dedupe(&mut neighbor.families);
        neighbors.push(neighbor);
    }
    if format == SourceFormat::Gobgp {
        let changed: Vec<&str> = neighbors
            .iter()
            .filter(|neighbor| neighbor.local_asn.is_some())
            .map(|neighbor| neighbor.address.as_str())
            .collect();
        if !changed.is_empty() {
            model.warnings.push(format!(
                "local-as of neighbors {}: GoBGP looks only for the local-as in received AS \
                 paths, rustbgpd also for the global AS {local_asn}; set allow_own_as if it must \
                 accept such paths",
                changed.join(", ")
            ));
        }
    }
    if neighbors.is_empty() {
        return Err(refusal(
            format!(
                "no translatable neighbors found in the {} source",
                format.name()
            ),
            model,
        ));
    }
    let mut seen_group_names = std::collections::HashSet::new();
    for group in &mut model.groups {
        if format != SourceFormat::Frr {
            group.local_asn = None; // written on each neighbor
        }
        if !seen_group_names.insert(group.name.clone()) {
            model.warnings.push(format!(
                "duplicate peer group {:?} would emit the same TOML table twice; \
                 `rustbgpd --check` rejects this config until one definition is removed",
                group.name
            ));
        }
        if let Some(hold) = group.hold_time
            && hold != 0
            && hold < 3
        {
            model.warnings.push(format!(
                "peer group {}: hold time {hold} raised to the protocol minimum 3",
                group.name
            ));
            group.hold_time = Some(3);
        }
        dedupe(&mut group.families);
    }

    // Shared post-parse resolution of inherited families, per-family limits,
    // and single neighbor/group max_prefix_action.
    resolve_limits_and_families(
        format,
        &mut model.groups,
        &mut neighbors,
        &mut model.warnings,
    );

    // Fail closed on fields the daemon's `--check` rejects wholesale: a
    // clean exit alongside a translation validation refuses would break
    // the ladder's "operator attention is non-zero by construction"
    // contract. The values are still emitted verbatim — the report names
    // them, the exit code forces the review.
    if let Some(id) = &model.router_id {
        match id.parse::<std::net::Ipv4Addr>() {
            Ok(ip) if !ip.is_unspecified() => {}
            _ => model.warnings.push(format!(
                "router-id {id:?} is not a usable IPv4 router_id (rustbgpd requires a \
                 non-zero IPv4 address); emitted verbatim — `rustbgpd --check` rejects \
                 this config until it is corrected"
            )),
        }
    }
    model.cluster_id = model.cluster_id.as_deref().map(normalize_cluster_id);
    if format != SourceFormat::Frr {
        resolve_cluster_id(&mut model, &clients);
    }
    if let Some(cid) = &model.cluster_id
        && cid.parse::<std::net::Ipv4Addr>().is_err()
    {
        model.warnings.push(format!(
            "cluster_id {cid:?} is not a usable IPv4 address; emitted verbatim — \
             `rustbgpd --check` rejects this config until it is corrected"
        ));
    }
    for (key, value, max) in [
        (
            "gr_restart_time",
            model.gr_restart_time.map(u64::from),
            4095,
        ),
        ("gr_stale_routes_time", model.gr_stale_routes_time, 3600),
    ] {
        if let Some(value) = value.filter(|value| !(1..=max).contains(value)) {
            model.warnings.push(format!(
                "{key} {value} is outside 1..={max}; `rustbgpd --check` rejects it while \
                 graceful restart is on"
            ));
        }
    }
    for neighbor in &neighbors {
        if let Some(group) = &neighbor.peer_group
            && !model.groups.iter().any(|g| &g.name == group)
        {
            model.warnings.push(format!(
                "neighbor {}: peer_group {group:?} does not match any translated peer \
                 group; emitted verbatim — `rustbgpd --check` rejects this config until \
                 the group is defined or the reference removed",
                neighbor.address
            ));
        }
    }

    let router_id_placeholder = model.router_id.is_none();
    let router_id = model.router_id.take().unwrap_or_else(|| {
        model.warnings.push(
            "source has no router-id (the source daemon derives one from an interface); \
             emitted the documentation placeholder 192.0.2.1 — set a real router_id before \
             deploying"
                .to_owned(),
        );
        "192.0.2.1".to_owned()
    });

    let long_reasons = model
        .groups
        .iter()
        .map(|group| {
            (
                format!("peer group {}", group.name),
                &group.admin_down_reason,
            )
        })
        .chain(neighbors.iter().map(|neighbor| {
            (
                format!("neighbor {}", neighbor.address),
                &neighbor.admin_down_reason,
            )
        }))
        .filter_map(|(scope, reason)| {
            reason
                .as_ref()
                .filter(|reason| reason.len() > 128)
                .map(|reason| (scope, reason.len()))
        })
        .collect::<Vec<_>>();
    for (scope, len) in long_reasons {
        model.warnings.push(format!(
            "{scope}: shutdown message is {len} bytes; emitted verbatim as \
             admin_down_reason — `rustbgpd --check` rejects more than 128 bytes until \
             it is shortened"
        ));
    }

    for neighbor in &neighbors {
        if neighbor.auth_present {
            model.warnings.push(format!(
                "neighbor {}: source configures TCP MD5/auth; secrets are never imported — \
                 set md5_password manually",
                neighbor.address
            ));
        }
    }
    for group in &model.groups {
        if group.auth_present {
            model.warnings.push(format!(
                "peer group {}: source configures TCP MD5/auth; secrets are never imported — \
                 set md5_password manually",
                group.name
            ));
        }
    }

    if !model.rpki_caches.is_empty() {
        model.warnings.push(
            "RPKI caches provide validation state only; a cache alone rejects and prefers no route — translate the matching policy to .rpol"
                .to_owned(),
        );
    }

    // Deterministic report order: by source line, un-lined entries last.
    model.skips.sort_by_key(|s| s.line.unwrap_or(usize::MAX));

    let config_toml = emit_toml(
        format,
        source_path,
        local_asn,
        &router_id,
        router_id_placeholder,
        &model,
        &neighbors,
    );
    if format == SourceFormat::Bird {
        model.route_server = neighbors
            .iter()
            .any(|neighbor| neighbor.bird_communities.rs_client == Some(true));
    }
    let role = if model.route_server {
        Role::RouteServer
    } else if clients.is_empty() {
        Role::Plain
    } else {
        Role::Reflector
    };
    let mut report = Report {
        source_format: format.name(),
        source_path: source_path.to_owned(),
        local_asn,
        router_id,
        router_id_placeholder,
        neighbor_count: neighbors.len(),
        peer_group_count: model.groups.len(),
        // Unconditional: `emit_toml` always writes the knob. A source with
        // only iBGP neighbors is unaffected by it, so there is nothing to
        // gate on.
        ebgp_requires_policy: true,
        defaults: default_notes(format, local_asn, &model, role, &neighbors),
        guide: guide_for(role, &model, &neighbors),
        warnings: model.warnings,
        skipped: model.skips,
        exit_code: 0,
    };
    report.exit_code = report.exit_code();
    Ok(Imported {
        config_toml,
        report,
    })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Role {
    RouteServer,
    Reflector,
    Plain,
}

fn guide_for(role: Role, model: &Model, neighbors: &[Neighbor]) -> &'static str {
    let uses = |name: &str| {
        let groups = model.groups.iter().flat_map(|group| &group.families);
        let own = neighbors.iter().flat_map(|neighbor| &neighbor.families);
        groups.chain(own).any(|family| family.contains(name))
    };
    match role {
        Role::Reflector if uses("l3vpn") => "docs/cookbook/l3vpn-route-reflector.md",
        Role::Reflector if uses("evpn") => "docs/cookbook/evpn-fabric-rr.md",
        Role::Reflector => "docs/cookbook/route-reflector.md",
        Role::RouteServer | Role::Plain => "docs/cookbook/route-server-migration.md",
    }
}

/// At most eight differences, each with an effect on routes or sessions. The
/// guide has the rest.
fn default_notes(
    format: SourceFormat,
    local_asn: u32,
    model: &Model,
    role: Role,
    neighbors: &[Neighbor],
) -> Vec<&'static str> {
    let internal = |n: &Neighbor| n.remote_asn == Some(RemoteAsn::Number(local_asn));
    let external = neighbors.iter().any(|n| !internal(n));
    let limits = model
        .groups
        .iter()
        .any(|g| g.ipv4_limit.is_some() || g.ipv6_limit.is_some())
        || neighbors
            .iter()
            .any(|n| n.ipv4_limit.is_some() || n.ipv6_limit.is_some());
    let mut notes = vec![if format == SourceFormat::Bird {
        "Unlike BIRD's defaults, rustbgpd compares MED across neighboring ASes and ignores IGP \
         cost. Check best paths and import policy."
    } else {
        "Unlike the source default, rustbgpd compares MED across neighboring ASes. \
         Check best paths and import policy."
    }];
    if model
        .groups
        .iter()
        .any(|g| matches!(g.local_address, LocalAddress::Bind(_)))
        || neighbors
            .iter()
            .any(|n| matches!(n.local_address, LocalAddress::Bind(_)))
    {
        notes.push("Check local_address before connecting: it selects the outgoing BGP source and \
                    requires that destination for inbound sessions. It does not select the BFD source.");
    }
    if external {
        notes.push(if format == SourceFormat::Gobgp {
            "Source eBGP defaults to one hop and filters paths containing the destination AS; \
             rustbgpd does neither. Check reachability, ttl_security and export_policy_chain, \
             including on route servers."
        } else {
            "Source eBGP defaults to one hop and can keep a third-party next hop on a shared \
             link; rustbgpd can connect over routed paths and ordinary eBGP exports use self. \
             Check reachability, ttl_security and export policy."
        });
        if format != SourceFormat::Frr {
            notes.push(
                "The source accepts a different first AS by default; rustbgpd treats it as \
                 withdrawn. Only a member facing a route server should use role = \"route_server_client\".",
            );
        }
        if format != SourceFormat::Bird {
            notes.push(
                "On tied eBGP paths the source favors the older path; rustbgpd compares \
                 router IDs instead. Check import policy.",
            );
        }
    }
    match format {
        SourceFormat::Bird => {
            bird_default_notes(
                neighbors.iter().any(internal),
                limits,
                neighbors,
                &mut notes,
            );
        }
        SourceFormat::Frr => frr_default_notes(model, role, limits, &mut notes),
        SourceFormat::Gobgp => gobgp_default_notes(role, limits, &mut notes),
    }
    if role == Role::RouteServer && format != SourceFormat::Gobgp {
        notes.push(
            "The source does not pass a member's origin validation communities to other clients; \
             rustbgpd does. Remove OV_VALID, OV_NOT_FOUND and OV_INVALID in export policy if \
             they must stay local.",
        );
    }
    notes
}

fn bird_default_notes(
    ibgp: bool,
    limits: bool,
    neighbors: &[Neighbor],
    notes: &mut Vec<&'static str>,
) {
    if ibgp {
        notes.push(
            "BIRD defaults to export none on iBGP; rustbgpd permits eligible routes. \
             Set export_policy_chain before connecting.",
        );
    }
    if neighbors
        .iter()
        .map(|n| n.bird_communities)
        .any(|c| c.interpret == Some(false) && c.rs_client != Some(true))
    {
        notes.push(
            "BIRD interpret communities off relays NO_ADVERTISE to every neighbor; \
             rustbgpd relays it only between route-server clients.",
        );
    }
    if limits {
        notes.push(
            "BIRD 2 block needs a reset; BIRD 3.3 and rustbgpd resume below the limit. \
             BIRD warns above the limit, rustbgpd at it. Check max_prefix_action.",
        );
    }
    notes.push(
        "BIRD offers helper-only GR and LLGR by default; rustbgpd lists GR families (120s) and \
         omits LLGR. It also offers Extended Message, and Extended Next Hop with both unicast \
         families. Review graceful_restart, llgr_stale_time and families.",
    );
}

fn frr_default_notes(model: &Model, role: Role, limits: bool, notes: &mut Vec<&'static str>) {
    if role == Role::Reflector {
        notes.push(
            "FRR withholds non-VPN routes with an unreachable next hop and compares IGP cost; \
             rustbgpd does neither by default. On a pure Linux route reflector, \
             [global.next_hop_tracking] withholds routes whose watched next-hop range disappears, \
             but it does not compare IGP cost. Test the loss of an exit before cutover.",
        );
    }
    notes.push(
        "FRR adds NO_EXPORT to received routes tagged BLACKHOLE; rustbgpd does not. \
         Add it in import policy if they must not spread further.",
    );
    notes.push(match model.frr_gr_mode {
        None => {
            "FRR offers helper-only GR, zero-time LLGR and Add-Path receive by default; rustbgpd \
             lists GR families (120s) and omits the other two. Review graceful_restart, \
             llgr_stale_time and receive = true in [neighbors.add_path]."
        }
        Some(true) => {
            "FRR offers zero-time LLGR and Add-Path receive by default; rustbgpd omits both. \
             Review llgr_stale_time and receive = true in [neighbors.add_path]."
        }
        Some(false) => {
            "FRR offers Add-Path receive by default; rustbgpd does not. \
             Review receive = true in [neighbors.add_path]."
        }
    });
    if limits {
        notes.push(
            "FRR warns above 75% by default; rustbgpd has no early warning unless \
             max_prefix_warning_percent is set (at or above the threshold).",
        );
    }
    notes.push(
        "FRR sends a hostname in OPEN (FQDN capability) and leaves Extended Next Hop off for IP \
         peers; rustbgpd omits the hostname and offers Extended Next Hop with both unicast families or VPNv4. \
         Check families and any inventory that uses the hostname.",
    );
}

fn gobgp_default_notes(role: Role, limits: bool, notes: &mut Vec<&'static str>) {
    notes.push(
        "GoBGP accepts an AS_SET in AS_PATH; rustbgpd treats the route as withdrawn. \
         Replace such aggregates with ordinary AS sequences.",
    );
    if role == Role::Reflector {
        notes.push(
            "On tied iBGP paths GoBGP compares the router ID of the sending peer; rustbgpd \
             compares ORIGINATOR_ID, then the shorter CLUSTER_LIST. Set LOCAL_PREF in import \
             policy to favor an exit.",
        );
    }
    if limits {
        notes.push(
            "GoBGP counts received paths; max_prefixes_received_* counts unique prefixes \
             before policy and tracks rejected prefixes. Check Add-Path and memory use.",
        );
    }
    notes.push(
        "GoBGP sends a hostname in OPEN (FQDN capability) and offers Extended Next Hop even for \
         IPv4 alone; rustbgpd omits the hostname and requires both unicast families. Check families and any \
         inventory that uses the hostname.",
    );
}

fn resolve_group_chains(groups: &mut [Group], warnings: &mut Vec<String>) {
    let mut resolved = vec![false; groups.len()];
    let mut visiting = vec![false; groups.len()];
    for idx in 0..groups.len() {
        resolve_one_group_chain(idx, groups, &mut resolved, &mut visiting, warnings);
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "template flattening copies each inheritable Group field in one place"
)]
fn resolve_one_group_chain(
    idx: usize,
    groups: &mut [Group],
    resolved: &mut [bool],
    visiting: &mut [bool],
    warnings: &mut Vec<String>,
) {
    if resolved[idx] {
        return;
    }
    let Some(parent_name) = groups[idx].parent_group.clone() else {
        resolved[idx] = true;
        return;
    };
    if visiting[idx] {
        warnings.push(format!(
            "peer group {}: cyclic template inheritance through {:?}; inherited settings stopped",
            groups[idx].name, parent_name
        ));
        resolved[idx] = true;
        return;
    }
    let Some(parent_idx) = groups.iter().position(|g| g.name == parent_name) else {
        warnings.push(format!(
            "peer group {}: parent template {:?} not found; inherited settings unavailable",
            groups[idx].name, parent_name
        ));
        resolved[idx] = true;
        return;
    };
    if parent_idx == idx {
        warnings.push(format!(
            "peer group {}: cyclic template inheritance through {:?}; inherited settings stopped",
            groups[idx].name, parent_name
        ));
        resolved[idx] = true;
        return;
    }
    visiting[idx] = true;
    resolve_one_group_chain(parent_idx, groups, resolved, visiting, warnings);
    visiting[idx] = false;

    let parent_remote_asn = groups[parent_idx].remote_asn;
    let parent_address = groups[parent_idx].local_address;
    let parent_local_asn = groups[parent_idx].local_asn;
    let parent_local_asn_mode = groups[parent_idx].local_asn_mode.clone();
    let parent_options = groups[parent_idx].options;
    let parent_rr = groups[parent_idx].route_reflector_client;
    let parent_cluster_id = groups[parent_idx].cluster_id.clone();
    let parent_restart = groups[parent_idx].graceful_restart;
    let parent_communities = groups[parent_idx].bird_communities;
    let parent_hold = groups[parent_idx].hold_time;
    let parent_keepalive = groups[parent_idx].keepalive;
    let parent_families = groups[parent_idx].families.clone();
    let parent_family_source = groups[parent_idx].family_source;
    let parent_v4 = groups[parent_idx].ipv4_limit.clone();
    let parent_v6 = groups[parent_idx].ipv6_limit.clone();
    let parent_auth = groups[parent_idx].auth_present;
    let parent_admin_down = groups[parent_idx].admin_down;
    let parent_admin_reason = groups[parent_idx].admin_down_reason.clone();

    let child = &mut groups[idx];
    child.options.inherit(parent_options);
    child.route_reflector_client = child.route_reflector_client.or(parent_rr);
    child.cluster_id = child.cluster_id.take().or(parent_cluster_id);
    child.graceful_restart = child.graceful_restart.or(parent_restart);
    child.bird_communities.inherit(parent_communities);
    if child.remote_asn.is_none() {
        child.remote_asn = parent_remote_asn;
    }
    if child.local_address == LocalAddress::Inherit {
        child.local_address = parent_address;
    }
    if child.local_asn.is_none() {
        child.local_asn = parent_local_asn;
        if child.local_asn_mode.is_none() {
            child.local_asn_mode = parent_local_asn_mode;
        }
    }
    if child.hold_time.is_none() {
        child.hold_time = parent_hold;
    }
    if child.keepalive.is_none() {
        child.keepalive = parent_keepalive;
    }
    if !parent_families.is_empty() {
        let mut merged = parent_families;
        merged.append(&mut child.families);
        dedupe(&mut merged);
        child.families = merged;
    }
    if !child.families.is_empty() {
        child.family_source = FamilySource::Supported;
    } else if child.family_source == FamilySource::Unspecified
        && parent_family_source == FamilySource::UnsupportedOnly
    {
        child.family_source = FamilySource::UnsupportedOnly;
    }
    if child.ipv4_limit.is_none() {
        child.ipv4_limit = parent_v4.map(|mut limit| {
            limit.note = None;
            limit
        });
    }
    if child.ipv6_limit.is_none() {
        child.ipv6_limit = parent_v6.map(|mut limit| {
            limit.note = None;
            limit
        });
    }
    child.auth_present |= parent_auth;
    if child.admin_down.is_none() {
        child.admin_down = parent_admin_down;
        if child.admin_down_reason.is_none() {
            child.admin_down_reason = parent_admin_reason;
        }
    }
    resolved[idx] = true;
}

fn emit_limit_note(
    scope: &str,
    note: &LimitNote,
    emitted: MaxPrefixAction,
    warnings: &mut Vec<String>,
) {
    match note {
        LimitNote::BirdRestart { line, limit } => {
            if emitted == MaxPrefixAction::Shutdown {
                warnings.push(format!(
                    "{scope}: line {line}: `import limit {limit} action restart` has no fixed \
                     restart delay to translate; emitted with `shutdown` action — set \
                     `max_prefix_restart_seconds` by hand if automatic restart is wanted"
                ));
            } else {
                warnings.push(format!(
                    "{scope}: line {line}: `import limit {limit} action restart` has no fixed \
                     restart delay to translate; emitted with `{}` action",
                    emitted.as_str()
                ));
            }
        }
        LimitNote::BirdUnknownTail { line, tail } => {
            warnings.push(format!(
                "{scope}: line {line}: unrecognized `import limit` tail `{tail}`; kept the limit \
                 with `{}` action — review `max_prefix_action` by hand",
                emitted.as_str()
            ));
        }
        LimitNote::FrrExtraOptions { line, dropped } => {
            let counter = if dropped.split_whitespace().any(|option| option == "force") {
                ". FRR `force` includes filtered routes; the emitted limit counts accepted routes \
                 only. Review `max_prefixes_received_ipv4_unicast` or \
                 `max_prefixes_received_ipv6_unicast` for the affected family"
            } else {
                ""
            };
            warnings.push(format!(
                "{scope}: line {line}: `maximum-prefix` option(s) `{dropped}` are outside the \
                 structural subset; dropped — emitted with `{}` action; review max-prefix \
                 thresholds/restart settings by hand{counter}",
                emitted.as_str()
            ));
        }
    }
}

fn resolve_pair_action(
    scope: &str,
    v4: Option<(MaxPrefixAction, String)>,
    v6: Option<(MaxPrefixAction, String)>,
    warn_on_conflict: bool,
    warnings: &mut Vec<String>,
) -> Option<MaxPrefixAction> {
    match (v4, v6) {
        (None, None) => None,
        (Some((action, _)), None) | (None, Some((action, _))) => Some(action),
        (Some((v4, _)), Some((v6, _))) if v4 == v6 => Some(v4),
        (Some((v4, origin_v4)), Some((v6, origin_v6))) => {
            if warn_on_conflict {
                warnings.push(format!(
                    "{scope}: conflicting max-prefix actions across families (ipv4_unicast wants \
                     \"{}\" from {origin_v4}; ipv6_unicast wants \"{}\" from {origin_v6}); rustbgpd \
                     has one `max_prefix_action` per neighbor/group — emitting \"shutdown\"",
                    v4.as_str(),
                    v6.as_str(),
                ));
            }
            Some(MaxPrefixAction::Shutdown)
        }
    }
}

fn family_limit_origin(
    format: SourceFormat,
    group_name: Option<&str>,
    limit: &FamilyLimit,
) -> String {
    let line = if limit.line > 0 {
        format!(" line {}", limit.line)
    } else {
        String::new()
    };
    match group_name {
        Some(group) => format!(
            "{} {group}{line}",
            if format == SourceFormat::Bird {
                "template"
            } else {
                "peer group"
            }
        ),
        None if line.is_empty() => "the neighbor or group setting".to_string(),
        None => format!("line {}", limit.line),
    }
}

fn family_active(families: &[String], family: &str) -> bool {
    families.is_empty() || families.iter().any(|candidate| candidate == family)
}

fn family_active_for(format: SourceFormat, families: &[String], family: &str) -> bool {
    if format == SourceFormat::Frr {
        families.iter().any(|candidate| candidate == family)
    } else {
        family_active(families, family)
    }
}

fn group_warned_limit_conflict(format: SourceFormat, group: Option<&Group>) -> bool {
    group.is_some_and(|group| {
        family_active_for(format, &group.families, "ipv4_unicast")
            && group.ipv4_limit.is_some()
            && family_active_for(format, &group.families, "ipv6_unicast")
            && group.ipv6_limit.is_some()
    })
}

fn effective_family_action(
    format: SourceFormat,
    group_name: Option<&str>,
    own: Option<&FamilyLimit>,
    inherited: Option<&FamilyLimit>,
) -> Option<(MaxPrefixAction, String)> {
    let (action, limit, from_group) = match (own, inherited) {
        (Some(n), Some(g)) => match (n.action, g.action) {
            (Some(action), _) => (action, n, false),
            (None, Some(action)) => (action, g, true),
            (None, None) => (MaxPrefixAction::Shutdown, n, false),
        },
        (Some(n), None) => (n.action.unwrap_or(MaxPrefixAction::Shutdown), n, false),
        (None, Some(g)) => (g.action.unwrap_or(MaxPrefixAction::Shutdown), g, true),
        (None, None) => return None,
    };
    let origin = if from_group {
        family_limit_origin(format, group_name, limit)
    } else {
        family_limit_origin(format, None, limit)
    };
    Some((action, origin))
}

#[expect(
    clippy::too_many_lines,
    reason = "ordered group and member limit resolution shares warning and inheritance state"
)]
fn resolve_limits_and_families(
    format: SourceFormat,
    groups: &mut [Group],
    neighbors: &mut [Neighbor],
    warnings: &mut Vec<String>,
) {
    let used_groups: std::collections::BTreeSet<&str> = neighbors
        .iter()
        .filter_map(|neighbor| neighbor.peer_group.as_deref())
        .collect();
    for group in groups.iter_mut() {
        let scope = format!("peer group {}", group.name);
        let v4 = if family_active_for(format, &group.families, "ipv4_unicast") {
            group.ipv4_limit.as_ref().map(|limit| {
                (
                    limit.action.unwrap_or(MaxPrefixAction::Shutdown),
                    family_limit_origin(format, None, limit),
                )
            })
        } else {
            None
        };
        let v6 = if family_active_for(format, &group.families, "ipv6_unicast") {
            group.ipv6_limit.as_ref().map(|limit| {
                (
                    limit.action.unwrap_or(MaxPrefixAction::Shutdown),
                    family_limit_origin(format, None, limit),
                )
            })
        } else {
            None
        };
        group.max_prefix_action = resolve_pair_action(
            &scope,
            v4,
            v6,
            used_groups.contains(group.name.as_str()),
            warnings,
        );
        let emitted = group.max_prefix_action.unwrap_or(MaxPrefixAction::Shutdown);
        for limit in [group.ipv4_limit.as_ref(), group.ipv6_limit.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Some(note) = &limit.note {
                emit_limit_note(&scope, note, emitted, warnings);
            }
        }
    }

    for neighbor in neighbors.iter_mut() {
        let group = neighbor
            .peer_group
            .as_ref()
            .and_then(|name| groups.iter().find(|g| &g.name == name));
        if format == SourceFormat::Gobgp
            && neighbor.family_source == FamilySource::Unspecified
            && neighbor.families.is_empty()
            && group.is_none_or(|group| {
                group.family_source == FamilySource::Unspecified && group.families.is_empty()
            })
            && matches!(
                neighbor.address.parse::<std::net::IpAddr>(),
                Ok(std::net::IpAddr::V6(_))
            )
        {
            neighbor.families.push("ipv6_unicast".to_owned());
        }
        // rustbgpd replaces the group's family list whenever a neighbor sets
        // `families`. BIRD adds member families on top of the group's; GoBGP
        // replaces `peer-groups.afi-safis` when a neighbor sets
        // `neighbors.afi-safis`; FRR already resolved its exact member state.
        if format == SourceFormat::Bird
            && !neighbor.families.is_empty()
            && let Some(group) = group
            && !group.families.is_empty()
        {
            let mut merged = group.families.clone();
            merged.append(&mut neighbor.families);
            dedupe(&mut merged);
            neighbor.families = merged;
        }
        let active_families: &[String] = if format == SourceFormat::Frr {
            if !neighbor.families.is_empty() {
                &neighbor.families
            } else if group.is_some_and(|group| !group.omit_families) {
                &group.expect("checked Some").families
            } else {
                &[]
            }
        } else if !neighbor.families.is_empty() {
            &neighbor.families
        } else if let Some(group) = group {
            &group.families
        } else {
            &neighbor.families
        };
        if format == SourceFormat::Bird && active_families.is_empty() {
            let scope = neighbor
                .source_name
                .as_deref()
                .unwrap_or(neighbor.address.as_str());
            let reason = if neighbor.family_source == FamilySource::UnsupportedOnly
                || group.is_some_and(|g| g.family_source == FamilySource::UnsupportedOnly)
            {
                "source names no supported ipv4/ipv6 unicast channel"
            } else {
                "no BGP channel is configured, so BIRD cannot establish this session"
            };
            warnings.push(format!(
                "{scope} (line {}): {reason}; rustbgpd enables default families when `families` \
                 is omitted — configure the intended families or remove the peer by hand",
                neighbor.source_line
            ));
        }
        let group_name = group.map(|g| g.name.as_str());
        let eff_v4 = if family_active_for(format, active_families, "ipv4_unicast") {
            effective_family_action(
                format,
                group_name,
                neighbor.ipv4_limit.as_ref(),
                group.and_then(|g| g.ipv4_limit.as_ref()),
            )
        } else {
            None
        };
        let eff_v6 = if family_active_for(format, active_families, "ipv6_unicast") {
            effective_family_action(
                format,
                group_name,
                neighbor.ipv6_limit.as_ref(),
                group.and_then(|g| g.ipv6_limit.as_ref()),
            )
        } else {
            None
        };
        // Warn on a neighbor conflict when the neighbor contributed a limit,
        // or when both limits came from the group but the group did not see
        // the conflict because the member activates a family the group keeps
        // inactive (its limit is then absent from the group's active pair).
        let group_warned_conflict = group_warned_limit_conflict(format, group);
        let neighbor_contributed = neighbor.ipv4_limit.is_some() || neighbor.ipv6_limit.is_some();
        let warn_on_conflict = neighbor_contributed || !group_warned_conflict;
        let scope = format!("neighbor {}", neighbor.address);
        let effective = resolve_pair_action(&scope, eff_v4, eff_v6, warn_on_conflict, warnings);
        neighbor.max_prefix_action = effective;
        let emitted = effective.unwrap_or(MaxPrefixAction::Shutdown);
        for limit in [neighbor.ipv4_limit.as_ref(), neighbor.ipv6_limit.as_ref()]
            .into_iter()
            .flatten()
        {
            if let Some(note) = &limit.note {
                emit_limit_note(&scope, note, emitted, warnings);
            }
        }
    }
}

/// Convert IPv4-mapped IPv6 neighbor addresses to plain IPv4 before duplicate
/// detection, family selection, and emission. rustbgpd rejects mapped
/// addresses as neighbor identities, and GoBGP/FRR treat them as IPv4 peers.
fn normalize_mapped_neighbor_addresses(neighbors: &mut [Neighbor], warnings: &mut Vec<String>) {
    for neighbor in neighbors {
        let Ok(std::net::IpAddr::V6(v6)) = neighbor.address.parse::<std::net::IpAddr>() else {
            continue;
        };
        let Some(v4) = v6.to_ipv4_mapped() else {
            continue;
        };
        let original = neighbor.address.clone();
        let normalized = v4.to_string();
        neighbor.address.clone_from(&normalized);
        warnings.push(format!(
            "neighbor {original}: IPv4-mapped IPv6 address normalized to plain IPv4 \
             {normalized}; rustbgpd rejects IPv4-mapped IPv6 neighbor addresses — use the plain \
             address by hand if the intent was different"
        ));
    }
}

fn line_opt(line: usize) -> Option<usize> {
    if line == 0 { None } else { Some(line) }
}

fn dedupe(families: &mut Vec<String>) {
    let mut seen = std::collections::BTreeSet::new();
    families.retain(|f| seen.insert(f.clone()));
}

fn toml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => {
                let _ = write!(out, "\\u{:04X}", u32::from(ch));
            }
            ch => out.push(ch),
        }
    }
    out
}

fn write_families(out: &mut String, families: &[String]) {
    if families.is_empty() {
        return;
    }
    let list = families
        .iter()
        .map(|f| format!("\"{}\"", toml_escape(f)))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(out, "families = [{list}]");
}

fn write_max_prefix_action(
    out: &mut String,
    action: Option<MaxPrefixAction>,
    inherited: Option<MaxPrefixAction>,
    has_group: bool,
) {
    let effective = action.unwrap_or(MaxPrefixAction::Shutdown);
    let inherited_effective = inherited.unwrap_or(MaxPrefixAction::Shutdown);
    if has_group {
        if effective != inherited_effective {
            let _ = writeln!(out, "max_prefix_action = \"{}\"", effective.as_str());
        }
    } else if effective != MaxPrefixAction::Shutdown {
        let _ = writeln!(out, "max_prefix_action = \"{}\"", effective.as_str());
    }
}

fn write_admin_down(out: &mut String, admin_down: Option<bool>, reason: Option<&str>) {
    if let Some(admin_down) = admin_down {
        let _ = writeln!(out, "admin_down = {admin_down}");
    }
    if let Some(reason) = reason {
        let _ = writeln!(out, "admin_down_reason = \"{}\"", toml_escape(reason));
    }
}

const AUTH_COMMENT: &str = "# The source configures TCP MD5/auth here. Secrets are never \
                            imported —\n# set the real secret before deploying:\n\
                            # md5_password = \"<set manually>\"\n";

/// RFC 8212 fail-closed, emitted into every generated `[global]`.
///
/// The importer translates no policy by construction, so an eBGP session in a
/// generated config would otherwise come up permit-all in both directions —
/// the daemon would accept and re-advertise everything a peer sends, and
/// `rustbgpd --check` would still pass (a permit-all route server is a
/// legitimate configuration). Setting this makes the generated config fail
/// closed instead: each eBGP direction with no explicit policy runs the
/// reserved internal deny until an operator configures one.
const EBGP_REQUIRES_POLICY_BLOCK: &str = "\
# RFC 8212 fail-closed (ADR-0112). This config was generated by an importer
# that never translates policy, so nothing here filters anything yet. With
# this set, every eBGP direction that resolves no explicit policy carries no
# routes at all — a deliberately empty session beats a silently wide-open
# one. Each direction starts passing traffic as you configure its
# import_policy_chain / export_policy_chain. Remove this line to run
# permit-all instead. Startup-only: changing it needs a daemon restart, not
# a reload.
ebgp_requires_policy = true
";

fn write_timers(out: &mut String, hold: Option<u16>, restart: Option<bool>) {
    if let Some(hold) = hold {
        let _ = writeln!(out, "hold_time = {hold}");
    }
    if let Some(restart) = restart {
        let _ = writeln!(out, "graceful_restart = {restart}");
    }
}

fn write_gr_timers(out: &mut String, model: &Model) {
    if let Some(restart_time) = model.gr_restart_time {
        let _ = writeln!(out, "gr_restart_time = {restart_time}");
    }
    if let Some(stale_time) = model.gr_stale_routes_time {
        // FRR starts this timer at disconnect, so it bounds the outage too.
        let _ = writeln!(out, "gr_peer_restart_time_max = {stale_time}");
        let _ = writeln!(out, "gr_stale_routes_time = {stale_time}");
    }
}

fn write_limits(
    out: &mut String,
    format: SourceFormat,
    ipv4: Option<&FamilyLimit>,
    ipv6: Option<&FamilyLimit>,
) {
    // GoBGP applies its bound to Adj-RIB-In before import policy. A bound on
    // accepted routes would never trip behind the generated RFC 8212 gate.
    let prefix = if format == SourceFormat::Gobgp {
        "max_prefixes_received"
    } else {
        "max_prefixes"
    };
    for (family, limit) in [("ipv4", ipv4), ("ipv6", ipv6)] {
        if let Some(limit) = limit {
            let _ = writeln!(out, "{prefix}_{family}_unicast = {}", limit.limit);
        }
    }
}

fn write_communities(out: &mut String, communities: bird::Communities) {
    if communities.rs_client == Some(true) {
        out.push_str("route_server_client = true\nrs_control_communities = false\n");
        let interpret = communities.interpret.unwrap_or(true);
        let _ = writeln!(out, "interpret_rfc1997 = {interpret}");
    } else if communities.interpret == Some(false) {
        out.push_str("interpret_rfc1997 = false\n");
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one emitter keeps the generated TOML section order explicit"
)]
fn emit_toml(
    format: SourceFormat,
    source_path: &str,
    local_asn: u32,
    router_id: &str,
    router_id_placeholder: bool,
    model: &Model,
    neighbors: &[Neighbor],
) -> String {
    // Label with the basename only: config headers must not leak
    // operator filesystem layout when the file is shared.
    let source_label = source_path.rsplit('/').next().unwrap_or(source_path);
    let mut out = format!(
        "# GENERATED by `rbgp config import` — structural translation of {source_label} \
         ({}).\n\
         # Routing POLICY IS NOT translated: every untranslated stanza is listed in\n\
         # the import report (re-run the import to reproduce it). Hand-translate\n\
         # policy to .rpol (docs/reference/rpol-language.md), then validate with\n\
         # `rustbgpd --check` before use.\n",
        format.name()
    );

    let _ = write!(out, "\n[global]\nasn = {local_asn}\n");
    if router_id_placeholder {
        out.push_str("# PLACEHOLDER — the source carried no router-id; set a real one.\n");
    }
    let _ = writeln!(out, "router_id = \"{}\"", toml_escape(router_id));
    if let Some(cid) = &model.cluster_id {
        let _ = writeln!(out, "cluster_id = \"{}\"", toml_escape(cid));
    }
    out.push_str("listen_port = 179\n");
    if model.multipath_relax {
        out.push_str("multipath_relax = true\n");
    }
    out.push_str(EBGP_REQUIRES_POLICY_BLOCK);
    if format == SourceFormat::Frr {
        out.push_str(
            "# FRR lowers LOCAL_PREF to zero on eBGP routes carrying GRACEFUL_SHUTDOWN.\n\
             honor_graceful_shutdown = true\n",
        );
    }
    out.push_str(
        "\n# Local management surface (`rbgp` over UDS, file-permission gated) —\n\
         # the generated gRPC settings below are self-contained. Add\n\
         # prometheus_addr here to scrape metrics.\n\
         [global.telemetry]\nlog_format = \"json\"\n\n\
         [global.telemetry.grpc_uds]\npath = \"/var/lib/rustbgpd/grpc.sock\"\nprincipal = \"operator\"\n\n\
         [security.grpc]\nenforcement = \"tier\"\n\n\
         [security.grpc.roles]\noperator = \"operator\"\n",
    );

    if !model.networks.is_empty() {
        out.push_str("\n[[networks]]\nprefixes = [\n");
        for prefix in &model.networks {
            let _ = writeln!(out, "    \"{prefix}\",");
        }
        out.push_str("]\n");
    }
    for network in &model.attributed_networks {
        let _ = writeln!(out, "\n[[networks]]\nprefixes = [\"{}\"]", network.prefix);
        if !network.communities.is_empty() {
            let _ = writeln!(out, "communities = {:?}", network.communities);
        }
        for (key, value) in [("local_pref", network.local_pref), ("med", network.med)] {
            if let Some(value) = value {
                let _ = writeln!(out, "{key} = {value}");
            }
        }
    }

    if !model.rpki_caches.is_empty() {
        out.push_str("\n[rpki]\n");
        for cache in &model.rpki_caches {
            out.push_str("\n[[rpki.cache_servers]]\n");
            let _ = writeln!(out, "address = \"{}\"", toml_escape(&cache.address));
            for (key, value) in [
                ("refresh_interval", cache.refresh_interval),
                ("retry_interval", cache.retry_interval),
                ("expire_interval", cache.expire_interval),
            ] {
                if let Some(value) = value {
                    let _ = writeln!(out, "{key} = {value}");
                }
            }
        }
    }

    if !model.bfd_profiles.is_empty() {
        for profile in &model.bfd_profiles {
            out.push_str("\n[[bfd_profiles]]\n");
            let _ = writeln!(out, "name = \"{}\"", toml_escape(&profile.name));
            let _ = writeln!(out, "min_tx_interval = {}", profile.min_tx_interval);
            let _ = writeln!(out, "min_rx_interval = {}", profile.min_rx_interval);
            let _ = writeln!(out, "multiplier = {}", profile.multiplier);
        }
    }

    if !model.bmp_collectors.is_empty() {
        out.push_str("\n[bmp]\n");
        for collector in &model.bmp_collectors {
            out.push_str("\n[[bmp.collectors]]\n");
            let _ = writeln!(out, "address = \"{}\"", toml_escape(&collector.address));
            let _ = writeln!(out, "reconnect_interval = {}", collector.reconnect_interval);
            let monitor = collector
                .monitor
                .iter()
                .map(|view| format!("\"{view}\""))
                .collect::<Vec<_>>()
                .join(", ");
            let _ = writeln!(out, "monitor = [{monitor}]");
        }
    }

    for group in &model.groups {
        let _ = write!(out, "\n[peer_groups.\"{}\"]\n", toml_escape(&group.name));
        if !group.omit_local_address
            && let LocalAddress::Bind(ip) = group.local_address
        {
            let _ = writeln!(out, "local_address = \"{ip}\"");
        }
        if let Some(las) = group.local_asn {
            let _ = writeln!(out, "local_asn = {las}");
            if let Some(mode) = group.local_asn_mode.as_deref()
                && mode != "replace"
            {
                let _ = writeln!(out, "local_asn_mode = \"{mode}\"");
            }
        }
        group.options.write(&mut out);
        write_admin_down(
            &mut out,
            group.admin_down,
            group.admin_down_reason.as_deref(),
        );
        write_timers(&mut out, group.hold_time, group.graceful_restart);
        write_gr_timers(&mut out, model);
        if let Some(rr) = group.route_reflector_client {
            let _ = writeln!(out, "route_reflector_client = {rr}");
        }
        if !group.omit_families {
            write_families(&mut out, &group.families);
        }
        write_limits(
            &mut out,
            format,
            group.ipv4_limit.as_ref(),
            group.ipv6_limit.as_ref(),
        );
        write_max_prefix_action(&mut out, group.max_prefix_action, None, false);
        if group.auth_present {
            out.push_str(AUTH_COMMENT);
        }
    }

    for neighbor in neighbors {
        emit_neighbor(&mut out, format, model, neighbor);
    }
    out
}

fn write_bfd(out: &mut String, bfd: Option<&BfdAttachment>) {
    let Some(bfd) = bfd else {
        return;
    };
    let _ = write!(out, "bfd = {{ profile = \"{}\"", toml_escape(&bfd.profile));
    if bfd.shutdown {
        out.push_str(", enabled = false");
    }
    if bfd.multihop {
        out.push_str(", multihop = true");
    }
    out.push_str(" }\n");
}

fn emit_neighbor(out: &mut String, format: SourceFormat, model: &Model, neighbor: &Neighbor) {
    let _ = write!(
        out,
        "\n[[neighbors]]\naddress = \"{}\"\nremote_asn = {}\n",
        toml_escape(&neighbor.address),
        neighbor.remote_asn.expect("resolved before emit"),
    );
    if let Some(description) = &neighbor.description {
        let _ = writeln!(out, "description = \"{}\"", toml_escape(description));
    }
    let group_ref = neighbor
        .peer_group
        .as_ref()
        .and_then(|name| model.groups.iter().find(|g| &g.name == name));
    if let Some(group) = &neighbor.peer_group {
        let _ = writeln!(out, "peer_group = \"{}\"", toml_escape(group));
    }
    let source = match (neighbor.local_address, group_ref) {
        (LocalAddress::Inherit, Some(group)) if group.omit_local_address => group.local_address,
        (own, _) => own,
    };
    if let LocalAddress::Bind(ip) = source {
        let _ = writeln!(out, "local_address = \"{ip}\"");
    }
    if let Some(las) = neighbor.local_asn {
        let _ = writeln!(out, "local_asn = {las}");
        let inherited_mode = group_ref
            .and_then(|g| g.local_asn_mode.as_deref())
            .unwrap_or("replace");
        if let Some(mode) = neighbor.local_asn_mode.as_deref()
            && mode != inherited_mode
        {
            let _ = writeln!(out, "local_asn_mode = \"{mode}\"");
        }
    }
    neighbor.options.write(out);
    write_bfd(out, neighbor.bfd.as_ref());
    write_admin_down(
        out,
        neighbor.admin_down,
        neighbor.admin_down_reason.as_deref(),
    );
    write_timers(out, neighbor.hold_time, neighbor.graceful_restart);
    if group_ref.is_none() {
        write_gr_timers(out, model);
    }
    let inherited_rr = group_ref.and_then(|g| g.route_reflector_client);
    if let Some(rr) = neighbor.route_reflector_client
        && rr != inherited_rr.unwrap_or(false)
    {
        let _ = writeln!(out, "route_reflector_client = {rr}");
    }
    // `interpret_rfc1997` has no effect on iBGP, and only eBGP has RS clients.
    if neighbor.remote_asn != model.local_asn.map(RemoteAsn::Number) {
        write_communities(out, neighbor.bird_communities);
    }
    write_families(out, &neighbor.families);
    if neighbor_omits_ipv4(neighbor, group_ref) {
        out.push_str("disable_ipv4_unicast = true\n");
    }
    write_limits(
        out,
        format,
        neighbor.ipv4_limit.as_ref(),
        neighbor.ipv6_limit.as_ref(),
    );
    let inherited_action = group_ref.and_then(|group| group.max_prefix_action);
    write_max_prefix_action(
        out,
        neighbor.max_prefix_action,
        inherited_action,
        group_ref.is_some(),
    );
    if neighbor.auth_present {
        out.push_str(AUTH_COMMENT);
    }
}

fn neighbor_omits_ipv4(neighbor: &Neighbor, group: Option<&Group>) -> bool {
    let families: &[String] = if !neighbor.families.is_empty() {
        &neighbor.families
    } else if let Some(group) = group
        && !group.omit_families
    {
        &group.families
    } else {
        &[]
    };
    !families.is_empty() && !families.iter().any(|family| family == "ipv4_unicast")
}

/// CLI entry: read, translate, write, report. Returns the process exit
/// code per the module-level ladder.
#[must_use]
pub fn run_import(source: &str, format: Option<&str>, out: Option<&str>, json: bool) -> i32 {
    let stdout = std::io::stdout();
    run_import_with_writer(source, format, out, json, &mut stdout.lock())
}

fn run_import_with_writer(
    source: &str,
    format: Option<&str>,
    out: Option<&str>,
    json: bool,
    stdout: &mut dyn IoWrite,
) -> i32 {
    if json && out.is_none() {
        crate::report_err!(
            "Error: --json prints the import report on stdout; pass --out PATH for the \
             translated config"
        );
        return 1;
    }
    let contents = match std::fs::read_to_string(source) {
        Ok(contents) => contents,
        Err(e) => {
            crate::report_err!("Error: cannot read {source}: {e}");
            return 1;
        }
    };
    let detected = match format {
        Some("bird") => Ok(SourceFormat::Bird),
        Some("frr") => Ok(SourceFormat::Frr),
        Some("gobgp") => Ok(SourceFormat::Gobgp),
        Some(other) => Err(ImportError::Format(format!(
            "unknown format {other:?} (expected bird, frr, or gobgp)"
        ))),
        None => detect_format(source, &contents),
    };
    let imported = detected.and_then(|f| import_source(f, source, &contents));
    let imported = match imported {
        Ok(imported) => imported,
        Err(e) => {
            crate::report_err!("Error: {e}");
            return e.exit_code();
        }
    };
    match out {
        Some(path) => {
            if let Err(e) = std::fs::write(path, &imported.config_toml) {
                crate::report_err!("Error: cannot write {path}: {e}");
                return 1;
            }
        }
        None => {
            if let Err(error) = stdout
                .write_all(imported.config_toml.as_bytes())
                .and_then(|()| stdout.flush())
            {
                if error.kind() != std::io::ErrorKind::BrokenPipe {
                    crate::report_err!("Error: cannot write imported config: {error}");
                }
                return 1;
            }
        }
    }
    if json {
        let rendered = match serde_json::to_string_pretty(&imported.report) {
            Ok(rendered) => rendered,
            Err(error) => {
                crate::report_err!("Error: cannot encode import JSON output: {error}");
                return 1;
            }
        };
        if let Err(error) = stdout
            .write_all(rendered.as_bytes())
            .and_then(|()| stdout.write_all(b"\n"))
            .and_then(|()| stdout.flush())
        {
            if error.kind() != std::io::ErrorKind::BrokenPipe {
                crate::report_err!("Error: cannot write import JSON output: {error}");
            }
            return 1;
        }
    } else {
        crate::report_stderr!("{}", imported.report.render_text());
    }
    imported.report.exit_code()
}

#[cfg(test)]
mod writer_tests {
    use super::*;

    const FRR: &str = include_str!("../../tests/fixtures/import/frr.conf");

    fn paths() -> (tempfile::TempDir, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("frr.conf");
        let out = dir.path().join("rustbgpd.toml");
        std::fs::write(&source, FRR).unwrap();
        (
            dir,
            source.to_str().unwrap().to_string(),
            out.to_str().unwrap().to_string(),
        )
    }

    #[test]
    fn json_report_writer_preserves_pretty_bytes_and_one_newline() {
        let (_dir, source, out) = paths();
        let expected = import_source(SourceFormat::Frr, &source, FRR).unwrap();
        let expected = format!(
            "{}\n",
            serde_json::to_string_pretty(&expected.report).unwrap()
        );
        let mut bytes = Vec::new();

        let code = run_import_with_writer(&source, None, Some(&out), true, &mut bytes);

        assert_eq!(code, 2);
        assert_eq!(bytes, expected.as_bytes());
    }

    struct BrokenWriter;

    impl IoWrite for BrokenWriter {
        fn write(&mut self, _bytes: &[u8]) -> std::io::Result<usize> {
            Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe))
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn json_report_write_failure_exits_one() {
        let (_dir, source, out) = paths();
        assert_eq!(
            run_import_with_writer(&source, None, Some(&out), true, &mut BrokenWriter),
            1
        );
    }

    struct FlushFailure;

    impl IoWrite for FlushFailure {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            Ok(bytes.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::Error::other("flush failed"))
        }
    }

    #[test]
    fn json_report_flush_failure_exits_one() {
        let (_dir, source, out) = paths();
        assert_eq!(
            run_import_with_writer(&source, None, Some(&out), true, &mut FlushFailure),
            1
        );
    }

    #[test]
    fn config_stdout_preserves_bytes_and_rejects_write_failures() {
        let (_dir, source, _out) = paths();
        let expected = import_source(SourceFormat::Frr, &source, FRR).unwrap();
        let mut bytes = Vec::new();
        assert_eq!(
            run_import_with_writer(&source, None, None, false, &mut bytes),
            2
        );
        assert_eq!(bytes, expected.config_toml.as_bytes());
        assert_eq!(
            run_import_with_writer(&source, None, None, false, &mut BrokenWriter),
            1
        );
        assert_eq!(
            run_import_with_writer(&source, None, None, false, &mut FlushFailure),
            1
        );
    }
}
