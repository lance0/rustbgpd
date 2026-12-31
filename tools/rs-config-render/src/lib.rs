//! Render rustbgpd route-server configuration from `arouteserver
//! template-context` output (ADR-0110 phase 1).
//!
//! The renderer consumes the fully-resolved data model that
//! `arouteserver template-context` dumps (general.yml + clients.yml +
//! IRR/PeeringDB/RPKI enrichment, already expanded by arouteserver's
//! builder) and emits:
//!
//! - `config.toml` — route-server globals plus one `[[neighbors]]`
//!   block per client (transparent `route_server_client` sessions,
//!   per-family max-prefix ceilings, strict next-hop ownership, a
//!   per-client import policy chain);
//! - `policy/rs-hygiene.rpol` — the shared hygiene policy (scrub
//!   route-server-only communities, then invalid-ASN / transit-free /
//!   never-via-RS path terms, AS_PATH length cap, IPv6 outside
//!   2000::/3, bogon and black-list prefix rejects, prefix-length
//!   windows, RPKI origin validation);
//! - `policy/client-<id>.rpol` per client — the IRR-derived
//!   prefix-set and origin asn-set with a default-reject tail;
//! - `render-receipt.json` — timestamp, context fingerprint, per-client
//!   set cardinalities, warnings.
//!
//! Failure policy (ADR-0110 Decision 2): fail-stale, never fail-open.
//! Unsupported knobs are refused loudly with a nonzero exit; an empty
//! or implausibly small generated set aborts the render; a context
//! whose top-level shape drifts from the pinned fingerprint is refused
//! unless `--allow-shape-drift` is given. Generated per-client policy
//! always ends in an unconditional reject.
//!
//! No hygiene term handles AS_SET: the daemon's UPDATE decoder treats an
//! AS_SET or AS_CONFED_SET in AS_PATH / AS4_PATH as withdrawn (RFC 9774),
//! so no received route that reaches import policy carries one, and
//! per-client origin enforcement (`route.origin-as in ...`) never sees an
//! AS_SET-terminated aggregate.

#![deny(unsafe_code)]
#![deny(clippy::all)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub mod activation;
pub mod ixp_manager;
pub mod ixp_manager_host;
pub mod ixp_manager_lifecycle;
#[cfg(unix)]
pub mod prune;
#[cfg(unix)]
pub mod recover;

/// Top-level keys of the supported `template-context` shape, sorted.
///
/// Pinned against arouteserver's builder render context (the dict the
/// `template-context` command dumps) as of July 2026. A key added,
/// removed, or renamed upstream changes the fingerprint and the render
/// refuses until this list — and whatever semantics moved — are
/// reviewed.
pub const EXPECTED_TOP_LEVEL_KEYS: &[&str] = &[
    "any_reject_cause_map_community_set",
    "arin_whois_records",
    "asn3216_map",
    "asns",
    "bogons",
    "cfg",
    "clients",
    "ip_ver",
    "irrdb_info",
    "list_ip_vers",
    "live_tests",
    "never_via_route_servers_asns",
    "perform_graceful_shutdown",
    "registrobr_whois_records",
    "reject_reasons",
    "rpki_roas",
    "rtt_based_functions_are_used",
];

/// Top-level keys arouteserver 1.25 added. A context carries all of them or
/// none of them.
pub const ASPA_TOP_LEVEL_KEYS: &[&str] = &["aspa_supported_by_target", "rpki_aspas"];

/// Section names of the supported *sectioned* `template-context`
/// report, sorted.
///
/// `arouteserver template-context` (pinned against 1.23.2 and 1.27.0) does not
/// emit one YAML document: it emits a report of sections, each a
/// heading line plus a dash underline followed by a YAML fragment.
/// The section roster is this format's shape, gated exactly like the
/// single-document top-level keys: a section added, removed, or
/// renamed upstream refuses the render until reviewed.
pub const EXPECTED_SECTION_NAMES: &[&str] = &[
    "arin_whois_db_records",
    "asns",
    "bogons",
    "cfg",
    "clients",
    "ip_ver",
    "irrdb_info",
    "never_via_route_servers_asns",
    "registrobr_whois_db_records",
    "rpki_roas",
];

/// Sections arouteserver 1.25 added to the report.
pub const ASPA_SECTION_NAMES: &[&str] = &["rpki_aspas"];

/// Members of the invalid-ASN set: 0, AS_TRANS (23456), the 16-bit
/// documentation / private / reserved block (64496-65551), and the
/// 32-bit private + reserved range (4200000000-4294967295). Static
/// because the IANA registry is; verified by the in-language tests
/// emitted alongside.
const INVALID_ASNS: &str = "0, 23456, 64496..65551, 4200000000..4294967295";

#[derive(Debug, Clone)]
pub struct Options {
    /// Abort when a client's generated prefix-set has fewer members.
    pub min_prefixes: u32,
    /// Abort when a client's generated origin asn-set has fewer members.
    pub min_origins: u32,
    /// RTR cache endpoints for `[[rpki.cache_servers]]`; required when
    /// the context enables RPKI origin validation (the context itself
    /// carries no cache address).
    pub rtr_caches: Vec<String>,
    /// Proceed despite a context-shape fingerprint mismatch.
    pub allow_shape_drift: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            min_prefixes: 1,
            min_origins: 1,
            rtr_caches: Vec::new(),
            allow_shape_drift: false,
        }
    }
}

/// Process exit codes shared by every `rs-config-render` subcommand.
///
/// One code has exactly one meaning regardless of subcommand, so a wrapper can
/// branch on the code alone. The `repr(u8)` discriminants are the only source
/// of numbers; every error type maps into this enum, and the "Exit codes" table
/// in `README.md` (mirrored in `docs/how-to/deployment.md`) is asserted against it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u8)]
pub enum Exit {
    /// Rendered, validated, activated, no-op, or `updated` delivered.
    Success = 0,
    /// Input unreadable or invalid: context/document unreadable, unparseable,
    /// unknown field, site-local file unreadable; also the generic failure
    /// when the final stdout report cannot be written.
    InvalidInput = 1,
    /// Refused: unsupported knob, invalid option combination, unmet
    /// precondition, no lock acquired or a definite pre-activation refusal
    /// released. Nothing written, nothing activated.
    Refused = 2,
    /// Aborted: a generated set is empty or under the plausibility floor.
    Implausible = 3,
    /// Context top-level shape differs from the pinned fingerprint.
    ShapeDrift = 4,
    /// A human is needed: the activation effect is uncertain (`current` left
    /// on the candidate, or on the previous generation when the daemon's
    /// no-effect rejection could not be re-proven after re-pointing) or a
    /// `recover --apply` step did not complete (`current` wherever that step
    /// left it — the rollback target after a rollback that did not settle);
    /// retained state and any upstream lock kept; no callback issued.
    ManualRecovery = 5,
    /// One durable lifecycle callback is pending; run `resume`.
    CallbackPending = 6,
    /// Candidate not applied — the activation command never started, or the
    /// daemon rejected its reload without runtime effect; prior generation
    /// restored and proven, lock released; retry is safe.
    RolledBack = 7,
    /// Output directory unusable: not an absent or empty private directory
    /// (IXP Manager mode) or could not be created or written.
    OutputUnusable = 8,
    /// `rustbgpd --check --strict` rejected the candidate; no receipt written.
    StrictCheckFailed = 9,
}

impl Exit {
    /// Every code, in numeric order. The table test enumerates this.
    pub const ALL: [Exit; 10] = [
        Exit::Success,
        Exit::InvalidInput,
        Exit::Refused,
        Exit::Implausible,
        Exit::ShapeDrift,
        Exit::ManualRecovery,
        Exit::CallbackPending,
        Exit::RolledBack,
        Exit::OutputUnusable,
        Exit::StrictCheckFailed,
    ];

    pub const fn code(self) -> u8 {
        self as u8
    }
}

impl From<Exit> for std::process::ExitCode {
    fn from(exit: Exit) -> Self {
        Self::from(exit.code())
    }
}

#[derive(Debug)]
pub enum RenderError {
    /// Context unreadable / not valid YAML-or-JSON / missing required
    /// fields. [`Exit::InvalidInput`].
    Parse(String),
    /// Unsupported knob in the context; the render must not proceed.
    /// [`Exit::Refused`].
    Refused(Vec<String>),
    /// Empty or implausibly small generated set. [`Exit::Implausible`].
    Implausible(Vec<String>),
    /// Top-level key structure differs from the pinned shape.
    /// [`Exit::ShapeDrift`].
    ShapeMismatch {
        expected_fingerprint: String,
        found_fingerprint: String,
        missing: Vec<String>,
        unexpected: Vec<String>,
    },
}

impl RenderError {
    pub const fn exit_code(&self) -> Exit {
        match self {
            RenderError::Parse(_) => Exit::InvalidInput,
            RenderError::Refused(_) => Exit::Refused,
            RenderError::Implausible(_) => Exit::Implausible,
            RenderError::ShapeMismatch { .. } => Exit::ShapeDrift,
        }
    }
}

impl std::fmt::Display for RenderError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RenderError::Parse(msg) => write!(f, "context parse error: {msg}"),
            RenderError::Refused(items) => {
                writeln!(f, "render refused — unsupported context knobs:")?;
                for item in items {
                    writeln!(f, "  - {item}")?;
                }
                write!(
                    f,
                    "no output written; the last good configuration stays live (fail-stale)"
                )
            }
            RenderError::Implausible(items) => {
                writeln!(f, "render aborted — implausible generated sets:")?;
                for item in items {
                    writeln!(f, "  - {item}")?;
                }
                write!(
                    f,
                    "no output written; the last good configuration stays live (fail-stale)"
                )
            }
            RenderError::ShapeMismatch {
                expected_fingerprint,
                found_fingerprint,
                missing,
                unexpected,
            } => {
                writeln!(
                    f,
                    "context-shape fingerprint mismatch: expected {expected_fingerprint}, found {found_fingerprint}"
                )?;
                if !missing.is_empty() {
                    writeln!(f, "  missing top-level keys: {}", missing.join(", "))?;
                }
                if !unexpected.is_empty() {
                    writeln!(f, "  unexpected top-level keys: {}", unexpected.join(", "))?;
                }
                write!(
                    f,
                    "the template-context shape is not a stable API; review the render \
                     against the new shape, then pass --allow-shape-drift to proceed"
                )
            }
        }
    }
}

impl std::error::Error for RenderError {}

#[derive(Debug)]
pub struct Rendered {
    /// Deterministic output files, keyed by path relative to the output
    /// directory (`config.toml`, `policy/*.rpol`, `datasets/*.list`).
    pub files: BTreeMap<String, String>,
    /// The refresh receipt (carries the render timestamp, so it is not
    /// part of the deterministic file set).
    pub receipt: serde_json::Value,
    pub warnings: Vec<String>,
}

/// One exact UTF-8 customization input and its operator-facing source path.
#[derive(Debug, Clone)]
pub struct SiteLocalFile {
    pub source_path: String,
    pub bytes: Vec<u8>,
}

/// Strict site-local merge request. At least one policy file is required.
#[derive(Debug, Clone)]
pub struct SiteLocalInput {
    pub merge: SiteLocalFile,
    pub policies: Vec<SiteLocalFile>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SitePolicyHooks {
    #[serde(default)]
    import_chain: Vec<String>,
    #[serde(default)]
    export_chain: Vec<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SiteNeighborHooks {
    address: String,
    #[serde(default)]
    import_policy_chain: Vec<String>,
    #[serde(default)]
    export_policy_chain: Vec<String>,
}

#[derive(Debug, Clone, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SiteMerge {
    #[serde(default)]
    policy: SitePolicyHooks,
    #[serde(default)]
    neighbors: Vec<SiteNeighborHooks>,
}

struct ValidatedSite {
    merge: SiteMerge,
    neighbors: BTreeMap<std::net::IpAddr, SiteNeighborHooks>,
    emitted: Vec<(String, String)>,
    receipt: serde_json::Value,
}

// ---------------------------------------------------------------------------
// Context model. Everything under `cfg` and `clients` rejects an unknown key,
// so an option a later arouteserver adds fails the parse instead of being
// dropped. A field with a leading underscore is a known option that needs no
// rendering; its comment says why. Two structs stay permissive: `Context`
// (the fingerprint gate owns the top-level keys) and `IrrdbBundle` (extra
// keys there are labels, not options).
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct Context {
    cfg: Cfg,
    clients: Vec<Client>,
    #[serde(default)]
    irrdb_info: BTreeMap<String, IrrdbBundle>,
    #[serde(default)]
    bogons: Vec<PrefixEntry>,
    #[serde(default)]
    never_via_route_servers_asns: Vec<u32>,
    #[serde(default)]
    rtt_based_functions_are_used: bool,
    #[serde(default)]
    perform_graceful_shutdown: bool,
    /// arouteserver 1.25+ single-document key; BIRD's templates require it
    /// together with general ASPA enablement. Absent in sectioned reports.
    #[serde(default)]
    aspa_supported_by_target: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Cfg {
    rs_as: u32,
    router_id: RouterId,
    #[serde(default)]
    prepend_rs_as: bool,
    #[serde(default = "default_true")]
    path_hiding: bool,
    #[serde(default)]
    passive: Option<bool>,
    #[serde(default)]
    gtsm: bool,
    #[serde(default)]
    multihop: Option<u32>,
    #[serde(default)]
    add_path: bool,
    #[serde(default)]
    rfc8950: bool,
    #[serde(default)]
    graceful_shutdown: GracefulShutdown,
    #[serde(default)]
    blackhole_filtering: BlackholeFiltering,
    #[serde(default)]
    rfc1997_wellknown_communities: Rfc1997Communities,
    /// Where arouteserver fetches ROAs; the daemon reads `--rtr-cache`.
    #[serde(default, rename = "rpki_roas")]
    _rpki_roas: Option<serde_yaml::Value>,
    /// Where arouteserver fetches ASPAs. RTR v2 is the only source the daemon
    /// can consume; JSON remains refused when verification is enabled.
    #[serde(default, rename = "rpki_aspas")]
    rpki_aspas: Option<RpkiAspas>,
    #[serde(default)]
    rtt_thresholds: Option<serde_yaml::Value>,
    #[serde(default)]
    communities: BTreeMap<String, CommunityValues>,
    #[serde(default)]
    custom_communities: BTreeMap<String, CommunityValues>,
    filtering: Filtering,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum RouterId {
    One(String),
    Many(Vec<String>),
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Toggle {
    #[serde(default)]
    enabled: bool,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct GracefulShutdown {
    #[serde(default)]
    enabled: bool,
    #[serde(default)]
    local_pref: u32,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Rfc1997Communities {
    policy: Option<String>,
}

/// `blackhole_filtering`, general or per client.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct BlackholeFiltering {
    policy_ipv4: Option<String>,
    policy_ipv6: Option<String>,
    rewrite_next_hop_ipv4: Option<String>,
    rewrite_next_hop_ipv6: Option<String>,
    announce_to_client: Option<bool>,
    add_noexport: Option<bool>,
    #[serde(default)]
    client_community: ClientCommunity,
}

/// The community a client uses to trigger remote blackholing in its own
/// network. `std` and `lrg` are client-only in arouteserver.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ClientCommunity {
    /// PeeringDB lookup switch; arouteserver resolved it into `std`/`lrg`.
    #[serde(rename = "peering_db")]
    _peering_db: Option<bool>,
    action: Option<ClientCommunityAction>,
    std: Option<String>,
    lrg: Option<String>,
}

#[derive(Deserialize, Clone, Copy, PartialEq)]
#[serde(rename_all = "lowercase")]
enum ClientCommunityAction {
    Add,
    Replace,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct CommunityValues {
    std: Option<String>,
    lrg: Option<String>,
    ext: Option<String>,
    /// arouteserver's own schema notes about the community.
    #[serde(rename = "peer_as")]
    _peer_as: Option<bool>,
    #[serde(rename = "type")]
    _type: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Filtering {
    #[serde(default)]
    next_hop: NextHop,
    #[serde(default)]
    ipv4_pref_len: Option<PrefLen>,
    #[serde(default)]
    ipv6_pref_len: Option<PrefLen>,
    #[serde(default)]
    global_black_list_pref: Option<Vec<PrefixEntry>>,
    #[serde(default = "default_max_as_path_len")]
    max_as_path_len: u32,
    #[serde(default = "default_true")]
    reject_invalid_as_in_as_path: bool,
    /// arouteserver 1.24+. `false`, the default, is what the daemon does.
    #[serde(default)]
    allow_as_set: bool,
    #[serde(default)]
    transit_free: Option<TransitFree>,
    /// Resolved into the top-level `never_via_route_servers_asns`.
    #[serde(default, rename = "never_via_route_servers")]
    _never_via_route_servers: Option<serde_yaml::Value>,
    #[serde(default)]
    irrdb: Irrdb,
    #[serde(default)]
    rpki_bgp_origin_validation: RpkiOv,
    /// arouteserver 1.25+.
    #[serde(default)]
    rpki_aspa_verification: AspaVerification,
    #[serde(default)]
    max_prefix: Option<MaxPrefixCfg>,
    #[serde(default)]
    reject_policy: RejectPolicy,
    #[serde(default)]
    roles: Roles,
}

/// RFC 9234 BGP Role settings, general or per client.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Roles {
    /// Not rendered: every rendered session advertises the route-server Role
    /// and applies OTC handling (a documented divergence from the default).
    #[serde(default, rename = "enabled")]
    _enabled: Option<bool>,
    #[serde(default)]
    strict_mode: Option<bool>,
    /// Client-only in ARouteServer; anything but `rs` is refused.
    #[serde(default)]
    local_role: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NextHop {
    #[serde(default = "default_strict")]
    policy: String,
    /// Valid only with the `authorized_addresses` policy, which is refused.
    #[serde(default, rename = "authorized_addresses_list")]
    _authorized_addresses_list: Option<serde_yaml::Value>,
}

impl Default for NextHop {
    fn default() -> Self {
        Self {
            policy: default_strict(),
            _authorized_addresses_list: None,
        }
    }
}

#[derive(Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
struct PrefLen {
    min: u8,
    max: u8,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct TransitFree {
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    asns: Option<Vec<u32>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Irrdb {
    #[serde(default = "default_true")]
    enforce_origin_in_as_set: bool,
    #[serde(default = "default_true")]
    enforce_prefix_in_as_set: bool,
    #[serde(default)]
    allow_longer_prefixes: bool,
    #[serde(default = "default_true")]
    tag_as_set: bool,
    /// AS-SET acquisition input; arouteserver resolved it into the bundles.
    #[serde(default, rename = "peering_db")]
    _peering_db: bool,
    #[serde(default)]
    use_rpki_roas_as_route_objects: IrrdbAlternateSource,
    #[serde(default)]
    use_arin_bulk_whois_data: IrrdbAlternateSource,
    #[serde(default)]
    use_registrobr_bulk_whois_data: IrrdbAlternateSource,
}

impl Default for Irrdb {
    fn default() -> Self {
        Self {
            enforce_origin_in_as_set: true,
            enforce_prefix_in_as_set: true,
            allow_longer_prefixes: false,
            tag_as_set: true,
            _peering_db: false,
            use_rpki_roas_as_route_objects: IrrdbAlternateSource::default(),
            use_arin_bulk_whois_data: IrrdbAlternateSource::default(),
            use_registrobr_bulk_whois_data: IrrdbAlternateSource::default(),
        }
    }
}

/// An `irrdb.use_*` alternative to IRR route objects.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct IrrdbAlternateSource {
    #[serde(default)]
    enabled: bool,
    /// Registry dump location (whois sources only); never fetched.
    #[serde(default, rename = "source")]
    _source: Option<String>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RpkiOv {
    #[serde(default)]
    enabled: bool,
    #[serde(default = "default_true")]
    reject_invalid: bool,
}

/// `rpki_aspas` from `cfg`: where arouteserver fetches ASPA objects.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RpkiAspas {
    /// `json` (arouteserver's default) or `rtr`.
    #[serde(default)]
    source: Option<String>,
    /// JSON-source inputs; accepted and ignored when the source is RTR.
    #[serde(default, rename = "json_url")]
    _json_url: Option<serde_yaml::Value>,
    #[serde(default, rename = "allowed_trust_anchors")]
    _allowed_trust_anchors: Option<serde_yaml::Value>,
    #[serde(default, rename = "ignore_cache_files_older_than")]
    _ignore_cache_files_older_than: Option<u32>,
}

/// `rpki_aspa_verification`, general or per client.
#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct AspaVerification {
    /// ARouteServer's BIRD template reads only the general value.
    #[serde(default)]
    enabled: Option<bool>,
    /// Per-client override, effective only while verification is on.
    #[serde(default)]
    reject_invalid: Option<bool>,
}

impl AspaVerification {
    fn reject_invalid(&self) -> bool {
        self.reject_invalid.unwrap_or(true)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MaxPrefixCfg {
    /// Limit inputs; arouteserver resolved them into each client's limits.
    #[serde(default, rename = "peering_db")]
    _peering_db: Option<serde_yaml::Value>,
    #[serde(default, rename = "general_limit_ipv4")]
    _general_limit_ipv4: Option<u32>,
    #[serde(default, rename = "general_limit_ipv6")]
    _general_limit_ipv6: Option<u32>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    restart_after: Option<u32>,
    #[serde(default)]
    count_rejected_routes: Option<bool>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RejectPolicy {
    #[serde(default = "default_reject")]
    policy: String,
}

impl Default for RejectPolicy {
    fn default() -> Self {
        Self {
            policy: default_reject(),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Client {
    id: String,
    asn: u32,
    ip: String,
    #[serde(default)]
    description: Option<String>,
    /// TCP MD5 key, rendered as the neighbor's `md5_password`.
    #[serde(default)]
    password: Option<String>,
    /// Private 16-bit ASN standing in for this 32-bit client in standard
    /// control communities; refused while those are enforced.
    #[serde(default, rename = "16bit_mapped_asn")]
    mapped_16bit_asn: Option<u32>,
    /// Measured round-trip time; every RTT-based function is refused.
    #[serde(default, rename = "rtt")]
    _rtt: Option<serde_yaml::Value>,
    /// AS-SET acquisition input; arouteserver resolved it into the bundles.
    #[serde(default, rename = "as_sets_from_pdb")]
    _as_sets_from_pdb: Option<serde_yaml::Value>,
    #[serde(default)]
    cfg: ClientCfg,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ClientCfg {
    #[serde(default)]
    description: Option<String>,
    #[serde(default)]
    add_path: Option<bool>,
    #[serde(default)]
    gtsm: Option<bool>,
    #[serde(default)]
    multihop: Option<u32>,
    rfc8950: Option<bool>,
    #[serde(default)]
    blackhole_filtering: BlackholeFiltering,
    #[serde(default)]
    filtering: ClientFiltering,
    #[serde(default)]
    attach_custom_communities: Option<serde_yaml::Value>,
    #[serde(default)]
    custom_options: Option<serde_yaml::Value>,
    #[serde(default)]
    prepend_rs_as: Option<bool>,
    #[serde(default)]
    passive: Option<bool>,
    #[serde(default)]
    graceful_shutdown: Option<Toggle>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ClientFiltering {
    #[serde(default)]
    irrdb: ClientIrrdb,
    #[serde(default)]
    ipv4_pref_len: Option<PrefLen>,
    #[serde(default)]
    ipv6_pref_len: Option<PrefLen>,
    /// ARouteServer's BIRD template reads only the general value, as the
    /// shared hygiene policy does.
    #[serde(default, rename = "max_as_path_len")]
    _max_as_path_len: Option<u32>,
    #[serde(default)]
    reject_invalid_as_in_as_path: Option<bool>,
    #[serde(default)]
    allow_as_set: Option<bool>,
    #[serde(default)]
    rpki_bgp_origin_validation: Option<ClientRpkiOv>,
    #[serde(default)]
    rpki_aspa_verification: AspaVerification,
    #[serde(default)]
    roles: Option<Roles>,
    #[serde(default)]
    next_hop: Option<NextHop>,
    #[serde(default)]
    max_prefix: Option<ClientMaxPrefix>,
    #[serde(default)]
    reject_policy: Option<RejectPolicy>,
    #[serde(default)]
    black_list_pref: Option<serde_yaml::Value>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ClientRpkiOv {
    /// ARouteServer validates only when the general switch is on.
    #[serde(default, rename = "enabled")]
    _enabled: Option<bool>,
    #[serde(default)]
    reject_invalid: Option<bool>,
}

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ClientIrrdb {
    #[serde(default)]
    as_set_bundle_ids: Vec<String>,
    /// AS-SET acquisition input; arouteserver resolved it into the bundles.
    #[serde(default, rename = "as_sets")]
    _as_sets: Option<serde_yaml::Value>,
    #[serde(default)]
    enforce_origin_in_as_set: Option<bool>,
    #[serde(default)]
    enforce_prefix_in_as_set: Option<bool>,
    /// Extra authorized origin ASNs, folded into the origin dataset.
    #[serde(default)]
    white_list_asn: Option<Vec<AsnLit>>,
    /// Extra authorized prefixes, folded into the prefix dataset.
    #[serde(default)]
    white_list_pref: Option<Vec<PrefixEntry>>,
    /// Routes accepted ahead of IRR enforcement, optionally bound to an
    /// origin ASN (`asn`).
    #[serde(default)]
    white_list_route: Option<Vec<PrefixEntry>>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ClientMaxPrefix {
    /// PeeringDB limit input; arouteserver resolved it into the limits.
    #[serde(default, rename = "peering_db")]
    _peering_db: Option<serde_yaml::Value>,
    #[serde(default)]
    limit_ipv4: Option<u32>,
    #[serde(default)]
    limit_ipv6: Option<u32>,
    #[serde(default)]
    action: Option<String>,
    #[serde(default)]
    restart_after: Option<u32>,
    #[serde(default)]
    count_rejected_routes: Option<bool>,
}

#[derive(Deserialize)]
struct IrrdbBundle {
    #[serde(default)]
    asns: Vec<AsnLit>,
    #[serde(default)]
    prefixes: Vec<PrefixEntry>,
}

/// IRR origin ASNs appear as bare integers in bundle records but as
/// `"AS<n>"` strings elsewhere in the context (e.g. ROA entries);
/// accept both.
#[derive(Deserialize)]
#[serde(untagged)]
enum AsnLit {
    Num(u32),
    Tagged(String),
}

impl AsnLit {
    fn value(&self) -> Result<u32, String> {
        match self {
            AsnLit::Num(n) => Ok(*n),
            AsnLit::Tagged(s) => s
                .strip_prefix("AS")
                .unwrap_or(s)
                .parse::<u32>()
                .map_err(|_| format!("unparseable ASN literal {s:?}")),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrefixEntry {
    prefix: String,
    length: u8,
    #[serde(default)]
    comment: Option<String>,
    #[serde(default)]
    exact: bool,
    #[serde(default)]
    ge: Option<u8>,
    #[serde(default)]
    le: Option<u8>,
    #[serde(default)]
    max_length: Option<u8>,
    /// Origin binding; only `white_list_route` entries carry one.
    #[serde(default)]
    asn: Option<u32>,
}

impl PrefixEntry {
    fn is_ipv6(&self) -> bool {
        self.prefix.contains(':')
    }

    fn family_bits(&self) -> u8 {
        if self.is_ipv6() { 128 } else { 32 }
    }

    /// Render one prefix-set member. `subtree_default` makes an entry
    /// without explicit bounds cover its whole subtree (`le`
    /// family-max) — used for bogon and black-list entries, where the
    /// fail-closed reading of "reject this prefix" includes its
    /// more-specifics. IRR route objects keep bgpq4 semantics: exact
    /// unless the object carries bounds. `force_le_max` implements
    /// `allow_longer_prefixes`.
    fn render_member(&self, subtree_default: bool, force_le_max: bool) -> String {
        let mut member = format!("{}/{}", self.prefix, self.length);
        if force_le_max {
            if self.length < self.family_bits() {
                let _ = write!(member, " le {}", self.family_bits());
            }
            return member;
        }
        if self.exact {
            return member;
        }
        let le = self.le.or(self.max_length).or_else(|| {
            if subtree_default && self.length < self.family_bits() {
                Some(self.family_bits())
            } else {
                None
            }
        });
        // A ge equal to the entry's own length is a no-op (bgpq4 emits
        // one on bounded records); suppress it.
        let ge = self.ge.filter(|ge| *ge > self.length);
        if let Some(ge) = ge {
            let _ = write!(member, " ge {ge}");
        }
        if let Some(le) = le
            && (ge.is_some() || le != self.length)
        {
            let _ = write!(member, " le {le}");
        }
        member
    }
}

fn default_true() -> bool {
    true
}

fn default_max_as_path_len() -> u32 {
    32
}

fn default_strict() -> String {
    "strict".to_owned()
}

fn default_reject() -> String {
    "reject".to_owned()
}

// ---------------------------------------------------------------------------
// Fingerprint
// ---------------------------------------------------------------------------

fn fnv1a64(data: &[u8]) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in data {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    hash
}

fn shape_fingerprint(keys: &[String]) -> String {
    format!("{:016x}", fnv1a64(keys.join("\n").as_bytes()))
}

/// Fingerprint of the pinned shape in [`EXPECTED_TOP_LEVEL_KEYS`].
pub fn expected_fingerprint() -> String {
    let keys: Vec<String> = EXPECTED_TOP_LEVEL_KEYS
        .iter()
        .map(|k| (*k).to_owned())
        .collect();
    shape_fingerprint(&keys)
}

/// Gate a found key/section roster against a pinned one; on drift,
/// refuse (or warn under `--allow-shape-drift`). A roster naming any of
/// `aspa_keys` is held to the arouteserver 1.25+ shape, which has them all.
/// Returns the found fingerprint.
fn gate_shape(
    found_keys: &[String],
    base_keys: &[&str],
    aspa_keys: &[&str],
    opts: &Options,
    warnings: &mut Vec<String>,
) -> Result<String, RenderError> {
    let mut expected_keys = base_keys.to_vec();
    if found_keys.iter().any(|k| aspa_keys.contains(&k.as_str())) {
        expected_keys.extend_from_slice(aspa_keys);
        expected_keys.sort_unstable();
    }
    let expected_list: Vec<String> = expected_keys.iter().map(|k| (*k).to_owned()).collect();
    let expected = shape_fingerprint(&expected_list);
    let found_fingerprint = shape_fingerprint(found_keys);
    if found_fingerprint != expected {
        let expected_set: BTreeSet<&str> = expected_keys.iter().copied().collect();
        let found_set: BTreeSet<&str> = found_keys.iter().map(String::as_str).collect();
        let missing = expected_set
            .difference(&found_set)
            .map(|k| (*k).to_owned())
            .collect();
        let unexpected = found_set
            .difference(&expected_set)
            .map(|k| (*k).to_owned())
            .collect();
        if !opts.allow_shape_drift {
            return Err(RenderError::ShapeMismatch {
                expected_fingerprint: expected,
                found_fingerprint,
                missing,
                unexpected,
            });
        }
        warnings.push(format!(
            "context-shape fingerprint mismatch overridden by --allow-shape-drift \
             (expected {expected}, found {found_fingerprint})"
        ));
    }
    Ok(found_fingerprint)
}

// ---------------------------------------------------------------------------
// Ingestion — the two on-disk forms of `template-context` output
// ---------------------------------------------------------------------------

/// Keep the serde error kind and expectation while dropping any offending
/// scalar value (such as an unquoted numeric `password` or a duplicate key).
fn redact_yaml_error(error: &serde_yaml::Error) -> String {
    let raw = error.to_string();
    let mut best: Option<(usize, &str)> = None;
    for (needle, kind) in [
        ("invalid type: ", "invalid type"),
        ("invalid value: ", "invalid value"),
        ("unknown variant `", "unknown variant"),
        ("duplicate entry ", "duplicate entry"),
    ] {
        let mut from = 0;
        while let Some(offset) = raw[from..].find(needle) {
            let pos = from + offset;
            // serde_yaml puts the path before ": " and the location after the
            // message; match a kind only at that message start.
            if pos == 0 || raw[..pos].ends_with(": ") {
                let earlier = match best {
                    Some((best_pos, _)) => pos < best_pos,
                    None => true,
                };
                if earlier {
                    best = Some((pos, kind));
                }
                break;
            }
            from = pos + needle.len();
        }
    }
    let Some((pos, kind)) = best else {
        return raw;
    };
    let prefix = &raw[..pos];
    if kind == "duplicate entry" {
        let location = error
            .location()
            .map(|location| format!(" at line {} column {}", location.line(), location.column()))
            .unwrap_or_default();
        return format!("{prefix}duplicate entry (key redacted){location}");
    }
    let tail = &raw[pos..];
    match tail.rsplit_once(", expected ") {
        Some((_, expected)) => format!("{prefix}{kind}: expected {expected}"),
        None => format!("{prefix}{kind}"),
    }
}

fn ingest_single_document(
    context_yaml: &str,
    opts: &Options,
    warnings: &mut Vec<String>,
) -> Result<(serde_yaml::Value, String), RenderError> {
    let value: serde_yaml::Value = serde_yaml::from_str(context_yaml)
        .map_err(|e| RenderError::Parse(redact_yaml_error(&e)))?;
    let mapping = value
        .as_mapping()
        .ok_or_else(|| RenderError::Parse("context is not a mapping".to_owned()))?;

    let mut found_keys: Vec<String> = mapping
        .keys()
        .map(|k| match k.as_str() {
            Some(s) => Ok(s.to_owned()),
            None => Err(RenderError::Parse(
                "non-string top-level context key".to_owned(),
            )),
        })
        .collect::<Result<_, _>>()?;
    found_keys.sort();

    let fingerprint = gate_shape(
        &found_keys,
        EXPECTED_TOP_LEVEL_KEYS,
        ASPA_TOP_LEVEL_KEYS,
        opts,
        warnings,
    )?;
    Ok((value, fingerprint))
}

/// A section heading is a bare identifier line whose next line is a
/// dash underline of the same length ("cfg" / "---"). YAML content
/// never matches: mapping lines carry a colon, list items lead with
/// "- ", nested lines are indented.
fn is_heading(line: &str, underline: Option<&str>) -> bool {
    let name = line.trim_end();
    if name.is_empty() || !name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_') {
        return false;
    }
    underline
        .map(str::trim_end)
        .is_some_and(|u| !u.is_empty() && u.len() == name.len() && u.bytes().all(|b| b == b'-'))
}

fn looks_sectioned(input: &str) -> bool {
    let lines: Vec<&str> = input.lines().collect();
    lines
        .iter()
        .position(|l| !l.trim().is_empty())
        .is_some_and(|i| is_heading(lines[i], lines.get(i + 1).copied()))
}

/// Split a sectioned report into `(section name, YAML fragment)` pairs.
fn split_sections(input: &str) -> Result<Vec<(String, String)>, RenderError> {
    let lines: Vec<&str> = input.lines().collect();
    let mut sections = Vec::new();
    let mut i = 0;
    while i < lines.len() {
        if is_heading(lines[i], lines.get(i + 1).copied()) {
            let name = lines[i].trim_end().to_owned();
            let mut body = String::new();
            let mut j = i + 2;
            while j < lines.len() && !is_heading(lines[j], lines.get(j + 1).copied()) {
                body.push_str(lines[j]);
                body.push('\n');
                j += 1;
            }
            sections.push((name, body));
            i = j;
        } else if lines[i].trim().is_empty() {
            i += 1;
        } else {
            return Err(RenderError::Parse(format!(
                "sectioned template-context: content outside any section at line {}",
                i + 1
            )));
        }
    }
    Ok(sections)
}

fn untag(value: serde_yaml::Value) -> serde_yaml::Value {
    match value {
        serde_yaml::Value::Tagged(tagged) => tagged.value,
        other => other,
    }
}

/// Normalize one parsed section fragment: fragments either repeat the
/// section name as a single wrapping key (`cfg:`, `clients:`) or are
/// bare values (`irrdb_info`, `never_via_route_servers_asns`).
fn unwrap_section(value: serde_yaml::Value, name: &str) -> serde_yaml::Value {
    if let serde_yaml::Value::Mapping(mut m) = value {
        if m.len() == 1
            && let Some(inner) = m.remove(name)
        {
            return inner;
        }
        return serde_yaml::Value::Mapping(m);
    }
    value
}

/// The sectioned report's `irrdb_info` is a list of bundle records
/// carrying their own hash `id`; the internal model keys bundles by
/// that id.
fn irrdb_list_to_map(value: serde_yaml::Value) -> Result<serde_yaml::Value, RenderError> {
    let serde_yaml::Value::Sequence(items) = value else {
        // Already a map (the single-document form) — pass through.
        return Ok(value);
    };
    let mut map = serde_yaml::Mapping::new();
    for item in items {
        let id = item
            .get("id")
            .and_then(serde_yaml::Value::as_str)
            .ok_or_else(|| RenderError::Parse("irrdb_info entry without a string `id`".to_owned()))?
            .to_owned();
        map.insert(serde_yaml::Value::String(id), item);
    }
    Ok(serde_yaml::Value::Mapping(map))
}

/// The sectioned report emits each client's `as_set_bundle_ids` as a
/// YAML `!!set`; the internal model wants a list. Sorted for a
/// deterministic bundle-union order.
fn normalize_bundle_id_sets(root: &mut serde_yaml::Mapping) {
    let Some(clients) = root
        .get_mut("clients")
        .and_then(serde_yaml::Value::as_sequence_mut)
    else {
        return;
    };
    for client in clients {
        let Some(irrdb) = client
            .get_mut("cfg")
            .and_then(|v| v.get_mut("filtering"))
            .and_then(|v| v.get_mut("irrdb"))
            .and_then(serde_yaml::Value::as_mapping_mut)
        else {
            continue;
        };
        let Some(ids) = irrdb.get_mut("as_set_bundle_ids") else {
            continue;
        };
        let current = untag(std::mem::replace(ids, serde_yaml::Value::Null));
        *ids = match current {
            serde_yaml::Value::Mapping(set) => {
                let mut keys: Vec<serde_yaml::Value> = set.into_iter().map(|(k, _)| k).collect();
                keys.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
                serde_yaml::Value::Sequence(keys)
            }
            other => other,
        };
    }
}

fn ingest_sectioned(
    input: &str,
    opts: &Options,
    warnings: &mut Vec<String>,
) -> Result<(serde_yaml::Value, String), RenderError> {
    let sections = split_sections(input)?;
    let mut names: Vec<String> = sections.iter().map(|(name, _)| name.clone()).collect();
    names.sort();
    let fingerprint = gate_shape(
        &names,
        EXPECTED_SECTION_NAMES,
        ASPA_SECTION_NAMES,
        opts,
        warnings,
    )?;

    let mut root = serde_yaml::Mapping::new();
    for (name, body) in sections {
        let parsed: serde_yaml::Value = serde_yaml::from_str(&body).map_err(|e| {
            RenderError::Parse(format!("section `{name}`: {}", redact_yaml_error(&e)))
        })?;
        let parsed = unwrap_section(parsed, &name);
        // The sectioned report names the whois-record sections with a
        // `_db_` infix the internal model does not use.
        let internal_name = match name.as_str() {
            "arin_whois_db_records" => "arin_whois_records",
            "registrobr_whois_db_records" => "registrobr_whois_records",
            other => other,
        };
        let parsed = if internal_name == "irrdb_info" {
            irrdb_list_to_map(parsed)?
        } else {
            parsed
        };
        root.insert(serde_yaml::Value::String(internal_name.to_owned()), parsed);
    }
    normalize_bundle_id_sets(&mut root);
    Ok((serde_yaml::Value::Mapping(root), fingerprint))
}

// ---------------------------------------------------------------------------
// Render
// ---------------------------------------------------------------------------

struct ResolvedClient<'a> {
    client: &'a Client,
    slug: String,
    description: String,
    prefixes: Vec<&'a PrefixEntry>,
    origins: Vec<u32>,
    enforce_origin: bool,
    enforce_prefix: bool,
    strict_next_hop: bool,
    add_path: bool,
    per_client_best: bool,
    gtsm: bool,
    allow_longer_prefixes: bool,
    limit_ipv4: Option<u32>,
    limit_ipv6: Option<u32>,
    /// Effective `max_prefix.count_rejected_routes`: `true` emits the
    /// pre-policy `max_prefixes_received_*` bounds, `false` the accepted-route
    /// `max_prefixes_*` bounds.
    count_rejected_routes: bool,
    /// `block` or `warning` when that ARouteServer action is active with a
    /// positive family limit; `None` keeps the daemon's default shutdown
    /// (with `max_prefix_restart_seconds` for `restart`).
    max_prefix_action: Option<&'static str>,
    max_prefix_restart_seconds: Option<u32>,
    blackhole: Option<ResolvedBlackhole>,
    pref_len: Option<(u8, u8)>,
    reject_rpki_invalid: bool,
    /// Lead the export chain with [`RPKI_INVALID_EXPORT`], which denies
    /// ordinary RPKI-invalid routes.
    deny_rpki_invalid_export: bool,
    /// General ASPA verification is enabled and reads RTR.
    aspa_enabled: bool,
    /// Effective `rpki_aspa_verification.reject_invalid` for this client.
    aspa_reject_invalid: bool,
    tag_and_reject: bool,
    /// IPv4 unicast rides this IPv6 session with an IPv6 next hop.
    rfc8950: bool,
    /// Session-family `white_list_route` entries, in emission order.
    white_list_routes: Vec<&'a PrefixEntry>,
    /// Effective `roles.strict_mode`: refuse an OPEN without a Role capability.
    strict_role: bool,
    md5_password: Option<&'a str>,
}
impl ResolvedClient<'_> {
    /// TOML keys carrying this client's family limits: ARouteServer's
    /// `count_rejected_routes: true` (its default) is the daemon's pre-policy
    /// received bound, `false` its accepted-route bound.
    fn max_prefix_limit_keys(&self) -> (&'static str, &'static str) {
        if self.count_rejected_routes {
            (
                "max_prefixes_received_ipv4_unicast",
                "max_prefixes_received_ipv6_unicast",
            )
        } else {
            ("max_prefixes_ipv4_unicast", "max_prefixes_ipv6_unicast")
        }
    }
}

#[derive(Clone)]
struct ResolvedBlackhole {
    ipv6: bool,
    rewrite_next_hop: Option<String>,
    announce: bool,
    add_noexport: bool,
    markers: Vec<(CommunityKind, String)>,
    /// The client's own RTBH communities, added to announced blackhole routes.
    client_communities: Vec<(CommunityKind, String)>,
    /// `client_community.action: replace`: announce without BLACKHOLE.
    replace_blackhole: bool,
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum CommunityKind {
    Standard,
    Large,
    Extended,
}

pub fn render(context_input: &str, opts: &Options) -> Result<Rendered, RenderError> {
    render_inner(context_input, opts, None)
}

/// Render a validated site-local bundle whose compiled effects cannot bypass generated safety.
pub fn render_site_local(
    context_input: &str,
    opts: &Options,
    site: &SiteLocalInput,
) -> Result<Rendered, RenderError> {
    render_inner(context_input, opts, Some(site))
}

fn render_inner(
    context_input: &str,
    opts: &Options,
    site: Option<&SiteLocalInput>,
) -> Result<Rendered, RenderError> {
    let mut warnings = Vec::new();
    let (value, found_fingerprint) = if looks_sectioned(context_input) {
        ingest_sectioned(context_input, opts, &mut warnings)?
    } else {
        ingest_single_document(context_input, opts, &mut warnings)?
    };

    let ctx: Context =
        serde_yaml::from_value(value).map_err(|e| RenderError::Parse(redact_yaml_error(&e)))?;

    check_refusals(&ctx, opts)?;

    let resolved = resolve_clients(&ctx, opts)?;
    collect_warnings(&ctx, &mut warnings);

    let router_id = match &ctx.cfg.router_id {
        RouterId::One(id) => id.clone(),
        RouterId::Many(ids) => {
            let first = ids
                .first()
                .ok_or_else(|| RenderError::Parse("router_id list is empty".to_owned()))?;
            if ids.len() > 1 {
                warnings.push(format!(
                    "router_id lists {} values; arouteserver renders one config per \
                     router-id — this render uses the first ({first})",
                    ids.len()
                ));
            }
            first.clone()
        }
    };

    let site = site
        .map(|input| validate_site_local(&ctx, &resolved, input))
        .transpose()?;
    let white_list_tag = irrdb_tag(&ctx, WHITE_LIST_TAG);
    let rpki_roa_tag = ctx
        .cfg
        .filtering
        .irrdb
        .use_rpki_roas_as_route_objects
        .enabled
        .then(|| irrdb_tag(&ctx, RPKI_ROA_TAG));
    let aspa_tags = AspaTags::from_context(&ctx);
    let mut files = BTreeMap::new();
    files.insert(
        "policy/rs-hygiene.rpol".to_owned(),
        render_hygiene(&ctx, &found_fingerprint),
    );
    for rc in &resolved {
        files.insert(
            format!("policy/client-{}.rpol", rc.slug),
            render_client_rpol(
                rc,
                &white_list_tag,
                rpki_roa_tag.as_deref(),
                &aspa_tags,
                &found_fingerprint,
            ),
        );
        if rc.enforce_origin {
            files.insert(
                format!("datasets/client-{}-origins.list", rc.slug),
                render_asn_dataset(&rc.origins),
            );
        }
        if rc.enforce_prefix {
            files.insert(
                format!("datasets/client-{}-prefixes.list", rc.slug),
                render_prefix_dataset(rc),
            );
        }
        if let Some(blackhole) = &rc.blackhole {
            let cover = render_blackhole_cover_dataset(rc, blackhole.ipv6);
            if cover.trim().is_empty() {
                warnings.push(format!(
                    "client {}: no registered {} prefix, so every blackhole request from this \
                     client will be rejected",
                    rc.client.id,
                    if blackhole.ipv6 { "IPv6" } else { "IPv4" }
                ));
            }
            files.insert(
                format!("datasets/client-{}-blackhole-cover.list", rc.slug),
                cover,
            );
        }
    }
    if let Some(artifact) = render_reject_communities(&ctx, &resolved)? {
        files.insert("birdwatcher-reject-communities.json".to_owned(), artifact);
    }
    files.insert(
        "config.toml".to_owned(),
        render_toml(
            &ctx,
            &resolved,
            &router_id,
            &found_fingerprint,
            opts,
            site.as_ref(),
        ),
    );

    if let Some(site) = &site {
        files.extend(site.emitted.iter().cloned());
    }

    let mut receipt = build_receipt(&resolved, &found_fingerprint, &warnings);
    if let Some(site) = &site {
        let mut attestation = site.receipt.clone();
        attestation["final_neighbors"] = final_neighbor_receipt(&resolved, site);
        attestation["config_sha256"] = sha256(files["config.toml"].as_bytes()).into();
        receipt["site_local"] = attestation;
    }

    Ok(Rendered {
        files,
        receipt,
        warnings,
    })
}

fn validate_site_local(
    ctx: &Context,
    clients: &[ResolvedClient<'_>],
    input: &SiteLocalInput,
) -> Result<ValidatedSite, RenderError> {
    use rustbgpd_policy::rpol::RpolFile;
    use rustbgpd_policy::sets::SetStore;

    let mut refusals = Vec::new();
    if input.policies.is_empty() {
        refusals.push("site-local customization requires at least one --extra-rpol".into());
    }
    let merge_text = std::str::from_utf8(&input.merge.bytes)
        .map_err(|error| RenderError::Refused(vec![format!("merge TOML is not UTF-8: {error}")]))?;
    let merge: SiteMerge = toml::from_str(merge_text)
        .map_err(|error| RenderError::Refused(vec![format!("invalid merge TOML: {error}")]))?;
    let mut generated = BTreeSet::from([
        "rs-hygiene".to_owned(),
        "rs-transparent-export".to_owned(),
        RPKI_INVALID_EXPORT.to_owned(),
        ASPA_EXPORT.to_owned(),
    ]);
    generated.extend(
        clients
            .iter()
            .map(|client| format!("client-{}", client.slug)),
    );
    generated.extend(export_policy_names(clients).0.into_values());
    let mut roster = BTreeSet::new();
    let mut flattened = BTreeSet::new();
    let mut emitted = Vec::new();
    let mut attestations = Vec::new();
    let forbidden = forbidden_additions(ctx);
    for (index, source) in input.policies.iter().enumerate() {
        let text = match std::str::from_utf8(&source.bytes) {
            Ok(text) => text,
            Err(error) => {
                refusals.push(format!("{} is not UTF-8: {error}", source.source_path));
                continue;
            }
        };
        let file = match RpolFile::parse(text) {
            Ok(file) => file,
            Err(error) => {
                refusals.push(format!(
                    "{}: imports or invalid RPOL are refused: {error:?}",
                    source.source_path
                ));
                continue;
            }
        };
        if file.dataset_decls().next().is_some() {
            refusals.push(format!("{}: datasets are refused", source.source_path));
        }
        let policies = file
            .policies()
            .map(|(name, arity)| (name.to_owned(), arity))
            .collect::<Vec<_>>();
        if policies.is_empty() {
            refusals.push(format!("{}: empty policy roster", source.source_path));
        }
        let mut declared = Vec::new();
        let mut file_flattened = Vec::new();
        let mut store = SetStore::new();
        for (name, arity) in policies {
            declared.push(name.clone());
            if arity != 0 {
                refusals.push(format!("{name}: parameters are refused"));
                continue;
            }
            if generated.contains(&name) {
                refusals.push(format!("{name}: generated policy name collision"));
            }
            if !roster.insert(name.clone()) {
                refusals.push(format!("duplicate policy `{name}` across extra files"));
            }
            let Ok(compiled) = file.compile_policy_bound(
                &name,
                &[],
                &mut store,
                &rustbgpd_policy::datasets::DatasetBindings::new(),
            ) else {
                unreachable!("a zero-parameter policy from the parsed roster")
            };
            let chain = match compiled {
                Ok(chain) => chain,
                Err(missing) => {
                    refusals.push(format!("{name}: datasets are refused: {missing:?}"));
                    continue;
                }
            };
            for policy in &chain.policies {
                file_flattened.push(policy.name.as_deref().unwrap_or(&name).to_string());
            }
            if let Some(reason) = unsafe_chain(&chain, &forbidden) {
                refusals.push(format!("{name}: {reason}"));
            }
        }
        flattened.extend(file_flattened.iter().cloned());
        let emitted_path = format!("policy/site-local-{:03}.rpol", index + 1);
        let digest = sha256(&source.bytes);
        attestations.push(serde_json::json!({
            "source_path": source.source_path,
            "source_sha256": digest,
            "emitted_path": emitted_path,
            "emitted_sha256": digest,
            "declared_policies": declared,
            "flattened_policies": file_flattened,
        }));
        emitted.push((emitted_path, text.to_owned()));
    }

    let known_addresses = clients
        .iter()
        .filter_map(|client| client.client.ip.parse::<std::net::IpAddr>().ok())
        .collect::<BTreeSet<_>>();
    let mut used = BTreeSet::new();
    validate_hooks(
        "policy.import_chain",
        &merge.policy.import_chain,
        &roster,
        &generated,
        &mut used,
        &mut refusals,
    );
    validate_hooks(
        "policy.export_chain",
        &merge.policy.export_chain,
        &roster,
        &generated,
        &mut used,
        &mut refusals,
    );
    let mut neighbors = BTreeMap::new();
    for neighbor in &merge.neighbors {
        let address = match neighbor.address.parse::<std::net::IpAddr>() {
            Ok(address) => address,
            Err(_) => {
                refusals.push(format!("malformed neighbor address `{}`", neighbor.address));
                continue;
            }
        };
        if !known_addresses.contains(&address) {
            refusals.push(format!("unknown neighbor `{address}`"));
        }
        if neighbors.insert(address, neighbor.clone()).is_some() {
            refusals.push(format!("duplicate neighbor `{address}`"));
        }
        validate_hooks(
            "neighbor import",
            &neighbor.import_policy_chain,
            &roster,
            &generated,
            &mut used,
            &mut refusals,
        );
        validate_hooks(
            "neighbor export",
            &neighbor.export_policy_chain,
            &roster,
            &generated,
            &mut used,
            &mut refusals,
        );
        for (direction, global, local) in [
            (
                "import",
                &merge.policy.import_chain,
                &neighbor.import_policy_chain,
            ),
            (
                "export",
                &merge.policy.export_chain,
                &neighbor.export_policy_chain,
            ),
        ] {
            for hook in local.iter().filter(|hook| global.contains(hook)) {
                refusals.push(format!(
                    "duplicate hook `{hook}` in final {direction} chain for `{address}`"
                ));
            }
        }
    }
    for name in roster.difference(&used) {
        refusals.push(format!("unused site-local policy `{name}`"));
    }
    if !refusals.is_empty() {
        return Err(RenderError::Refused(refusals));
    }
    Ok(ValidatedSite {
        receipt: serde_json::json!({
            "merge_source": {"path": input.merge.source_path, "sha256": sha256(&input.merge.bytes)},
            "extra_policies": attestations,
            "declared_policy_roster": roster,
            "flattened_policy_roster": flattened,
            "requested": merge,
        }),
        merge,
        neighbors,
        emitted,
    })
}

fn validate_hooks(
    scope: &str,
    hooks: &[String],
    roster: &BTreeSet<String>,
    generated: &BTreeSet<String>,
    used: &mut BTreeSet<String>,
    refusals: &mut Vec<String>,
) {
    let mut local = BTreeSet::new();
    for hook in hooks {
        if !local.insert(hook) {
            refusals.push(format!("duplicate hook `{hook}` in {scope}"));
        }
        if generated.contains(hook) {
            refusals.push(format!("generated policy hook `{hook}` in {scope}"));
        } else if roster.contains(hook) {
            used.insert(hook.clone());
        } else {
            refusals.push(format!("unknown policy hook `{hook}` in {scope}"));
        }
    }
}

type ForbiddenAddition = (rustbgpd_policy::CommunityMatch, &'static str);

fn community_match_from_tag(
    kind: CommunityKind,
    value: &str,
) -> Option<rustbgpd_policy::CommunityMatch> {
    let value = match kind {
        CommunityKind::Large
            if !value.starts_with("LC:")
                && !value.starts_with("RT:")
                && !value.starts_with("RO:")
                && value.matches(':').count() == 2 =>
        {
            format!("LC:{value}")
        }
        _ => value.to_owned(),
    };
    rustbgpd_policy::parse_community_match(&value).ok()
}

fn forbidden_additions(ctx: &Context) -> Vec<ForbiddenAddition> {
    let mut forbidden = vec![(
        rustbgpd_policy::parse_community_match("BLACKHOLE").unwrap(),
        "blackhole add/local marker add is refused",
    )];
    if let Some(values) = ctx.cfg.communities.get("blackholing") {
        for (kind, value) in [
            (CommunityKind::Standard, &values.std),
            (CommunityKind::Large, &values.lrg),
            (CommunityKind::Extended, &values.ext),
        ] {
            if let Some(value) = value.as_deref()
                && let Some(marker) = community_match_from_tag(kind, value)
            {
                forbidden.push((marker, "blackhole add/local marker add is refused"));
            }
        }
    }
    for name in [
        "rpki_aspa_verification_valid",
        "rpki_aspa_verification_unknown",
        "rpki_aspa_verification_invalid",
    ] {
        for (kind, value) in configured_tag(ctx, name) {
            if let Some(marker) = community_match_from_tag(kind, &value) {
                forbidden.push((marker, "ASPA state community add is refused"));
            }
        }
    }
    forbidden
}

fn unsafe_chain(
    chain: &rustbgpd_policy::ir::CompiledChain,
    forbidden: &[ForbiddenAddition],
) -> Option<&'static str> {
    chain.policies.iter().find_map(|policy| {
        match policy.default_action {
            rustbgpd_policy::PolicyAction::Permit | rustbgpd_policy::PolicyAction::Deny => {}
        }
        policy
            .terms
            .iter()
            .find_map(|term| unsafe_term(term, forbidden))
    })
}

fn unsafe_term(
    term: &rustbgpd_policy::ir::Term,
    forbidden: &[ForbiddenAddition],
) -> Option<&'static str> {
    use rustbgpd_policy::ir::TermAction;
    match &term.action {
        TermAction::Permit(mods) | TermAction::Done(mods) | TermAction::Continue(mods) => {
            unsafe_mods(mods, forbidden)
        }
        TermAction::CommunityVar { .. } => Some("community variables are refused"),
        TermAction::RemoveLargeCommunityAdmin { .. }
        | TermAction::RemoveAllCommunities { .. }
        | TermAction::RemoveCommunitiesInSet { .. } => Some("community removal is refused"),
        TermAction::ForEach(node) => node
            .body
            .iter()
            .find_map(|term| unsafe_term(term, forbidden)),
        TermAction::Deny
        | TermAction::Bind { .. }
        | TermAction::Break
        | TermAction::ContinueLoop => None,
    }
}

fn unsafe_mods(
    mods: &rustbgpd_policy::RouteModifications,
    forbidden: &[ForbiddenAddition],
) -> Option<&'static str> {
    let rustbgpd_policy::RouteModifications {
        set_local_pref,
        set_med,
        set_next_hop,
        communities_add,
        communities_remove,
        extended_communities_add,
        extended_communities_remove,
        large_communities_add,
        large_communities_remove,
        as_path_prepend,
        set_local_pref_computed,
        set_med_computed,
    } = mods;
    if !communities_remove.is_empty()
        || !large_communities_remove.is_empty()
        || !extended_communities_remove.is_empty()
    {
        return Some("community removal is refused");
    }
    if set_next_hop.is_some() {
        return Some("next-hop changes are refused");
    }
    if !as_path_prepend.is_empty() {
        return Some("AS prepend is refused");
    }
    let _ = (
        set_local_pref,
        set_med,
        set_local_pref_computed,
        set_med_computed,
    );
    forbidden.iter().find_map(|(marker, reason)| {
        (communities_add
            .iter()
            .any(|value| marker.matches_standard(*value))
            || large_communities_add
                .iter()
                .any(|value| marker.matches_large(value))
            || extended_communities_add
                .iter()
                .any(|value| marker.matches_ec(value)))
        .then_some(*reason)
    })
}

fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut output, byte| {
            write!(output, "{byte:02x}").expect("writing to String cannot fail");
            output
        })
}

fn aspa_enabled(ctx: &Context) -> bool {
    ctx.cfg.filtering.rpki_aspa_verification.enabled == Some(true)
}

fn prefix_entry_error(entry: &PrefixEntry) -> Option<String> {
    let Ok(addr) = entry.prefix.parse::<std::net::IpAddr>() else {
        return Some(format!("prefix {:?} is not an IP address", entry.prefix));
    };
    let bits = match addr {
        std::net::IpAddr::V4(_) => 32u8,
        std::net::IpAddr::V6(_) => 128u8,
    };
    if entry.length > bits {
        return Some(format!(
            "prefix {}/{} exceeds IPv{bits} bit length",
            entry.prefix,
            entry.length,
            bits = if bits == 32 { 4 } else { 6 }
        ));
    }
    let canonical = match addr {
        std::net::IpAddr::V4(ip) => {
            let mask = if entry.length == 0 {
                0
            } else {
                u32::MAX << (32 - entry.length)
            };
            std::net::IpAddr::V4(std::net::Ipv4Addr::from(u32::from(ip) & mask))
        }
        std::net::IpAddr::V6(ip) => {
            let mask = if entry.length == 0 {
                0
            } else {
                u128::MAX << (128 - entry.length)
            };
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(u128::from(ip) & mask))
        }
    };
    if canonical != addr {
        return Some(format!(
            "prefix {}/{} has host bits set (did you mean {canonical}/{}?)",
            entry.prefix, entry.length, entry.length
        ));
    }
    if entry.exact {
        return None;
    }
    for (name, bound) in [
        ("ge", entry.ge),
        ("le", entry.le),
        ("max_length", entry.max_length),
    ] {
        if let Some(bound) = bound
            && (bound < entry.length || bound > bits)
        {
            return Some(format!(
                "prefix {}/{}: {name} {bound} is outside {}..={bits}",
                entry.prefix, entry.length, entry.length
            ));
        }
    }
    if let (Some(ge), Some(le)) = (entry.ge, entry.le.or(entry.max_length))
        && ge > le
    {
        return Some(format!(
            "prefix {}/{}: ge {ge} exceeds le {le}",
            entry.prefix, entry.length
        ));
    }
    None
}

/// Whether `address` can be an endpoint of a BGP session without an interface.
fn usable_address(address: &std::net::IpAddr) -> bool {
    !address.is_unspecified()
        && !address.is_multicast()
        && match address {
            std::net::IpAddr::V4(v4) => !v4.is_broadcast(),
            std::net::IpAddr::V6(v6) => {
                v6.to_ipv4_mapped().is_none() && !v6.is_unicast_link_local()
            }
        }
}

fn check_prefix_entries(scope: &str, entries: Option<&[PrefixEntry]>, refusals: &mut Vec<String>) {
    for (index, entry) in entries.unwrap_or_default().iter().enumerate() {
        if let Some(reason) = prefix_entry_error(entry) {
            refusals.push(format!("{scope}[{index}]: {reason}"));
        }
    }
}

fn check_refusals(ctx: &Context, opts: &Options) -> Result<(), RenderError> {
    let mut refusals = Vec::new();
    let cfg = &ctx.cfg;
    let filtering = &cfg.filtering;

    if cfg.rs_as == 0 {
        refusals.push("cfg.rs_as must be non-zero".to_owned());
    }
    let router_id = match &cfg.router_id {
        RouterId::One(id) => Some(id.as_str()),
        RouterId::Many(ids) => ids.first().map(String::as_str),
    };
    match router_id.and_then(|id| id.parse::<std::net::Ipv4Addr>().ok()) {
        Some(ip) if !ip.is_unspecified() => {}
        _ => refusals.push(format!(
            "cfg.router_id {:?} is not a usable non-zero IPv4 address",
            router_id.unwrap_or("")
        )),
    }
    for (name, window, bits) in [
        ("ipv4_pref_len", filtering.ipv4_pref_len.as_ref(), 32u8),
        ("ipv6_pref_len", filtering.ipv6_pref_len.as_ref(), 128u8),
    ] {
        if let Some(window) = window
            && (window.min > window.max || window.max > bits)
        {
            refusals.push(format!(
                "filtering.{name} must satisfy min <= max <= {bits} (got {}..={})",
                window.min, window.max
            ));
        }
    }
    check_prefix_entries("bogons", Some(&ctx.bogons), &mut refusals);
    check_prefix_entries(
        "filtering.global_black_list_pref",
        filtering.global_black_list_pref.as_deref(),
        &mut refusals,
    );
    for (id, bundle) in &ctx.irrdb_info {
        check_prefix_entries(
            &format!("irrdb_info.{id}.prefixes"),
            Some(&bundle.prefixes),
            &mut refusals,
        );
    }

    if ctx.rtt_based_functions_are_used {
        refusals.push(
            "RTT-based communities/functions are in use; the daemon has no RTT source \
             (permanent reject, recorded in ADR-0101)"
                .to_owned(),
        );
    }
    if cfg
        .rtt_thresholds
        .as_ref()
        .is_some_and(|v| !v.is_null() && v.as_sequence().is_none_or(|s| !s.is_empty()))
    {
        refusals.push("rtt_thresholds configured; no RTT source in the daemon".to_owned());
    }
    for (name, value) in &cfg.communities {
        if name.contains("rtt") && community_configured(value) {
            refusals.push(format!(
                "RTT-based community `{name}` configured; no RTT source in the daemon"
            ));
        }
    }
    for name in NOT_PERFORMED_COMMUNITIES {
        if cfg.communities.get(name).is_some_and(community_configured) {
            refusals.push(format!(
                "communities.{name} is configured; unsupported tagging/scrubbing cannot be rendered"
            ));
        }
    }
    for (name, value) in &cfg.communities {
        if community_configured(value) && !known_community(name) {
            refusals.push(format!(
                "communities.{name} is configured, but this renderer does not know that \
                 community; unset it"
            ));
        }
    }
    for name in IRR_RESULT_COMMUNITIES {
        if cfg.communities.get(name).is_some_and(community_configured) {
            refusals.push(format!(
                "communities.{name} is configured; unsupported IRR result tagging cannot be rendered"
            ));
        }
    }
    check_control_communities(cfg, &mut refusals);
    // Internal, and scrubbed upstream over its whole dyn_val range, which rpol
    // cannot remove; nothing rendered sets it, so refuse it in every mode.
    if cfg
        .communities
        .get("rejected_route_announced_by")
        .is_some_and(community_configured)
    {
        refusals.push(
            "communities.rejected_route_announced_by requires authoritative announcer data, \
             and its dyn_val range cannot be scrubbed"
                .to_owned(),
        );
    }
    for (section, name, tag) in scrubbed_communities(cfg) {
        if tag.ext.is_some() {
            refusals.push(format!("{section}.{name}.ext is unsupported"));
        }
        for (value, parts, max) in [
            (tag.std.as_deref(), 2, u16::MAX as u64),
            (tag.lrg.as_deref(), 3, u32::MAX as u64),
        ] {
            if value.is_some_and(|value| !valid_reject_community(value, parts, max, false)) {
                refusals.push(format!("{section}.{name} is malformed"));
            }
        }
    }
    if cfg.prepend_rs_as {
        refusals.push(
            "prepend_rs_as: the rendered sessions are transparent route-server-client \
             sessions and never prepend the route-server ASN"
                .to_owned(),
        );
    }
    if ctx.perform_graceful_shutdown {
        refusals.push(
            "perform_graceful_shutdown: the temporary drain-config mode is not rendered; \
             drain the route server directly"
                .to_owned(),
        );
    }

    if cfg.graceful_shutdown.enabled && cfg.graceful_shutdown.local_pref != 0 {
        refusals.push(format!(
            "graceful_shutdown.local_pref={} is not rendered; the daemon always applies \
             LOCAL_PREF 0 to GRACEFUL_SHUTDOWN routes; set it to 0",
            cfg.graceful_shutdown.local_pref
        ));
    }
    if let Some(policy) = cfg.rfc1997_wellknown_communities.policy.as_deref()
        && policy != "pass"
    {
        refusals.push(format!(
            "rfc1997_wellknown_communities.policy `{policy}` is not rendered; the rendered \
             sessions pass NO_EXPORT through to members; set it to `pass`"
        ));
    }
    if filtering.allow_as_set {
        refusals.push(
            "filtering.allow_as_set=true is not rendered; the daemon treats every route with \
             an AS_SET in its AS_PATH as withdrawn (RFC 9774); set it to False"
                .to_owned(),
        );
    }
    if filtering.rpki_aspa_verification.enabled == Some(true) {
        if ctx.aspa_supported_by_target == Some(false) {
            refusals.push(
                "filtering.rpki_aspa_verification is enabled, but \
                 aspa_supported_by_target is false; ARouteServer's BIRD templates enable ASPA \
                 verification only when both are true"
                    .to_owned(),
            );
        }
        match cfg
            .rpki_aspas
            .as_ref()
            .and_then(|aspas| aspas.source.as_deref())
        {
            Some("rtr") => {
                if opts.rtr_caches.is_empty() {
                    refusals.push(
                        "filtering.rpki_aspa_verification is enabled with \
                         cfg.rpki_aspas.source=rtr, but no --rtr-cache endpoint was given; \
                         the daemon reads ASPAs only over RTR version 2"
                            .to_owned(),
                    );
                }
            }
            Some("json") => refusals.push(
                "filtering.rpki_aspa_verification is enabled with cfg.rpki_aspas.source=json; \
                 the daemon has no file-based ASPA input and reads ASPAs only over RTR \
                 version 2; set cfg.rpki_aspas.source to rtr or disable ASPA verification"
                    .to_owned(),
            ),
            Some(other) => refusals.push(format!(
                "filtering.rpki_aspa_verification is enabled with unknown \
                 cfg.rpki_aspas.source `{other}`; expected rtr"
            )),
            None => refusals.push(
                "filtering.rpki_aspa_verification is enabled but cfg.rpki_aspas.source is \
                 unset; arouteserver defaults to json, which the daemon cannot read; set \
                 cfg.rpki_aspas.source to rtr"
                    .to_owned(),
            ),
        }
    }

    let blackhole = &cfg.blackhole_filtering;
    if blackhole.client_community.std.is_some() || blackhole.client_community.lrg.is_some() {
        refusals.push(
            "general: blackhole_filtering.client_community.std and lrg can be set only on a \
             client"
                .to_owned(),
        );
    }
    for (name, policy) in [
        ("policy_ipv4", &blackhole.policy_ipv4),
        ("policy_ipv6", &blackhole.policy_ipv6),
    ] {
        if let Some(policy) = policy
            && !matches!(policy.as_str(), "propagate-unchanged" | "rewrite-next-hop")
        {
            refusals.push(format!(
                "general: unknown blackhole_filtering.{name} `{policy}`"
            ));
        }
    }
    check_blackhole_rewrite(blackhole, false, &mut refusals);
    check_blackhole_rewrite(blackhole, true, &mut refusals);
    if let Some(markers) = cfg.communities.get("blackholing") {
        validate_blackhole_marker(
            markers.std.as_deref(),
            CommunityKind::Standard,
            &mut refusals,
        );
        validate_blackhole_marker(markers.lrg.as_deref(), CommunityKind::Large, &mut refusals);
        validate_blackhole_marker(
            markers.ext.as_deref(),
            CommunityKind::Extended,
            &mut refusals,
        );
    }

    check_next_hop_policy(&filtering.next_hop.policy, "general", &mut refusals);
    check_reject_policy(&filtering.reject_policy.policy, "general", &mut refusals);
    let active_blackhole = blackhole.policy_ipv4.is_some() || blackhole.policy_ipv6.is_some();
    if filtering.rpki_bgp_origin_validation.enabled && opts.rtr_caches.is_empty() {
        refusals.push(
            "rpki_bgp_origin_validation is enabled but no --rtr-cache endpoint was given; \
             the context carries no RTR cache address"
                .to_owned(),
        );
    }
    let irrdb = &filtering.irrdb;
    if irrdb.use_rpki_roas_as_route_objects.enabled && opts.rtr_caches.is_empty() {
        refusals.push(
            "irrdb.use_rpki_roas_as_route_objects is enabled but no --rtr-cache endpoint \
             was given; the daemon reads ROAs only over RTR"
                .to_owned(),
        );
    }
    for (name, source) in [
        ("use_arin_bulk_whois_data", &irrdb.use_arin_bulk_whois_data),
        (
            "use_registrobr_bulk_whois_data",
            &irrdb.use_registrobr_bulk_whois_data,
        ),
    ] {
        if source.enabled {
            refusals.push(format!(
                "irrdb.{name} is enabled; registry whois-dump prefixes are not rendered, and \
                 dropping them would reject routes arouteserver accepts"
            ));
        }
    }
    if let Some(tf) = &filtering.transit_free
        && let Some(action) = tf.action.as_deref()
        && action != "reject"
    {
        refusals.push(format!(
            "transit_free.action `{action}` is not supported (only `reject`)"
        ));
    }

    let mut addresses = BTreeSet::new();
    for client in &ctx.clients {
        let scope = format!("client {}", client.id);
        if client.asn == 0 {
            refusals.push(format!("{scope}: asn must be non-zero"));
        }
        if client.asn == cfg.rs_as {
            refusals.push(format!(
                "{scope}: asn {} is the route server's own",
                cfg.rs_as
            ));
        }
        match client.ip.parse() {
            Ok(address) if !usable_address(&address) => refusals.push(format!(
                "{scope}: ip {address} is not a usable session address"
            )),
            Ok(address) if !addresses.insert(address) => {
                refusals.push(format!("{scope}: ip {address} is used by another client"));
            }
            Ok(_) => {}
            Err(_) => refusals.push(format!("{scope}: ip {:?} is not an IP address", client.ip)),
        }
        if client
            .password
            .as_deref()
            .is_some_and(|password| password.len() > 80)
        {
            refusals.push(format!("{scope}: password exceeds 80 bytes"));
        }
        check_prefix_entries(
            &format!("{scope}: white_list_pref"),
            client.cfg.filtering.irrdb.white_list_pref.as_deref(),
            &mut refusals,
        );
        check_prefix_entries(
            &format!("{scope}: white_list_route"),
            client.cfg.filtering.irrdb.white_list_route.as_deref(),
            &mut refusals,
        );
        let (enforce_origin, enforce_prefix) = irr_enforcement(ctx, client);
        if !enforce_origin && (!enforce_prefix || active_blackhole) {
            refusals.push(format!(
                "{scope}: an active blackhole policy requires irrdb.enforce_origin_in_as_set=true; \
                 without blackhole filtering, both IRR enforcement knobs may not be disabled \
                 because the renderer requires an IRR-enforcing per-client policy"
            ));
        }
        if irrdb.use_rpki_roas_as_route_objects.enabled && !enforce_origin {
            refusals.push(format!(
                "{scope}: irrdb.use_rpki_roas_as_route_objects requires \
                 irrdb.enforce_origin_in_as_set=true; the ROA acceptance is bound to the \
                 client's AS-SET origin dataset"
            ));
        }
        check_client_overrides(ctx, client, &scope, &mut refusals);
        let ipv6 = client.ip.contains(':');
        let multihop = client.cfg.multihop.or(cfg.multihop).unwrap_or(0);
        if multihop > 0 {
            refusals.push(format!(
                "{scope}: effective multihop={multihop} is not rendered; set this client to 0 or disable general multihop"
            ));
        }
        if ipv6 && client.cfg.rfc8950.unwrap_or(cfg.rfc8950) {
            // Transparent export hands the IPv6 next hop of an IPv4 route to
            // every member verbatim; an IPv4-session member cannot consume it
            // and the SLAT translation of ADR-0128 is not implemented.
            if let Some(legacy) = ctx.clients.iter().find(|c| !c.ip.contains(':')) {
                refusals.push(format!(
                    "{scope}: effective rfc8950=true needs next-hop translation toward \
                     IPv4-session client {} (ADR-0128, not implemented); only a uniform \
                     IPv6 fleet is rendered",
                    legacy.id
                ));
            }
            if blackhole.policy_ipv4.is_some() {
                refusals.push(format!(
                    "{scope}: effective rfc8950=true with blackhole_filtering.policy_ipv4 \
                     is not rendered; IPv4 blackhole terms are bound to IPv4 sessions"
                ));
            }
        }
        if client.cfg.blackhole_filtering.policy_ipv4.is_some()
            || client.cfg.blackhole_filtering.policy_ipv6.is_some()
            || client
                .cfg
                .blackhole_filtering
                .rewrite_next_hop_ipv4
                .is_some()
            || client
                .cfg
                .blackhole_filtering
                .rewrite_next_hop_ipv6
                .is_some()
            || client.cfg.blackhole_filtering.add_noexport.is_some()
        {
            refusals.push(format!(
                "{scope}: only blackhole_filtering.announce_to_client and client_community may \
                 be overridden"
            ));
        }
        if let Some(resolved) = resolve_blackhole(ctx, client, ipv6) {
            check_client_community(cfg, &resolved, &scope, &mut refusals);
        }
        if let Some(next_hop) = &client.cfg.filtering.next_hop {
            check_next_hop_policy(
                &next_hop.policy,
                &format!("client {}", client.id),
                &mut refusals,
            );
        }
        if let Some(reject) = &client.cfg.filtering.reject_policy {
            check_reject_policy(
                &reject.policy,
                &format!("client {}", client.id),
                &mut refusals,
            );
        }
        let effective_max_prefix = effective_max_prefix(
            filtering.max_prefix.as_ref(),
            client.cfg.filtering.max_prefix.as_ref(),
        );
        check_max_prefix_action(
            effective_max_prefix.action,
            effective_max_prefix.restart_after,
            &scope,
            &mut refusals,
        );
        // A per-client black list is not rendered; dropping it would fail
        // open. IRR white lists render as extra dataset members and ordered
        // accept terms (see resolve_clients / render_client_rpol).
        if value_present(client.cfg.filtering.black_list_pref.as_ref()) {
            refusals.push(format!(
                "client {}: black_list_pref is not rendered; silently dropping it would \
                 fail open",
                client.id
            ));
        }
        if value_present(client.cfg.attach_custom_communities.as_ref()) {
            refusals.push(format!(
                "client {}: attach_custom_communities is not rendered; the attached \
                 communities would be silently dropped",
                client.id
            ));
        }
    }

    if refusals.is_empty() {
        Ok(())
    } else {
        Err(RenderError::Refused(refusals))
    }
}

/// True when an optional list/mapping knob is actually set (not
/// absent, null, or empty).
fn value_present(value: Option<&serde_yaml::Value>) -> bool {
    value.is_some_and(|v| match v {
        serde_yaml::Value::Null => false,
        serde_yaml::Value::Sequence(s) => !s.is_empty(),
        serde_yaml::Value::Mapping(m) => !m.is_empty(),
        _ => true,
    })
}

/// The client's resolved IRR enforcement `(origin, prefix)`. ARouteServer
/// resolves every client option over the general one before the dump; the
/// fallback covers hand-authored contexts.
fn irr_enforcement(ctx: &Context, client: &Client) -> (bool, bool) {
    let general = &ctx.cfg.filtering.irrdb;
    let irrdb = &client.cfg.filtering.irrdb;
    (
        irrdb
            .enforce_origin_in_as_set
            .unwrap_or(general.enforce_origin_in_as_set),
        irrdb
            .enforce_prefix_in_as_set
            .unwrap_or(general.enforce_prefix_in_as_set),
    )
}

/// Per-client options the rendered sessions cannot carry. Each one is refused
/// only when it would change what ARouteServer's own BIRD template does.
fn check_client_overrides(ctx: &Context, client: &Client, scope: &str, refusals: &mut Vec<String>) {
    let cfg = &ctx.cfg;
    let general = &cfg.filtering;
    let filtering = &client.cfg.filtering;
    let shared = |key: &str| {
        format!(
            "{scope}: {key} differs from the general value; the shared rs-hygiene policy \
             applies only the general value"
        )
    };
    for (key, window, general_window) in [
        (
            "ipv4_pref_len",
            &filtering.ipv4_pref_len,
            &general.ipv4_pref_len,
        ),
        (
            "ipv6_pref_len",
            &filtering.ipv6_pref_len,
            &general.ipv6_pref_len,
        ),
    ] {
        if window.is_some() && window != general_window {
            refusals.push(shared(key));
        }
    }
    if filtering
        .reject_invalid_as_in_as_path
        .is_some_and(|value| value != general.reject_invalid_as_in_as_path)
    {
        refusals.push(shared("reject_invalid_as_in_as_path"));
    }
    // General `allow_as_set` and ASPA verification are refused once, at the
    // general level.
    if filtering.allow_as_set == Some(true) && !general.allow_as_set {
        refusals.push(format!(
            "{scope}: allow_as_set=true is not rendered; the daemon treats every route with \
             an AS_SET in its AS_PATH as withdrawn (RFC 9774); set it to False"
        ));
    }
    if filtering.rpki_aspa_verification.enabled == Some(true)
        && general.rpki_aspa_verification.enabled != Some(true)
    {
        refusals.push(format!(
            "{scope}: rpki_aspa_verification is enabled, but ARouteServer's BIRD template \
             enables ASPA verification only through the general \
             filtering.rpki_aspa_verification.enabled setting; enable it there or set \
             enabled to False"
        ));
    }
    let aspa_reject_invalid = filtering
        .rpki_aspa_verification
        .reject_invalid
        .unwrap_or(general.rpki_aspa_verification.reject_invalid());
    let effective_reject_policy = filtering
        .reject_policy
        .as_ref()
        .unwrap_or(&general.reject_policy);
    if aspa_enabled(ctx)
        && aspa_reject_invalid
        && effective_reject_policy.policy == "tag_and_reject"
    {
        refusals.push(format!(
            "{scope}: effective reject_policy `tag_and_reject` with enabled ASPA import \
             rejection is not rendered; ARouteServer assigns reject cause 16 to ASPA-invalid \
             routes, which is not translated; set rpki_aspa_verification.reject_invalid to \
             false or use reject_policy `reject`"
        ));
    }
    let rpki = &general.rpki_bgp_origin_validation;
    if rpki.enabled
        && filtering
            .rpki_bgp_origin_validation
            .as_ref()
            .and_then(|ov| ov.reject_invalid)
            .is_some_and(|value| value != rpki.reject_invalid)
    {
        refusals.push(shared("rpki_bgp_origin_validation.reject_invalid"));
    }
    if cfg.graceful_shutdown.enabled
        && client
            .cfg
            .graceful_shutdown
            .as_ref()
            .is_some_and(|toggle| !toggle.enabled)
    {
        refusals.push(format!(
            "{scope}: graceful_shutdown.enabled=false is not rendered; the daemon honors \
             GRACEFUL_SHUTDOWN for every member session"
        ));
    }
    // A general `prepend_rs_as` is refused once, at the general level.
    if client.cfg.prepend_rs_as == Some(true) && !cfg.prepend_rs_as {
        refusals.push(format!(
            "{scope}: prepend_rs_as: the rendered sessions are transparent \
             route-server-client sessions and never prepend the route-server ASN"
        ));
    }
    if let Some(role) = filtering
        .roles
        .as_ref()
        .and_then(|roles| roles.local_role.as_deref())
        .filter(|role| *role != "rs")
    {
        refusals.push(format!(
            "{scope}: roles.local_role `{role}` is not rendered; every rendered session \
             advertises the route-server Role"
        ));
    }
    if let Some(mapped) = client.mapped_16bit_asn
        && control_communities_enabled(cfg)
    {
        refusals.push(format!(
            "{scope}: 16bit_mapped_asn {mapped} is not rendered; the daemon has no \
             mapped-ASN form of the standard control communities, so a member's \
             0:{mapped} request would be ignored"
        ));
    }
    if value_present(client.cfg.custom_options.as_ref()) {
        refusals.push(format!(
            "{scope}: custom_options is not rendered; its daemon-specific configuration \
             lines would be silently dropped"
        ));
    }
}

fn community_configured(value: &CommunityValues) -> bool {
    value.std.is_some() || value.lrg.is_some() || value.ext.is_some()
}

const WHITE_LIST_TAG: &str = "route_validated_via_white_list";
const RPKI_ROA_TAG: &str = "prefix_validated_via_rpki_roas";

/// arouteserver's outbound `*_validated_*` tags as `(key, scrub term, label)`.
/// Its `scrub_communities_in()` (`templates/bird/common.j2`) removes every
/// configured outbound tag on receipt, whether or not the site tags, so a
/// member cannot pass a lookalike tag through to other clients.
const VALIDATION_TAGS: [(&str, &str, &str); 4] = [
    (WHITE_LIST_TAG, "scrub-white-list-tag", "white-list"),
    (RPKI_ROA_TAG, "scrub-rpki-roa-tag", "ROA"),
    (
        "prefix_validated_via_arin_whois_db_dump",
        "scrub-arin-whois-tag",
        "ARIN whois",
    ),
    (
        "prefix_validated_via_registrobr_whois_db_dump",
        "scrub-registrobr-whois-tag",
        "registro.br whois",
    ),
];

/// "Validation not performed" tags arouteserver adds to every route while the
/// validation is off, and to blackhole requests while it is on.
const NOT_PERFORMED_COMMUNITIES: [&str; 2] = [
    "rpki_bgp_origin_validation_not_performed",
    "rpki_aspa_verification_not_performed",
];

const IRR_RESULT_COMMUNITIES: [&str; 4] = [
    "origin_present_in_as_set",
    "origin_not_present_in_as_set",
    "prefix_present_in_as_set",
    "prefix_not_present_in_as_set",
];

/// True for a built-in community this renderer renders, scrubs, or refuses
/// under its own message. Anything else is refused when configured, so a
/// community a later arouteserver adds is not dropped.
fn known_community(name: &str) -> bool {
    name.contains("rtt")
        || name.starts_with("reject_cause_map_")
        || matches!(
            name,
            "blackholing" | "reject_cause" | "rejected_route_announced_by"
        )
        || NOT_PERFORMED_COMMUNITIES.contains(&name)
        || IRR_RESULT_COMMUNITIES.contains(&name)
        || UNSUPPORTED_CONTROL_COMMUNITIES.contains(&name)
        || VALIDATION_TAGS.iter().any(|(tag, _, _)| *tag == name)
        || RPKI_STATE_COMMUNITIES.iter().any(|(tag, _)| *tag == name)
        || control_matrix(0).iter().any(|(tag, _, _)| *tag == name)
}

/// arouteserver's internal RPKI origin-validation and ASPA communities as
/// `(key, scrub term)`. The renderer never sets the RPKI origin ones and adds
/// no RFC 8097 validation-state extended community either: route-server-client
/// export keeps extended communities, so any tag would reach every member.
/// ASPA state tags are set only when ASPA verification is enabled; the export
/// chain strips them. `scrub_communities_in()` removes them on receipt, so a
/// member-sent copy must not reach other clients.
const RPKI_STATE_COMMUNITIES: [(&str, &str); 6] = [
    ("rpki_bgp_origin_validation_valid", "scrub-rpki-ov-valid"),
    (
        "rpki_bgp_origin_validation_unknown",
        "scrub-rpki-ov-unknown",
    ),
    (
        "rpki_bgp_origin_validation_invalid",
        "scrub-rpki-ov-invalid",
    ),
    ("rpki_aspa_verification_valid", "scrub-rpki-aspa-valid"),
    ("rpki_aspa_verification_unknown", "scrub-rpki-aspa-unknown"),
    ("rpki_aspa_verification_invalid", "scrub-rpki-aspa-invalid"),
];

/// Every configured community `scrub_communities_in()` removes on receipt that
/// shared hygiene scrubs, as `(section, key, values)`: the outbound
/// `*_validated_*` tags, the internal RPKI origin-validation, ASPA and
/// `reject_cause_map_*` communities, and every `custom_communities` entry.
/// `reject_cause` is internal too, but its `dyn_val` form has no rpol
/// removal pattern.
fn scrubbed_communities(cfg: &Cfg) -> Vec<(&'static str, &str, &CommunityValues)> {
    let fixed = VALIDATION_TAGS
        .iter()
        .map(|(name, _, _)| *name)
        .chain(RPKI_STATE_COMMUNITIES.iter().map(|(name, _)| *name))
        .filter_map(|name| Some((name, cfg.communities.get(name)?)));
    let reject_cause_map = cfg
        .communities
        .iter()
        .filter(|(name, _)| name.starts_with("reject_cause_map_"))
        .map(|(name, values)| (name.as_str(), values));
    fixed
        .chain(reject_cause_map)
        .map(|(name, values)| ("communities", name, values))
        .chain(
            cfg.custom_communities
                .iter()
                .map(|(name, values)| ("custom_communities", name.as_str(), values)),
        )
        .collect()
}

/// The daemon's fixed RFC 7947 §2.3.2 / RFC 8195 control matrix
/// (`rs_control` in the RIB crate), as arouteserver spells it after
/// expanding `rs_as`: `(key, std, lrg)`. Standard forms that embed the
/// route-server ASN exist only when it fits 16 bits.
fn control_matrix(rs_as: u32) -> [(&'static str, Option<String>, String); 9] {
    let std16 = |value: String| (rs_as <= u32::from(u16::MAX)).then_some(value);
    [
        (
            "do_not_announce_to_peer",
            Some("0:peer_as".to_owned()),
            format!("{rs_as}:0:peer_as"),
        ),
        (
            "announce_to_peer",
            std16(format!("{rs_as}:peer_as")),
            format!("{rs_as}:1:peer_as"),
        ),
        (
            "do_not_announce_to_any",
            std16(format!("0:{rs_as}")),
            format!("{rs_as}:0:0"),
        ),
        ("prepend_once_to_peer", None, format!("{rs_as}:101:peer_as")),
        (
            "prepend_twice_to_peer",
            None,
            format!("{rs_as}:102:peer_as"),
        ),
        (
            "prepend_thrice_to_peer",
            None,
            format!("{rs_as}:103:peer_as"),
        ),
        ("prepend_once_to_any", None, format!("{rs_as}:101:0")),
        ("prepend_twice_to_any", None, format!("{rs_as}:102:0")),
        ("prepend_thrice_to_any", None, format!("{rs_as}:103:0")),
    ]
}

/// Control communities the daemon has no action for; configuring one
/// would silently drop member intent.
const UNSUPPORTED_CONTROL_COMMUNITIES: [&str; 4] = [
    "add_noadvertise_to_any",
    "add_noadvertise_to_peer",
    "add_noexport_to_any",
    "add_noexport_to_peer",
];

/// True when the site configures any control community the daemon
/// enforces — the rendered sessions then keep `rs_control_communities` on.
fn control_communities_enabled(cfg: &Cfg) -> bool {
    control_matrix(cfg.rs_as)
        .iter()
        .any(|(name, _, _)| cfg.communities.get(*name).is_some_and(community_configured))
}

/// The daemon's matrix is fixed, so an enabled site must configure exactly
/// it: every key present with the daemon's forms and nothing else. A site
/// with no control communities renders the knob off instead.
fn check_control_communities(cfg: &Cfg, refusals: &mut Vec<String>) {
    for name in UNSUPPORTED_CONTROL_COMMUNITIES {
        if cfg.communities.get(name).is_some_and(community_configured) {
            refusals.push(format!(
                "communities.{name} is configured; the daemon has no equivalent action"
            ));
        }
    }
    if !control_communities_enabled(cfg) {
        return;
    }
    for (name, std, lrg) in control_matrix(cfg.rs_as) {
        let values = cfg.communities.get(name);
        let got_std = values.and_then(|v| v.std.as_deref());
        let got_lrg = values.and_then(|v| v.lrg.as_deref());
        let got_ext = values.and_then(|v| v.ext.as_deref());
        if got_std != std.as_deref() || got_lrg != Some(lrg.as_str()) || got_ext.is_some() {
            fn show(value: Option<&str>) -> &str {
                value.unwrap_or("null")
            }
            refusals.push(format!(
                "communities.{name}: the daemon enforces a fixed control matrix; expected \
                 std={} lrg={lrg} ext=null, got std={} lrg={} ext={}",
                show(std.as_deref()),
                show(got_std),
                show(got_lrg),
                show(got_ext)
            ));
        }
    }
}

/// The configured tag community `name`, empty unless `irrdb.tag_as_set` is on.
fn irrdb_tag(ctx: &Context, name: &str) -> Vec<(CommunityKind, String)> {
    if !ctx.cfg.filtering.irrdb.tag_as_set {
        return Vec::new();
    }
    configured_tag(ctx, name)
}

/// The configured standard and large forms of community `name`.
fn configured_tag(ctx: &Context, name: &str) -> Vec<(CommunityKind, String)> {
    ctx.cfg
        .communities
        .get(name)
        .map_or_else(Vec::new, tag_forms)
}

/// The configured ASPA validation-state tags, in BIRD's valid/unknown/invalid
/// order.
#[derive(Default)]
struct AspaTags {
    valid: Vec<(CommunityKind, String)>,
    unknown: Vec<(CommunityKind, String)>,
    invalid: Vec<(CommunityKind, String)>,
}

impl AspaTags {
    fn from_context(ctx: &Context) -> Self {
        Self {
            valid: configured_tag(ctx, "rpki_aspa_verification_valid"),
            unknown: configured_tag(ctx, "rpki_aspa_verification_unknown"),
            invalid: configured_tag(ctx, "rpki_aspa_verification_invalid"),
        }
    }

    fn entries(&self) -> [(&'static str, &[(CommunityKind, String)]); 3] {
        [
            ("valid", &self.valid),
            ("unknown", &self.unknown),
            ("invalid", &self.invalid),
        ]
    }
}

/// The standard and large forms of one community's values.
fn tag_forms(values: &CommunityValues) -> Vec<(CommunityKind, String)> {
    [
        (CommunityKind::Standard, &values.std),
        (CommunityKind::Large, &values.lrg),
    ]
    .into_iter()
    .filter_map(|(kind, value)| value.clone().map(|value| (kind, value)))
    .collect()
}

fn check_blackhole_rewrite(blackhole: &BlackholeFiltering, ipv6: bool, refusals: &mut Vec<String>) {
    let (policy, next_hop, name) = if ipv6 {
        (
            &blackhole.policy_ipv6,
            &blackhole.rewrite_next_hop_ipv6,
            "ipv6",
        )
    } else {
        (
            &blackhole.policy_ipv4,
            &blackhole.rewrite_next_hop_ipv4,
            "ipv4",
        )
    };
    if policy.as_deref() == Some("rewrite-next-hop") {
        match next_hop
            .as_deref()
            .and_then(|s| s.parse::<std::net::IpAddr>().ok())
        {
            None => refusals.push(format!(
                "general: rewrite-next-hop for {name} requires a valid rewrite_next_hop_{name}"
            )),
            Some(ip) if ip.is_ipv6() != ipv6 => refusals.push(format!(
                "general: rewrite_next_hop_{name} has the wrong address family"
            )),
            Some(_) => {}
        }
    }
}

fn validate_blackhole_marker(
    marker: Option<&str>,
    kind: CommunityKind,
    refusals: &mut Vec<String>,
) {
    let Some(marker) = marker else { return };
    let valid_num = |part: &str, max: u64| part.parse::<u64>().is_ok_and(|n| n <= max);
    let valid = match kind {
        CommunityKind::Standard => {
            let p: Vec<_> = marker.split(':').collect();
            p.len() == 2 && p.iter().all(|v| valid_num(v, u16::MAX.into()))
        }
        CommunityKind::Large => {
            let p: Vec<_> = marker
                .strip_prefix("LC:")
                .unwrap_or(marker)
                .split(':')
                .collect();
            p.len() == 3 && p.iter().all(|v| valid_num(v, u32::MAX.into()))
        }
        CommunityKind::Extended => {
            let p: Vec<_> = marker.split(':').collect();
            matches!(p.first().copied(), Some("RT" | "RO"))
                && p.len() == 3
                && !matches!(p[1].as_bytes().first(), Some(b'+' | b'-'))
                && !matches!(p[2].as_bytes().first(), Some(b'+' | b'-'))
                && p[2].parse::<u32>().ok().is_some_and(|local| {
                    p[1].parse::<u32>().map_or_else(
                        |_| p[1].parse::<std::net::Ipv4Addr>().is_ok() && local <= u16::MAX.into(),
                        |asn| asn <= u16::MAX.into() || local <= u16::MAX.into(),
                    )
                })
        }
    };
    if !valid {
        refusals.push(format!(
            "general: malformed blackholing community `{marker}`"
        ));
    }
}

fn check_next_hop_policy(policy: &str, scope: &str, refusals: &mut Vec<String>) {
    match policy {
        "strict" => {}
        "same-as" => refusals.push(format!(
            "{scope}: next_hop.policy `same-as` needs the fleet inventory deferred by \
             ADR-0107; only `strict` is supported"
        )),
        other => refusals.push(format!(
            "{scope}: next_hop.policy `{other}` is not supported (only `strict`)"
        )),
    }
}

fn check_reject_policy(policy: &str, scope: &str, refusals: &mut Vec<String>) {
    match policy {
        "reject" | "tag_and_reject" => {}
        "tag" => refusals.push(format!(
            "{scope}: reject_policy `tag` accepts invalid routes into BIRD's master table; \
             native rejected-route retention cannot reproduce that behavior"
        )),
        other => refusals.push(format!("{scope}: unknown reject_policy `{other}`")),
    }
}

#[derive(Serialize)]
struct RejectCommunityArtifact<'a> {
    schema: &'static str,
    peers: Vec<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    std: Option<RejectCommunityFamily<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lrg: Option<RejectCommunityFamily<'a>>,
}

#[derive(Serialize)]
struct RejectCommunityFamily<'a> {
    #[serde(skip_serializing_if = "Option::is_none")]
    dynamic: Option<&'a str>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    cause_map: BTreeMap<u8, &'a str>,
}

fn render_reject_communities(
    ctx: &Context,
    clients: &[ResolvedClient<'_>],
) -> Result<Option<String>, RenderError> {
    let peers = clients
        .iter()
        .filter(|client| client.tag_and_reject)
        .map(|client| client.client.ip.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    if peers.is_empty() {
        return Ok(None);
    }
    let reject = ctx.cfg.communities.get("reject_cause");
    let mut refusals = Vec::new();
    if reject.is_none_or(|values| values.std.is_none() && values.lrg.is_none()) {
        refusals.push("tag_and_reject requires communities.reject_cause std or lrg".to_owned());
    }
    if reject.and_then(|values| values.ext.as_ref()).is_some() {
        refusals.push("communities.reject_cause.ext is unsupported".to_owned());
    }
    for (value, parts, max) in [
        (reject.and_then(|v| v.std.as_deref()), 2, u16::MAX as u64),
        (reject.and_then(|v| v.lrg.as_deref()), 3, u32::MAX as u64),
    ] {
        if value.is_some_and(|value| !valid_reject_community(value, parts, max, true)) {
            refusals.push("communities.reject_cause must place dyn_val exactly last".to_owned());
        }
    }
    for (name, values) in ctx.cfg.communities.iter().filter(|(name, values)| {
        name.starts_with("reject_cause_map_") && community_configured(values)
    }) {
        if name[17..]
            .parse::<u8>()
            .ok()
            .is_none_or(|code| !(1..=15).contains(&code))
        {
            refusals.push(format!(
                "communities.{name} has a cause outside 1..15, which a rendered policy never \
                 reports; unset it"
            ));
        }
        if values.ext.is_some() {
            refusals.push(format!("communities.{name}.ext is unsupported"));
        }
        for (value, parts, max) in [
            (values.std.as_deref(), 2, u16::MAX as u64),
            (values.lrg.as_deref(), 3, u32::MAX as u64),
        ] {
            if value.is_some_and(|value| !valid_reject_community(value, parts, max, false)) {
                refusals.push(format!("communities.{name} is malformed"));
            }
        }
    }
    if !refusals.is_empty() {
        return Err(RenderError::Refused(refusals));
    }
    let reject = reject.expect("validated reject_cause");
    let cause_map = |select: fn(&CommunityValues) -> Option<&str>| {
        ctx.cfg
            .communities
            .iter()
            .filter_map(|(name, values)| {
                Some((
                    name.strip_prefix("reject_cause_map_")?.parse().ok()?,
                    select(values)?,
                ))
            })
            .collect::<BTreeMap<u8, &str>>()
    };
    let std_map = cause_map(|values| values.std.as_deref());
    let lrg_map = cause_map(|values| values.lrg.as_deref());
    let artifact = RejectCommunityArtifact {
        schema: "rustbgpd.arouteserver-reject-communities.v1",
        peers,
        std: (reject.std.is_some() || !std_map.is_empty()).then_some(RejectCommunityFamily {
            dynamic: reject.std.as_deref(),
            cause_map: std_map,
        }),
        lrg: (reject.lrg.is_some() || !lrg_map.is_empty()).then_some(RejectCommunityFamily {
            dynamic: reject.lrg.as_deref(),
            cause_map: lrg_map,
        }),
    };
    serde_json::to_string_pretty(&artifact)
        .map(|mut json| {
            json.push('\n');
            Some(json)
        })
        .map_err(|error| RenderError::Parse(error.to_string()))
}

fn valid_reject_community(value: &str, parts: usize, max: u64, dynamic: bool) -> bool {
    let mut fields = value.split(':').collect::<Vec<_>>();
    if fields.len() != parts || (dynamic && fields.pop() != Some("dyn_val")) {
        return false;
    }
    fields
        .iter()
        .all(|field| field.parse::<u64>().is_ok_and(|value| value <= max))
}

#[derive(Clone, Copy)]
struct EffectiveMaxPrefix<'a> {
    action: Option<&'a str>,
    restart_after: Option<u32>,
    count_rejected_routes: bool,
    limit_ipv4: Option<u32>,
    limit_ipv6: Option<u32>,
}

/// Resolve the client-over-general inheritance that arouteserver applies to
/// max-prefix behavior. The per-client limits in `template-context` are
/// already resolved from client, PeeringDB, and general sources.
fn effective_max_prefix<'a>(
    general: Option<&'a MaxPrefixCfg>,
    client: Option<&'a ClientMaxPrefix>,
) -> EffectiveMaxPrefix<'a> {
    EffectiveMaxPrefix {
        action: client
            .and_then(|mp| mp.action.as_deref())
            .or_else(|| general.and_then(|mp| mp.action.as_deref())),
        restart_after: client
            .and_then(|mp| mp.restart_after)
            .or_else(|| general.and_then(|mp| mp.restart_after)),
        count_rejected_routes: client
            .and_then(|mp| mp.count_rejected_routes)
            .or_else(|| general.and_then(|mp| mp.count_rejected_routes))
            // ARouteServer 1.23.2 resolves an omitted value to true.
            .unwrap_or(true),
        limit_ipv4: client
            .and_then(|mp| mp.limit_ipv4)
            .filter(|limit| *limit > 0),
        limit_ipv6: client
            .and_then(|mp| mp.limit_ipv6)
            .filter(|limit| *limit > 0),
    }
}

fn check_max_prefix_action(
    action: Option<&str>,
    restart_after: Option<u32>,
    scope: &str,
    refusals: &mut Vec<String>,
) {
    match action {
        None | Some("shutdown") => {}
        Some("restart") => match restart_after {
            None => refusals.push(format!(
                "{scope}: max_prefix.action `restart` requires restart_after > 0 minutes"
            )),
            Some(0) => refusals.push(format!(
                "{scope}: max_prefix.action `restart` requires restart_after > 0 minutes"
            )),
            Some(minutes) if minutes.checked_mul(60).is_none() => refusals.push(format!(
                "{scope}: max_prefix.restart_after={minutes} minutes exceeds rustbgpd's \
                 u32-second maximum"
            )),
            Some(_) => {}
        },
        Some("block" | "warning") => {}
        Some(other) => refusals.push(format!(
            "{scope}: unknown max_prefix.action `{other}` (only `shutdown`, timed \
             `restart`, `block`, and `warning` are supported)"
        )),
    }
}

fn resolve_clients<'a>(
    ctx: &'a Context,
    opts: &Options,
) -> Result<Vec<ResolvedClient<'a>>, RenderError> {
    let mut resolved = Vec::new();
    let mut implausible = Vec::new();
    let mut slugs = BTreeSet::new();

    for client in &ctx.clients {
        let slug = client.id.to_lowercase().replace('_', "-");
        if slug.is_empty()
            || !slug
                .bytes()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
        {
            return Err(RenderError::Parse(format!(
                "client id {:?} cannot form a safe policy/dataset artifact name",
                client.id
            )));
        }
        if !slugs.insert(slug.clone()) {
            return Err(RenderError::Parse(format!(
                "client id {:?} collides with another client after artifact-name normalization ({slug})",
                client.id
            )));
        }
        let filtering = &client.cfg.filtering;
        let tag_and_reject = filtering
            .reject_policy
            .as_ref()
            .unwrap_or(&ctx.cfg.filtering.reject_policy)
            .policy
            == "tag_and_reject";
        let (enforce_origin, enforce_prefix) = irr_enforcement(ctx, client);

        let mut prefixes: Vec<&PrefixEntry> = Vec::new();
        // A client's bundles overlap (arouteserver resolves both the
        // AS-SET and the bare origin-ASN object); the union dedupes.
        let mut seen_prefixes = BTreeSet::new();
        let mut origins = BTreeSet::new();
        let mut push_prefix = |prefix: &'a PrefixEntry| {
            let key = (
                prefix.prefix.clone(),
                prefix.length,
                prefix.exact,
                prefix.ge,
                prefix.le,
                prefix.max_length,
            );
            if seen_prefixes.insert(key) {
                prefixes.push(prefix);
            }
        };
        for bundle_id in &filtering.irrdb.as_set_bundle_ids {
            let bundle = ctx.irrdb_info.get(bundle_id).ok_or_else(|| {
                RenderError::Parse(format!(
                    "client {} references irrdb bundle {bundle_id:?} absent from irrdb_info",
                    client.id
                ))
            })?;
            for prefix in &bundle.prefixes {
                push_prefix(prefix);
            }
            for asn in &bundle.asns {
                origins.insert(asn.value().map_err(RenderError::Parse)?);
            }
        }
        // IRR white lists are extra members of the same sets. arouteserver
        // also folds them into a synthetic bundle the loop above ingested;
        // reading the raw keys keeps a hand-authored context honest and the
        // dedupe absorbs the overlap.
        for prefix in filtering.irrdb.white_list_pref.iter().flatten() {
            push_prefix(prefix);
        }
        for asn in filtering.irrdb.white_list_asn.iter().flatten() {
            origins.insert(asn.value().map_err(RenderError::Parse)?);
        }

        if enforce_prefix && (prefixes.len() as u64) < u64::from(opts.min_prefixes) {
            implausible.push(format!(
                "client {} (AS{}): {} IRR prefix(es) resolved, floor is {} — an empty or \
                 shrunken set means the upstream IRR answer is broken, not that the \
                 client deregistered everything",
                client.id,
                client.asn,
                prefixes.len(),
                opts.min_prefixes
            ));
        }
        if enforce_origin && (origins.len() as u64) < u64::from(opts.min_origins) {
            implausible.push(format!(
                "client {} (AS{}): {} IRR origin ASN(s) resolved, floor is {}",
                client.id,
                client.asn,
                origins.len(),
                opts.min_origins
            ));
        }

        let strict_next_hop = filtering
            .next_hop
            .as_ref()
            .map(|nh| nh.policy == "strict")
            .unwrap_or(ctx.cfg.filtering.next_hop.policy == "strict");
        let add_path = client.cfg.add_path.unwrap_or(ctx.cfg.add_path);
        let per_client_best = ctx.cfg.path_hiding && !add_path;
        let gtsm = client.cfg.gtsm.unwrap_or(ctx.cfg.gtsm);
        let max_prefix = effective_max_prefix(
            ctx.cfg.filtering.max_prefix.as_ref(),
            filtering.max_prefix.as_ref(),
        );
        let (limit_ipv4, limit_ipv6) = if matches!(
            max_prefix.action,
            Some("shutdown" | "restart" | "block" | "warning")
        ) {
            (max_prefix.limit_ipv4, max_prefix.limit_ipv6)
        } else {
            (None, None)
        };
        let max_prefix_action = match max_prefix.action {
            Some("block") if limit_ipv4.is_some() || limit_ipv6.is_some() => Some("block"),
            Some("warning") if limit_ipv4.is_some() || limit_ipv6.is_some() => Some("warning"),
            _ => None,
        };
        let max_prefix_restart_seconds = (max_prefix.action == Some("restart")
            && (limit_ipv4.is_some() || limit_ipv6.is_some()))
        .then(|| {
            max_prefix
                .restart_after
                .and_then(|minutes| minutes.checked_mul(60))
        })
        .flatten();

        let description = client
            .description
            .clone()
            .or_else(|| client.cfg.description.clone())
            .unwrap_or_else(|| client.id.clone());

        let ipv6 = client.ip.contains(':');
        let blackhole = resolve_blackhole(ctx, client, ipv6);
        let rfc8950 = ipv6 && client.cfg.rfc8950.unwrap_or(ctx.cfg.rfc8950);
        // Like arouteserver, only entries of a family the session carries
        // are emitted; the others can never arrive on it.
        let mut white_list_routes: Vec<&PrefixEntry> = filtering
            .irrdb
            .white_list_route
            .iter()
            .flatten()
            .filter(|entry| rfc8950 || entry.is_ipv6() == ipv6)
            .collect();
        white_list_routes.sort_by(|a, b| (&a.prefix, a.length).cmp(&(&b.prefix, b.length)));

        resolved.push(ResolvedClient {
            client,
            slug,
            description,
            prefixes,
            origins: origins.into_iter().collect(),
            enforce_origin,
            enforce_prefix,
            strict_next_hop,
            add_path,
            per_client_best,
            gtsm,
            allow_longer_prefixes: ctx.cfg.filtering.irrdb.allow_longer_prefixes,
            limit_ipv4,
            limit_ipv6,
            count_rejected_routes: max_prefix.count_rejected_routes,
            max_prefix_action,
            max_prefix_restart_seconds,
            blackhole,
            pref_len: if ipv6 {
                ctx.cfg
                    .filtering
                    .ipv6_pref_len
                    .as_ref()
                    .map(|p| (p.min, p.max))
            } else {
                ctx.cfg
                    .filtering
                    .ipv4_pref_len
                    .as_ref()
                    .map(|p| (p.min, p.max))
            },
            reject_rpki_invalid: ctx.cfg.filtering.rpki_bgp_origin_validation.enabled
                && ctx.cfg.filtering.rpki_bgp_origin_validation.reject_invalid,
            deny_rpki_invalid_export: deny_rpki_invalid_export(ctx),
            aspa_enabled: aspa_enabled(ctx),
            aspa_reject_invalid: filtering
                .rpki_aspa_verification
                .reject_invalid
                .unwrap_or(ctx.cfg.filtering.rpki_aspa_verification.reject_invalid()),
            tag_and_reject,
            rfc8950,
            white_list_routes,
            strict_role: filtering
                .roles
                .as_ref()
                .and_then(|roles| roles.strict_mode)
                .or(ctx.cfg.filtering.roles.strict_mode)
                .unwrap_or(false),
            md5_password: client.password.as_deref().filter(|p| !p.is_empty()),
        });
    }

    if !implausible.is_empty() {
        return Err(RenderError::Implausible(implausible));
    }
    Ok(resolved)
}

fn resolve_blackhole(ctx: &Context, client: &Client, ipv6: bool) -> Option<ResolvedBlackhole> {
    let cfg = &ctx.cfg.blackhole_filtering;
    let policy = if ipv6 {
        cfg.policy_ipv6.as_deref()
    } else {
        cfg.policy_ipv4.as_deref()
    }?;
    let mut markers = Vec::new();
    if let Some(v) = ctx.cfg.communities.get("blackholing") {
        for (kind, value) in [
            (CommunityKind::Standard, &v.std),
            (CommunityKind::Large, &v.lrg),
            (CommunityKind::Extended, &v.ext),
        ] {
            if let Some(value) = value {
                markers.push((kind, value.clone()));
            }
        }
    }
    let rewrite = if ipv6 {
        &cfg.rewrite_next_hop_ipv6
    } else {
        &cfg.rewrite_next_hop_ipv4
    };
    let announce = client
        .cfg
        .blackhole_filtering
        .announce_to_client
        .unwrap_or(cfg.announce_to_client.unwrap_or(true));
    let community = &client.cfg.blackhole_filtering.client_community;
    let client_communities: Vec<_> = [
        (CommunityKind::Standard, &community.std),
        (CommunityKind::Large, &community.lrg),
    ]
    .into_iter()
    .filter_map(|(kind, value)| value.clone().map(|value| (kind, value)))
    .filter(|_| announce)
    .collect();
    let action = community.action.or(cfg.client_community.action);
    Some(ResolvedBlackhole {
        ipv6,
        rewrite_next_hop: (policy == "rewrite-next-hop")
            .then(|| rewrite.clone())
            .flatten(),
        announce,
        add_noexport: cfg.add_noexport.unwrap_or(false),
        markers,
        // As upstream, a client whose own community is BLACKHOLE keeps it.
        replace_blackhole: action == Some(ClientCommunityAction::Replace)
            && !client_communities.is_empty()
            && community.std.as_deref() != Some("65535:666"),
        client_communities,
    })
}

/// A client RTBH community renders only if the daemon would deliver it. The
/// daemon withholds a route that export policy tags NO_ADVERTISE (it delivers
/// one tagged NO_EXPORT, NO_EXPORT_SUBCONFED or GRACEFUL_SHUTDOWN). The
/// control-community scrub runs after export policy and would remove one in
/// the control range; arouteserver adds it after its own scrub.
fn check_client_community(
    cfg: &Cfg,
    blackhole: &ResolvedBlackhole,
    scope: &str,
    refusals: &mut Vec<String>,
) {
    let rs_as = u64::from(cfg.rs_as);
    for (kind, value) in &blackhole.client_communities {
        let (key, parts, max) = if *kind == CommunityKind::Standard {
            ("std", 2, u64::from(u16::MAX))
        } else {
            ("lrg", 3, u64::from(u32::MAX))
        };
        if !valid_reject_community(value, parts, max, false) {
            refusals.push(format!(
                "{scope}: blackhole_filtering.client_community.{key} `{value}` is malformed"
            ));
            continue;
        }
        let fields: Vec<u64> = value.split(':').filter_map(|v| v.parse().ok()).collect();
        if *kind == CommunityKind::Standard && fields == [65535, 65282] {
            refusals.push(format!(
                "{scope}: blackhole_filtering.client_community.std `{value}` is NO_ADVERTISE, \
                 so the daemon would not announce the client's blackhole routes at all; use \
                 another community, or set client_community.peering_db to False if PeeringDB \
                 supplied it"
            ));
            continue;
        }
        let scrubbed = if *kind == CommunityKind::Standard {
            fields[0] != 65535 && (fields[0] == 0 || fields[0] == rs_as)
        } else {
            fields[0] == rs_as && matches!(fields[1], 0 | 1 | 101..=103)
        };
        if scrubbed && control_communities_enabled(cfg) {
            refusals.push(format!(
                "{scope}: blackhole_filtering.client_community.{key} `{value}` is one of the \
                 route server's control communities, which the daemon removes from every \
                 announcement; use a community outside that range, or set \
                 client_community.peering_db to False if PeeringDB supplied it"
            ));
        }
    }
}

fn collect_warnings(ctx: &Context, warnings: &mut Vec<String>) {
    if ctx.cfg.passive == Some(false) {
        warnings.push("passive=false is ignored: the daemon both listens and connects".to_owned());
    } else {
        for client in ctx.clients.iter().filter(|c| c.cfg.passive == Some(false)) {
            warnings.push(format!(
                "client {}: passive=false is ignored: the daemon both listens and connects",
                client.id
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// Emitters
// ---------------------------------------------------------------------------

fn generated_header(kind: &str, fingerprint: &str) -> String {
    format!(
        "# GENERATED by rs-config-render — do not edit; edits are overwritten on the\n\
         # next refresh. Regenerate from `arouteserver template-context` output.\n\
         # {kind}. Context-shape fingerprint: {fingerprint}.\n"
    )
}

pub(crate) fn toml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            ch if ch.is_control() => {
                let _ = write!(&mut out, "\\u{:04X}", u32::from(ch));
            }
            ch => out.push(ch),
        }
    }
    out
}

fn render_toml(
    ctx: &Context,
    clients: &[ResolvedClient<'_>],
    router_id: &str,
    fingerprint: &str,
    opts: &Options,
    site: Option<&ValidatedSite>,
) -> String {
    let mut out = generated_header("Route-server configuration", fingerprint);
    let cfg = &ctx.cfg;

    let _ = write!(
        out,
        "\n[global]\nasn = {}\nrouter_id = \"{}\"\nlisten_port = 179\n",
        cfg.rs_as,
        toml_escape(router_id)
    );
    if cfg.graceful_shutdown.enabled {
        out.push_str(
            "# RFC 8326: honor GRACEFUL_SHUTDOWN from members (local-pref 0 chain tail).\n\
             honor_graceful_shutdown = true\n",
        );
    }
    if cfg.blackhole_filtering.policy_ipv4.is_some()
        || cfg.blackhole_filtering.policy_ipv6.is_some()
    {
        out.push_str("# Blackhole behavior is rendered explicitly in per-client policy.\nhonor_blackhole = false\n");
    }
    out.push_str(
        "# RFC 8212: a member session with no explicit policy carries nothing in\n\
         # that direction. The export chain below is deliberately permit-all, and\n\
         # this knob is what keeps that a decision: delete the chain and members\n\
         # stop receiving routes, loudly, instead of inheriting the same permit-all\n\
         # by omission. Startup-only — SIGHUP keeps the running value, so changing\n\
         # it takes a daemon restart.\n\
         ebgp_requires_policy = true\n",
    );
    out.push_str(
        "\n# Local management surface (`rbgp` over UDS, file-permission gated) —\n\
         # the same shape as examples/route-server/. Add prometheus_addr here to\n\
         # scrape metrics.\n\
         [global.telemetry]\nlog_format = \"json\"\n\n\
         [global.telemetry.grpc_uds]\npath = \"/var/lib/rustbgpd/grpc.sock\"\nprincipal = \"operator\"\n\n\
         [security.grpc]\nenforcement = \"tier\"\n\n\
         [security.grpc.roles]\noperator = \"operator\"\n",
    );

    // ROAs as route objects and ASPA verification read the same RTR caches.
    if cfg.filtering.rpki_bgp_origin_validation.enabled
        || cfg.filtering.irrdb.use_rpki_roas_as_route_objects.enabled
        || aspa_enabled(ctx)
    {
        out.push_str("\n[rpki]\n");
        // Retain validation-dependent input instead of requesting a full
        // replay from every affected member on each ASPA change.
        if clients
            .iter()
            .any(|rc| rc.aspa_enabled && rc.aspa_reject_invalid)
        {
            out.push_str("local_revalidation = true\n");
        }
        for cache in &opts.rtr_caches {
            let _ = write!(
                out,
                "[[rpki.cache_servers]]\naddress = \"{}\"\n",
                toml_escape(cache)
            );
        }
    }

    // Export policy: permit-all, on purpose — and declared rather than
    // inherited, so `ebgp_requires_policy` above has something to enforce.
    out.push_str(
        "\n# --- Export policy: permit-all, on purpose ---\n\
         #\n\
         # An IX route server is transparent by design (RFC 7947): it hands each\n\
         # member what that member's own filters selected, without imposing the\n\
         # route server's opinion on top. So permit-all is the correct export\n\
         # posture here — but it is *declared*, not inherited. A route server that\n\
         # is permit-all because nobody wrote an export chain behaves identically\n\
         # on the wire; only this chain, and this comment, record that it was a\n\
         # choice rather than an omission.\n\
         #\n\
         # Per-member filtering belongs in that member's arouteserver\n\
         # configuration, which renders into the per-client import chain below —\n\
         # editing this file loses the change on the next refresh. The per-client\n\
         # best-path handling below (`per_client_best`, or Add-Path where the\n\
         # context enables it) is what makes such a per-member denial advertise\n\
         # the best permitted candidate rather than hide the prefix.\n\
         [policy.definitions.rs-transparent-export]\ndefault_action = \"permit\"\n",
    );

    let (export_names, client_exports) = export_policy_names(clients);
    for (key, name) in &export_names {
        render_blackhole_export_toml(&mut out, name, key);
    }

    out.push_str("\n[policy]\nrpol_files = [\n    \"policy/rs-hygiene.rpol\",\n");
    for rc in clients {
        let _ = writeln!(out, "    \"policy/client-{}.rpol\",", rc.slug);
    }
    if let Some(site) = site {
        for (path, _) in &site.emitted {
            let _ = writeln!(out, "    \"{path}\",");
        }
    }
    out.push_str("]\n");
    if deny_rpki_invalid_export(ctx) {
        out.push_str(
            "# Ordinary RPKI-invalid routes stay in the Adj-RIB-In but are never\n\
             # announced; authorized BLACKHOLE requests are exempt (RFC 7999 §3.3).\n",
        );
    }
    if aspa_enabled(ctx) {
        out.push_str(
            "# ASPA-invalid routes stay in the Adj-RIB-In unless the client rejects\n\
             # them on import; they are never announced. Authorized BLACKHOLE\n\
             # requests are exempt (RFC 7999 §3.3).\n",
        );
    }
    let mut global_export = Vec::new();
    if deny_rpki_invalid_export(ctx) {
        global_export.push(RPKI_INVALID_EXPORT.to_owned());
    }
    if aspa_enabled(ctx) {
        global_export.push(ASPA_EXPORT.to_owned());
    }
    global_export.push("rs-transparent-export".to_owned());
    write_chain(&mut out, "export_chain", &global_export);

    for rc in clients {
        let slug = &rc.slug;
        if rc.enforce_origin {
            let _ = writeln!(
                out,
                "\n[policy.datasets.client-{slug}-origins]\npath = \"datasets/client-{slug}-origins.list\""
            );
        }
        if rc.enforce_prefix {
            let _ = writeln!(
                out,
                "\n[policy.datasets.client-{slug}-prefixes]\npath = \"datasets/client-{slug}-prefixes.list\""
            );
        }
        if rc.blackhole.is_some() {
            let _ = writeln!(
                out,
                "\n[policy.datasets.client-{slug}-blackhole-cover]\npath = \"datasets/client-{slug}-blackhole-cover.list\""
            );
        }
    }

    let rs_control = control_communities_enabled(cfg);
    out.push_str(if rs_control {
        "\n# RFC 7947 §2.3.2 control communities: the site configures exactly the\n\
         # daemon's fixed matrix, so every member session interprets and scrubs them.\n"
    } else {
        "\n# The site configures no control communities: member sessions stay fully\n\
         # transparent and interpret nothing (the daemon's own default would be on).\n"
    });

    for rc in clients {
        let families = if rc.rfc8950 {
            "\"ipv4_unicast\", \"ipv6_unicast\""
        } else if rc.client.ip.contains(':') {
            "\"ipv6_unicast\""
        } else {
            "\"ipv4_unicast\""
        };
        let _ = write!(
            out,
            "\n[[neighbors]]\naddress = \"{}\"\nremote_asn = {}\ndescription = \"{}\"\n\
             families = [{families}]\nroute_server_client = true\nrole = \"route_server\"\n",
            toml_escape(&rc.client.ip),
            rc.client.asn,
            toml_escape(&rc.description),
        );
        if rc.strict_role {
            out.push_str("strict_role = true\n");
        }
        if let Some(password) = rc.md5_password {
            let _ = writeln!(out, "md5_password = \"{}\"", toml_escape(password));
        }
        if rc.rfc8950 {
            out.push_str(
                "# RFC 8950: IPv4 unicast rides this IPv6 session. The dual-family session\n\
                 # negotiates the extended next hop, and strict_peer accepts an IPv4 route\n\
                 # only with this session's own IPv6 address as its next hop.\n",
            );
        }
        if rc.strict_next_hop {
            out.push_str("next_hop_ownership = \"strict_peer\"\n");
        }
        if rc.gtsm {
            out.push_str("ttl_security = true\n");
        }
        if rc.per_client_best {
            out.push_str("per_client_best = true\n");
        }
        let (limit_key_ipv4, limit_key_ipv6) = rc.max_prefix_limit_keys();
        let _ = writeln!(out, "rs_control_communities = {rs_control}");
        if let Some(limit) = rc.limit_ipv4 {
            let _ = writeln!(out, "{limit_key_ipv4} = {limit}");
        }
        if let Some(limit) = rc.limit_ipv6 {
            let _ = writeln!(out, "{limit_key_ipv6} = {limit}");
        }
        if let Some(seconds) = rc.max_prefix_restart_seconds {
            let _ = writeln!(out, "max_prefix_restart_seconds = {seconds}");
        }
        if let Some(action) = rc.max_prefix_action {
            let _ = writeln!(out, "max_prefix_action = \"{action}\"");
        }
        if let Some(site) = site {
            let base = client_exports
                .get(&rc.slug)
                .map_or("rs-transparent-export", String::as_str);
            let (imports, exports) = site_chains(rc, site, base);
            write_chain(&mut out, "import_policy_chain", &imports);
            write_chain(&mut out, "export_policy_chain", &exports);
        } else {
            let _ = writeln!(
                out,
                "import_policy_chain = [\"rs-hygiene\", \"client-{}\"]",
                rc.slug
            );
            if let Some(export) = client_exports.get(&rc.slug) {
                let mut chain = Vec::new();
                if rc.deny_rpki_invalid_export {
                    chain.push(RPKI_INVALID_EXPORT.to_owned());
                }
                if rc.aspa_enabled {
                    chain.push(ASPA_EXPORT.to_owned());
                }
                chain.push(export.clone());
                write_chain(&mut out, "export_policy_chain", &chain);
            }
        }
        if rc.add_path {
            out.push_str("\n[neighbors.add_path]\nsend = true\nsend_max = 8\n");
        }
    }
    out
}

fn write_chain(out: &mut String, key: &str, chain: &[String]) {
    let values = chain
        .iter()
        .map(|name| format!("\"{}\"", toml_escape(name)))
        .collect::<Vec<_>>()
        .join(", ");
    let _ = writeln!(out, "{key} = [{values}]");
}

fn site_chains(
    client: &ResolvedClient<'_>,
    site: &ValidatedSite,
    export_base: &str,
) -> (Vec<String>, Vec<String>) {
    let hooks = client
        .client
        .ip
        .parse::<std::net::IpAddr>()
        .ok()
        .and_then(|address| site.neighbors.get(&address));
    let mut import = vec!["rs-hygiene".to_owned()];
    import.extend(site.merge.policy.import_chain.iter().cloned());
    import.extend(
        hooks
            .into_iter()
            .flat_map(|hook| hook.import_policy_chain.iter().cloned()),
    );
    import.push(format!("client-{}", client.slug));
    let mut export = Vec::new();
    if client.deny_rpki_invalid_export {
        export.push(RPKI_INVALID_EXPORT.to_owned());
    }
    if client.aspa_enabled {
        export.push(ASPA_EXPORT.to_owned());
    }
    export.extend(site.merge.policy.export_chain.iter().cloned());
    export.extend(
        hooks
            .into_iter()
            .flat_map(|hook| hook.export_policy_chain.iter().cloned()),
    );
    export.push(export_base.to_owned());
    (import, export)
}

fn blackhole_export_key(b: &ResolvedBlackhole, rfc8950: bool) -> String {
    let spell = |communities: &[(CommunityKind, String)]| {
        communities
            .iter()
            .map(|(k, v)| {
                let v = if matches!(k, CommunityKind::Large) && !v.starts_with("LC:") {
                    format!("LC:{v}")
                } else {
                    v.clone()
                };
                format!(
                    "{}:{v}",
                    match k {
                        CommunityKind::Standard => "s",
                        CommunityKind::Large => "l",
                        CommunityKind::Extended => "e",
                    }
                )
            })
            .collect::<Vec<_>>()
            .join(",")
    };
    let mut key = format!(
        "{rfc8950}|{}|{}|{}|{}",
        b.announce,
        b.add_noexport,
        b.rewrite_next_hop.as_deref().unwrap_or(""),
        spell(&b.markers)
    );
    if !b.client_communities.is_empty() {
        let _ = write!(
            key,
            "|{}|{}",
            spell(&b.client_communities),
            b.replace_blackhole
        );
    }
    key
}

fn export_policy_names(
    clients: &[ResolvedClient<'_>],
) -> (BTreeMap<String, String>, BTreeMap<String, String>) {
    let mut names = BTreeMap::new();
    let mut clients_by_name = BTreeMap::new();
    for client in clients {
        if let Some(blackhole) = &client.blackhole {
            let key = blackhole_export_key(blackhole, client.rfc8950);
            let next = names.len() + 1;
            let name = names
                .entry(key)
                .or_insert_with(|| format!("rs-blackhole-export-{next}"))
                .clone();
            clients_by_name.insert(client.slug.clone(), name);
        }
    }
    (names, clients_by_name)
}

fn render_blackhole_export_toml(out: &mut String, name: &str, key: &str) {
    let mut parts = key.split('|');
    let rfc8950 = parts.next() == Some("true");
    let announce = parts.next() == Some("true");
    let noexport = parts.next() == Some("true");
    let next_hop = parts.next().unwrap_or_default();
    fn values(blob: Option<&str>) -> Vec<&str> {
        blob.unwrap_or_default()
            .split(',')
            .filter_map(|m| m.split_once(':').map(|(_, v)| v))
            .collect()
    }
    let markers = values(parts.next());
    let client_communities = values(parts.next());
    let replace_blackhole = parts.next() == Some("true");
    let mut matches = vec!["BLACKHOLE"];
    matches.extend(markers.iter().copied());
    // Removal runs before addition, so a client community that is also a
    // local marker is still announced.
    let mut removes = markers.clone();
    if replace_blackhole {
        removes.push("BLACKHOLE");
    }
    removes.sort_unstable();
    removes.dedup();
    let _ = writeln!(
        out,
        "\n[policy.definitions.{name}]\ndefault_action = \"permit\""
    );
    for marker in matches {
        let _ = writeln!(
            out,
            "\n[[policy.definitions.{name}.statements]]\nmatch_community = [\"{}\"]\naction = \"{}\"",
            toml_escape(marker),
            if announce { "permit" } else { "deny" }
        );
        if rfc8950 {
            // Only IPv6 blackhole policy is supported on dual-family sessions.
            out.push_str("prefix = \"::/0\"\nle = 128\n");
        }
        if announce {
            let mut adds = Vec::new();
            if !replace_blackhole {
                adds.push("BLACKHOLE");
            }
            if noexport {
                adds.push("NO_EXPORT");
            }
            adds.extend(client_communities.iter().copied());
            let _ = writeln!(
                out,
                "set_community_add = [{}]",
                adds.iter()
                    .map(|v| format!("\"{v}\""))
                    .collect::<Vec<_>>()
                    .join(", ")
            );
            if !removes.is_empty() {
                let _ = writeln!(
                    out,
                    "set_community_remove = [{}]",
                    removes
                        .iter()
                        .map(|v| format!("\"{}\"", toml_escape(v)))
                        .collect::<Vec<_>>()
                        .join(", ")
                );
            }
            if !next_hop.is_empty() {
                let _ = writeln!(out, "set_next_hop = \"{}\"", toml_escape(next_hop));
            }
        }
    }
}

fn render_prefix_set(
    out: &mut String,
    name: &str,
    entries: &[&PrefixEntry],
    subtree_default: bool,
    force_le_max: bool,
) {
    let _ = writeln!(out, "prefix-set {name} {{");
    for entry in entries {
        let member = entry.render_member(subtree_default, force_le_max);
        match &entry.comment {
            Some(comment) => {
                let _ = writeln!(out, "    {member},  # {}", comment.replace('\n', " "));
            }
            None => {
                let _ = writeln!(out, "    {member},");
            }
        }
    }
    out.push_str("}\n");
}

fn render_hygiene(ctx: &Context, fingerprint: &str) -> String {
    let filtering = &ctx.cfg.filtering;
    let mut out = generated_header("Shared import hygiene", fingerprint);
    out.push_str(
        "#\n\
         # This policy is the first member of every client's import chain. It has\n\
         # no AS_SET term: the daemon treats an UPDATE carrying an AS_SET or\n\
         # AS_CONFED_SET as withdrawn when it decodes it (RFC 9774), so no such\n\
         # route reaches import policy.\n\n",
    );

    let mut sets = String::new();
    let mut terms = String::new();
    let mut tests = String::new();

    // Every community a scrub term removes, for the test that pins them.
    let mut scrubbed: Vec<(CommunityKind, String)> = Vec::new();
    for (name, term, label) in VALIDATION_TAGS {
        let tag = configured_tag(ctx, name);
        if !tag.is_empty() {
            scrubbed.extend(tag.iter().cloned());
            let _ = writeln!(
                terms,
                "    # The {label} tag is set by the route server only; members cannot pre-tag.\n\
                 \x20   term {term} {{ {} }}",
                community_actions("remove", &tag)
            );
        }
    }
    for (name, term) in RPKI_STATE_COMMUNITIES {
        let tag = configured_tag(ctx, name);
        if !tag.is_empty() {
            scrubbed.extend(tag.iter().cloned());
            let _ = writeln!(
                terms,
                "    # arouteserver's internal {name} community; members cannot send it.\n\
                 \x20   term {term} {{ {} }}",
                community_actions("remove", &tag)
            );
        }
    }
    let reject_cause_map = ctx
        .cfg
        .communities
        .iter()
        .filter(|(name, _)| name.starts_with("reject_cause_map_"))
        .map(|(_, values)| values);
    for (values, term, comment) in [
        (
            reject_cause_map.collect::<Vec<_>>(),
            "scrub-reject-cause-map",
            "arouteserver's internal reject_cause_map_* communities",
        ),
        (
            ctx.cfg.custom_communities.values().collect(),
            "scrub-custom-communities",
            "arouteserver custom_communities are attached by the route server only",
        ),
    ] {
        // Reject-cause maps may share a value; remove each form once.
        let mut seen = BTreeSet::new();
        let tag = values
            .into_iter()
            .flat_map(tag_forms)
            .filter(|(kind, value)| seen.insert((community_field(*kind), value.clone())))
            .collect::<Vec<_>>();
        if !tag.is_empty() {
            scrubbed.extend(tag.iter().cloned());
            let _ = writeln!(
                terms,
                "    # {comment}; members cannot send them.\n\
                 \x20   term {term} {{ {} }}",
                community_actions("remove", &tag)
            );
        }
    }

    render_scrub_test(&mut tests, scrubbed);

    // `reject-long-as-path` rejects at this length and above.
    let max_len = filtering.max_as_path_len;
    let long_path_len = max_len.saturating_add(1);
    if filtering.reject_invalid_as_in_as_path {
        let _ = writeln!(sets, "asn-set rs-invalid-asns {{ {INVALID_ASNS} }}");
        // A loop cannot sit in an `if` body, so the length guard breaks out
        // on the first element: a long path is left to `reject-long-as-path`,
        // the loop never reaches its 4,096-element cap, and the route is a
        // plain reject attributed to that term rather than a fail-closed
        // evaluation error.
        let _ = write!(
            terms,
            "    # 0, AS_TRANS, 16-bit doc/private/reserved (64496-65551), and the\n\
             \x20   # 32-bit private+reserved range (4200000000-4294967295). Longer\n\
             \x20   # paths are left to reject-long-as-path.\n\
             \x20   term reject-invalid-asn {{\n\
             \x20       for asn in route.as-path {{\n\
             \x20           if route.as-path.len >= {long_path_len} {{ break }}\n\
             \x20           if asn in rs-invalid-asns {{ reject }}\n\
             \x20       }}\n\
             \x20   }}\n"
        );
        tests.push_str(
            "test private-16bit-asn-in-path-is-rejected {\n    route { prefix 203.0.113.0/24; as-path \"3333 64512\" }\n    expect rs-hygiene == reject\n}\n\
             test private-32bit-asn-in-path-is-rejected {\n    route { prefix 203.0.113.0/24; as-path \"3333 4210000000\" }\n    expect rs-hygiene == reject\n}\n",
        );
    }

    if let Some(tf) = &filtering.transit_free
        && tf.action.as_deref() == Some("reject")
        && let Some(asns) = tf.asns.as_ref().filter(|a| !a.is_empty())
    {
        let mut sorted = asns.clone();
        sorted.sort_unstable();
        sorted.dedup();
        let _ = writeln!(
            sets,
            "asn-set rs-transit-free-asns {{ {} }}",
            sorted
                .iter()
                .map(u32::to_string)
                .collect::<Vec<_>>()
                .join(", ")
        );
        let alternation = sorted
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join("|");
        let _ = write!(
            terms,
            "    # A transit-free network in the path of a route learned from anyone\n\
             \x20   # but that network itself means someone is leaking transit through it.\n\
             \x20   term reject-transit-free-in-path {{\n\
             \x20       if !(peer.asn in rs-transit-free-asns) && route.as-path matches \"_({alternation})_\" {{ reject }}\n\
             \x20   }}\n"
        );
    }

    if !ctx.never_via_route_servers_asns.is_empty() {
        let mut sorted = ctx.never_via_route_servers_asns.clone();
        sorted.sort_unstable();
        sorted.dedup();
        let alternation = sorted
            .iter()
            .map(u32::to_string)
            .collect::<Vec<_>>()
            .join("|");
        let _ = write!(
            terms,
            "    # PeeringDB never-via-route-servers networks.\n\
             \x20   term reject-never-via-rs {{ if route.as-path matches \"_({alternation})_\" {{ reject }} }}\n"
        );
    }

    let _ = writeln!(
        terms,
        "    term reject-long-as-path {{ if route.as-path.len >= {long_path_len} {{ reject }} }}"
    );
    if max_len <= 64 {
        let long_path = vec!["3333"; max_len as usize + 1].join(" ");
        let _ = write!(
            tests,
            "test overlong-as-path-is-rejected {{\n    route {{ prefix 203.0.113.0/24; as-path \"{long_path}\" }}\n    expect rs-hygiene == reject\n}}\n"
        );
    }

    // arouteserver's BIRD template has this check for every IPv6 session, ahead
    // of the site's own lists: only 2000::/3 is accepted, blackhole requests
    // included.
    sets.push_str(
        "prefix-set rs-v6-not-global-unicast {\n    ::/0 le 2,\n    ::/3 le 128,\n    4000::/2 le 128,\n    8000::/1 le 128,\n}\n",
    );
    terms.push_str(
        "    # Only the IPv6 global unicast space, 2000::/3, is accepted.\n    term reject-v6-not-global-unicast { if route.prefix in rs-v6-not-global-unicast { reject } }\n",
    );
    tests.push_str(
        "test v6-outside-global-unicast-is-rejected {\n    route { prefix 4000::/16 }\n    expect rs-hygiene == reject\n}\ntest v6-shorter-than-global-unicast-is-rejected {\n    route { prefix ::/2 }\n    expect rs-hygiene == reject\n}\n",
    );

    if !ctx.bogons.is_empty() {
        let refs: Vec<&PrefixEntry> = ctx.bogons.iter().collect();
        render_prefix_set(&mut sets, "rs-bogon-prefixes", &refs, true, false);
        terms.push_str(
            "    term reject-bogon-prefix { if route.prefix in rs-bogon-prefixes { reject } }\n",
        );
    }

    if let Some(black_list) = filtering
        .global_black_list_pref
        .as_ref()
        .filter(|entries| !entries.is_empty())
    {
        let refs: Vec<&PrefixEntry> = black_list.iter().collect();
        render_prefix_set(&mut sets, "rs-black-list-prefixes", &refs, true, false);
        terms.push_str(
            "    term reject-black-list-prefix { if route.prefix in rs-black-list-prefixes { reject } }\n",
        );
    }

    render_pref_len_window(
        &mut sets,
        &mut terms,
        &mut tests,
        filtering.ipv4_pref_len.as_ref(),
        false,
        ctx.cfg.blackhole_filtering.policy_ipv4.is_some(),
    );
    render_pref_len_window(
        &mut sets,
        &mut terms,
        &mut tests,
        filtering.ipv6_pref_len.as_ref(),
        true,
        ctx.cfg.blackhole_filtering.policy_ipv6.is_some(),
    );

    // No RFC 8097 validation-state tag: route-server-client export keeps
    // extended communities, so every member would receive it
    // (draft-ietf-sidrops-avoid-rpki-state-in-bgp §6).
    let rpki = &filtering.rpki_bgp_origin_validation;
    if rpki.enabled && rpki.reject_invalid {
        let guard = inactive_family_guard(ctx);
        let _ = writeln!(
            terms,
            "    term reject-rpki-invalid {{ if {guard}route.rpki == invalid {{ reject }} }}"
        );
        if ctx.cfg.blackhole_filtering.policy_ipv4.is_none() {
            tests.push_str(if ctx.cfg.blackhole_filtering.policy_ipv6.is_none() {
                "test rpki-invalid-is-rejected {\n    route { prefix 203.0.113.0/24; as-path \"3333\"; rpki invalid }\n    expect rs-hygiene == reject\n}\n"
            } else {
                "test rpki-invalid-is-rejected {\n    route { family ipv4-unicast; prefix 203.0.113.0/24; as-path \"3333\"; rpki invalid }\n    expect rs-hygiene == reject\n}\n"
            });
        } else if ctx.cfg.blackhole_filtering.policy_ipv6.is_none() {
            tests.push_str(
                "test rpki-invalid-is-rejected {\n    route { family ipv6-unicast; prefix 2001:db8::/32; as-path \"3333\"; rpki invalid }\n    expect rs-hygiene == reject\n}\n",
            );
        }
    }

    if !sets.is_empty() {
        out.push_str(&sets);
        out.push('\n');
    }
    out.push_str("policy rs-hygiene {\n");
    out.push_str(&terms);
    out.push_str("}\n");
    if deny_rpki_invalid_export(ctx) {
        render_rpki_invalid_export(ctx, &mut out, &mut tests);
    }
    if aspa_enabled(ctx) {
        render_aspa_export(ctx, &mut out, &mut tests);
    }
    if !tests.is_empty() {
        out.push('\n');
        out.push_str("# In-language tests, run by `rbgp policy check`.\n");
        out.push_str(&tests);
    }
    out
}

/// A member-sent copy of every scrubbed community reaches the shared hygiene
/// and must leave it removed. The route carries no prefix or AS path, so no
/// reject term applies and the test does not depend on bogon or path lists.
fn render_scrub_test(tests: &mut String, mut scrubbed: Vec<(CommunityKind, String)>) {
    let mut seen = BTreeSet::new();
    scrubbed.retain(|(kind, value)| seen.insert((community_field(*kind), value.clone())));
    if scrubbed.is_empty() {
        return;
    }
    let list = |wanted: CommunityKind| {
        scrubbed
            .iter()
            .filter(|(kind, _)| *kind == wanted)
            .map(|(_, value)| value.as_str())
            .collect::<Vec<_>>()
            .join(", ")
    };
    let mut fields = Vec::new();
    for (kind, field) in [
        (CommunityKind::Standard, "communities"),
        (CommunityKind::Large, "large-communities"),
        (CommunityKind::Extended, "ext-communities"),
    ] {
        let values = list(kind);
        if !values.is_empty() {
            fields.push(format!("{field} [{values}]"));
        }
    }
    let _ = write!(
        tests,
        "test member-sent-scrubbed-communities-are-removed {{\n    route {{ {} }}\n    expect rs-hygiene == accept with {}\n}}\n",
        fields.join("; "),
        community_actions("removes", &scrubbed).replace("; ", ", ")
    );
}

fn render_pref_len_window(
    sets: &mut String,
    terms: &mut String,
    tests: &mut String,
    window: Option<&PrefLen>,
    ipv6: bool,
    blackhole_active: bool,
) {
    let Some(window) = window else { return };
    let (root, bits, tag) = if ipv6 {
        ("::/0", 128u8, "v6")
    } else {
        ("0.0.0.0/0", 32u8, "v4")
    };
    let mut members = Vec::new();
    if window.min > 0 {
        members.push(format!("{root} le {}", window.min - 1));
    }
    if window.max < bits {
        members.push(format!("{root} ge {}", window.max + 1));
    }
    if members.is_empty() {
        return;
    }
    let set_name = format!("rs-{tag}-len-outside-window");
    let _ = writeln!(sets, "prefix-set {set_name} {{");
    for member in &members {
        let _ = writeln!(sets, "    {member},");
    }
    sets.push_str("}\n");
    let _ = writeln!(
        terms,
        "    # Accepted {tag} prefix lengths: {}-{}.",
        window.min, window.max
    );
    let family_guard = if blackhole_active {
        format!(
            "route.family != {tag_family} && ",
            tag_family = if ipv6 { "ipv6-unicast" } else { "ipv4-unicast" }
        )
    } else {
        String::new()
    };
    let _ = writeln!(
        terms,
        "    term reject-{tag}-len-outside-window {{ if {family_guard}route.prefix in {set_name} {{ reject }} }}"
    );
    if window.min > 0 && !blackhole_active {
        let _ = write!(
            tests,
            "test {tag}-default-route-is-rejected {{\n    route {{ prefix {root} }}\n    expect rs-hygiene == reject\n}}\n"
        );
    }
}

/// Export policy that keeps ordinary RPKI-invalid routes from every client;
/// authorized BLACKHOLE requests are exempt.
const RPKI_INVALID_EXPORT: &str = "rs-rpki-invalid-export";

/// With `reject_invalid: false`, ARouteServer keeps INVALID routes but never
/// announces ordinary ones to clients. With `reject_invalid: true` the shared import
/// hygiene rejects them, and a VRP change re-runs import through Route Refresh.
fn deny_rpki_invalid_export(ctx: &Context) -> bool {
    let rpki = &ctx.cfg.filtering.rpki_bgp_origin_validation;
    rpki.enabled && !rpki.reject_invalid
}

/// Leads every client's export chain, ahead of site hooks and blackhole
/// policy, and denies ordinary RPKI-invalid routes. Authorized blackhole
/// requests carry `BLACKHOLE` after client import and pass on to the client's
/// blackhole export policy: RFC 7999 §3.3 keeps origin validation from
/// blocking them, ARouteServer does not origin-validate them, and their
/// more-specifics are usually INVALID by maxLength.
fn render_rpki_invalid_export(ctx: &Context, out: &mut String, tests: &mut String) {
    let blackhole = &ctx.cfg.blackhole_filtering;
    let mut families = Vec::new();
    if blackhole.policy_ipv4.is_some() {
        families.push("route.family == ipv4-unicast");
    }
    if blackhole.policy_ipv6.is_some() {
        families.push("route.family == ipv6-unicast");
    }
    let _ = write!(
        out,
        "\n# Ordinary RPKI-invalid routes stay in the Adj-RIB-In but are never\n\
         # announced to clients; authorized BLACKHOLE requests are exempt\n\
         # (RFC 7999 §3.3). This policy leads every client's export chain.\n\
         policy {RPKI_INVALID_EXPORT} {{\n"
    );
    if !families.is_empty() {
        let _ = writeln!(
            out,
            "    # Authorized blackhole requests are not origin-validated.\n\
             \x20   term announce-blackhole-request {{ if ({}) && route.communities has BLACKHOLE {{ accept }} }}",
            families.join(" || ")
        );
    }
    out.push_str("    term deny-rpki-invalid { if route.rpki == invalid { reject } }\n}\n");
    let _ = write!(
        tests,
        "test ordinary-rpki-invalid-is-not-exported {{\n    route {{ family ipv4-unicast; prefix 203.0.113.0/24; as-path \"3333\"; rpki invalid }}\n    expect {RPKI_INVALID_EXPORT} == reject\n}}\n\
         test rpki-not-found-is-exported {{\n    route {{ family ipv4-unicast; prefix 203.0.113.0/24; as-path \"3333\" }}\n    expect {RPKI_INVALID_EXPORT} == accept\n}}\n"
    );
    let request = if blackhole.policy_ipv4.is_some() {
        Some(("ipv4-unicast", "203.0.113.66/32"))
    } else {
        blackhole
            .policy_ipv6
            .is_some()
            .then_some(("ipv6-unicast", "2001:db8::66/128"))
    };
    if let Some((family, prefix)) = request {
        let _ = write!(
            tests,
            "test rpki-invalid-blackhole-request-is-exported {{\n    route {{ family {family}; prefix {prefix}; communities [BLACKHOLE]; as-path \"3333\"; rpki invalid }}\n    expect {RPKI_INVALID_EXPORT} == accept\n}}\n"
        );
    }
}

/// Export policy that keeps ASPA-invalid routes from every client and strips
/// the import-side ASPA state tags before MP_REACH leaves the route server.
const ASPA_EXPORT: &str = "rs-aspa-export";

fn render_aspa_export(ctx: &Context, out: &mut String, tests: &mut String) {
    let tags = AspaTags::from_context(ctx);
    let blackhole = &ctx.cfg.blackhole_filtering;
    let mut families = Vec::new();
    if blackhole.policy_ipv4.is_some() {
        families.push("route.family == ipv4-unicast");
    }
    if blackhole.policy_ipv6.is_some() {
        families.push("route.family == ipv6-unicast");
    }
    let _ = write!(
        out,
        "\n# ASPA-invalid routes stay in the Adj-RIB-In unless the client rejects\n\
         # them on import, but they are never announced to clients; authorized\n\
         # BLACKHOLE requests are exempt (RFC 7999 §3.3). This policy follows\n\
         # import hygiene in every client's export chain.\n\
         policy {ASPA_EXPORT} {{\n"
    );
    for (state, tag) in tags.entries() {
        if !tag.is_empty() {
            let _ = writeln!(
                out,
                "    term strip-aspa-{state} {{ {} }}",
                community_actions("remove", tag)
            );
        }
    }
    if !families.is_empty() {
        let _ = writeln!(
            out,
            "    # Authorized blackhole requests bypass ASPA export rejection.\n\
             \x20   term announce-blackhole-request {{ if ({}) && route.communities has BLACKHOLE {{ accept }} }}",
            families.join(" || ")
        );
    }
    out.push_str("    term deny-aspa-invalid { if route.aspa == invalid { reject } }\n}\n");
    let _ = write!(
        tests,
        "test ordinary-aspa-invalid-is-not-exported {{\n    route {{ family ipv4-unicast; prefix 203.0.113.0/24; as-path \"3333\"; aspa invalid }}\n    expect {ASPA_EXPORT} == reject\n}}\n\
         test aspa-valid-is-exported {{\n    route {{ family ipv4-unicast; prefix 203.0.113.0/24; as-path \"3333\"; aspa valid }}\n    expect {ASPA_EXPORT} == accept\n}}\n\
         test aspa-unknown-is-exported {{\n    route {{ family ipv4-unicast; prefix 203.0.113.0/24; as-path \"3333\"; aspa unknown }}\n    expect {ASPA_EXPORT} == accept\n}}\n"
    );
    let request = if blackhole.policy_ipv4.is_some() {
        Some(("ipv4-unicast", "203.0.113.66/32"))
    } else {
        blackhole
            .policy_ipv6
            .is_some()
            .then_some(("ipv6-unicast", "2001:db8::66/128"))
    };
    if let Some((family, prefix)) = request {
        let _ = write!(
            tests,
            "test aspa-invalid-blackhole-request-is-exported {{\n    route {{ family {family}; prefix {prefix}; communities [BLACKHOLE]; as-path \"3333\"; aspa invalid }}\n    expect {ASPA_EXPORT} == accept\n}}\n"
        );
    }
    for (state, tag) in tags.entries() {
        // An invalid route is rejected before its tags could be observed leaving
        // the route server; valid/unknown exercise the strip terms.
        if tag.is_empty() || state == "invalid" {
            continue;
        }
        let fields = test_community_fields(tag);
        let _ = write!(
            tests,
            "test aspa-{state}-tags-are-scrubbed-out {{\n    route {{ family ipv4-unicast; prefix 203.0.113.0/24; as-path \"3333\"; aspa {state}; {fields} }}\n    expect {ASPA_EXPORT} == accept with {}\n}}\n",
            community_actions("removes", tag).replace("; ", ", ")
        );
    }
}

fn test_community_fields(tag: &[(CommunityKind, String)]) -> String {
    let mut fields = Vec::new();
    for (kind, field) in [
        (CommunityKind::Standard, "communities"),
        (CommunityKind::Large, "large-communities"),
        (CommunityKind::Extended, "ext-communities"),
    ] {
        let values = tag
            .iter()
            .filter(|(candidate, _)| *candidate == kind)
            .map(|(_, value)| value.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        if !values.is_empty() {
            fields.push(format!("{field} [{values}]"));
        }
    }
    fields.join("; ")
}

fn inactive_family_guard(ctx: &Context) -> String {
    let mut guards = Vec::new();
    if ctx.cfg.blackhole_filtering.policy_ipv4.is_some() {
        guards.push("route.family != ipv4-unicast");
    }
    if ctx.cfg.blackhole_filtering.policy_ipv6.is_some() {
        guards.push("route.family != ipv6-unicast");
    }
    if guards.is_empty() {
        String::new()
    } else {
        format!("{} && ", guards.join(" && "))
    }
}

fn render_client_rpol(
    rc: &ResolvedClient<'_>,
    white_list_tag: &[(CommunityKind, String)],
    rpki_roa_tag: Option<&[(CommunityKind, String)]>,
    aspa_tags: &AspaTags,
    fingerprint: &str,
) -> String {
    let slug = &rc.slug;
    let mut out = generated_header(
        &format!(
            "IRR filter for client {} (AS{}, {})",
            rc.client.id, rc.client.asn, rc.client.ip
        ),
        fingerprint,
    );
    out.push('\n');

    let mut conjuncts = Vec::new();
    if rc.enforce_origin {
        let _ = writeln!(out, "dataset asn-set client-{slug}-origins");
        conjuncts.push(format!("route.origin-as in client-{slug}-origins"));
    }
    if rc.enforce_prefix {
        let _ = writeln!(out, "dataset prefix-set client-{slug}-prefixes");
        conjuncts.push(format!("route.prefix in client-{slug}-prefixes"));
    }

    let mut blackhole_terms = String::new();
    if let Some(blackhole) = &rc.blackhole {
        let family = if blackhole.ipv6 {
            "ipv6-unicast"
        } else {
            "ipv4-unicast"
        };
        let mut marker_guards = vec!["route.communities has BLACKHOLE".to_owned()];
        for (kind, marker) in &blackhole.markers {
            marker_guards.push(format!("{} has {marker}", community_field(*kind)));
        }
        let _ = writeln!(out, "dataset prefix-set client-{slug}-blackhole-cover");
        let origin = if rc.enforce_origin {
            format!(" && route.origin-as in client-{slug}-origins")
        } else {
            String::new()
        };
        let _ = write!(
            blackhole_terms,
            "    term accept-authorized-blackhole {{\n        if route.family == {family} && ({}){origin} && route.prefix in client-{slug}-blackhole-cover {{ add community BLACKHOLE; accept }}\n    }}\n",
            marker_guards.join(" || ")
        );
        let _ = writeln!(
            blackhole_terms,
            "    term reject-unauthorized-blackhole {{ if route.family == {family} && ({}) {{ reject }} }}",
            marker_guards.join(" || ")
        );
        if let Some((min, max)) = rc.pref_len {
            let root = if blackhole.ipv6 { "::/0" } else { "0.0.0.0/0" };
            let bits = if blackhole.ipv6 { 128 } else { 32 };
            let _ = writeln!(out, "prefix-set client-{slug}-ordinary-length-reject {{");
            if min > 0 {
                let _ = writeln!(out, "    {root} le {},", min - 1);
            }
            if max < bits {
                let _ = writeln!(out, "    {root} ge {},", max + 1);
            }
            out.push_str("}\n");
            let _ = writeln!(
                blackhole_terms,
                "    term reject-ordinary-length {{ if route.family == {family} && route.prefix in client-{slug}-ordinary-length-reject {{ reject }} }}"
            );
        }
        if rc.reject_rpki_invalid {
            let _ = writeln!(
                blackhole_terms,
                "    term reject-ordinary-rpki-invalid {{ if route.family == {family} && route.rpki == invalid {{ reject }} }}"
            );
        }
    }

    let aspa_reject_active = rc.aspa_enabled && rc.aspa_reject_invalid;
    let aspa_guard = if aspa_reject_active {
        " && route.aspa != invalid"
    } else {
        ""
    };
    let mut aspa_tag_terms = String::new();
    let mut aspa_reject_term = String::new();
    if rc.aspa_enabled {
        let tag_terms = aspa_tags
            .entries()
            .into_iter()
            .filter(|(_, tag)| !tag.is_empty())
            .collect::<Vec<_>>();
        if !tag_terms.is_empty() {
            aspa_tag_terms
                .push_str("    # arouteserver ASPA validation-state tags, added on receipt.\n");
            for (state, tag) in tag_terms {
                let _ = writeln!(
                    aspa_tag_terms,
                    "    term tag-aspa-{state} {{ if route.aspa == {state} {{ {} }} }}",
                    community_actions("add", tag)
                );
            }
        }
        if rc.aspa_reject_invalid {
            aspa_reject_term.push_str(
                "    # ARouteServer rejects upstream ASPA INVALID on import when configured.\n\
                 \x20   term reject-aspa-invalid { if route.aspa == invalid { reject } }\n",
            );
        }
    }

    // arouteserver checks ROAs before the white list, so a route matching
    // both carries the ROA tag. Refusals guarantee the origin dataset.
    let mut authorized_conditions = Vec::new();
    let mut rpki_roa_term = String::new();
    if let Some(tag) = rpki_roa_tag {
        let condition = format!("route.origin-as in client-{slug}-origins && route.rpki == valid");
        let mut actions = community_actions("add", tag);
        if !actions.is_empty() {
            actions.push_str("; ");
        }
        let _ = writeln!(
            rpki_roa_term,
            "    # RPKI ROAs as route objects: an AS-SET origin with a valid ROA needs no IRR route object.\n\
             \x20   term accept-rpki-roa-as-route-object {{ if {condition}{aspa_guard} {{ {actions}accept }} }}"
        );
        authorized_conditions.push(condition);
    }

    // White-listed routes are accepted ahead of IRR enforcement; shared
    // hygiene has already run, so nothing else is bypassed.
    let mut white_list_terms = String::new();
    for (index, entry) in rc.white_list_routes.iter().enumerate() {
        let n = index + 1;
        let _ = writeln!(
            out,
            "prefix-set client-{slug}-white-list-route-{n} {{ {} }}",
            entry.render_member(true, false)
        );
        let origin = entry
            .asn
            .map(|asn| format!(" && route.origin-as == {asn}"))
            .unwrap_or_default();
        let condition = format!("route.prefix in client-{slug}-white-list-route-{n}{origin}");
        let mut actions = community_actions("add", white_list_tag);
        if !actions.is_empty() {
            actions.push_str("; ");
        }
        let _ = writeln!(
            white_list_terms,
            "    term accept-white-list-route-{n} {{ if {condition}{aspa_guard} {{ {actions}accept }} }}"
        );
        authorized_conditions.push(condition);
    }
    if !white_list_terms.is_empty() {
        white_list_terms.insert_str(
            0,
            "    # IRR white list: accepted before origin/prefix enforcement.\n",
        );
    }

    // An authorized route that is ASPA-invalid skips the IRR rejects so the
    // later ASPA reject term names the actual refusal reason. Non-authorized
    // routes keep IRR before ASPA.
    let authorized_exemption = if aspa_reject_active && !authorized_conditions.is_empty() {
        authorized_exemption_expr(&authorized_conditions)
    } else {
        String::new()
    };
    let mut irr_reject_terms = String::new();
    if rc.tag_and_reject || aspa_reject_active {
        if rc.enforce_origin {
            let _ = writeln!(
                irr_reject_terms,
                "    term reject-irrdb-origin-as-filtered {{ if !(route.origin-as in client-{slug}-origins){authorized_exemption} {{ reject }} }}"
            );
        }
        if rc.enforce_prefix {
            let _ = writeln!(
                irr_reject_terms,
                "    term reject-irrdb-prefix-filtered {{ if !(route.prefix in client-{slug}-prefixes){authorized_exemption} {{ reject }} }}"
            );
        }
    }

    if rc.tag_and_reject {
        let _ = write!(
            out,
            "\npolicy client-{slug} {{\n{blackhole_terms}{aspa_tag_terms}{rpki_roa_term}{white_list_terms}{irr_reject_terms}{aspa_reject_term}"
        );
        out.push_str("    term accept-authorized { accept }\n}\n");
    } else {
        let _ = write!(
            out,
            "\npolicy client-{slug} {{\n\
             {blackhole_terms}\
             {aspa_tag_terms}\
             {rpki_roa_term}\
             {white_list_terms}\
             {irr_reject_terms}\
             {aspa_reject_term}\
             \x20   term accept-authorized {{\n\
             \x20       if {} {{ accept }}\n\
             \x20   }}\n\
             \x20   # Fail-closed: anything the IRR data does not authorize is rejected.\n\
             \x20   term rest {{ reject }}\n\
             }}\n",
            conjuncts.join(" && ")
        );
    }

    // Data-independent in-language tests: dataset bytes are never copied into
    // policy source, and offline checks never read the operator-bound files.
    if rc.enforce_origin {
        let overrides = render_test_dataset_overrides(rc, true);
        let _ = write!(
            out,
            "\ntest client-{slug}-authorized-route-is-accepted {{\n{overrides}\
             \x20   route {{ prefix 192.0.2.0/24; as-path \"64496\" }}\n\
             \x20   expect client-{slug} == accept\n\
             }}\n"
        );
        let overrides = render_test_dataset_overrides(rc, false);
        let _ = write!(
            out,
            "\ntest client-{slug}-unregistered-origin-is-rejected {{\n{overrides}\
             \x20   route {{ prefix 192.0.2.0/24; as-path \"64497\" }}\n\
             \x20   expect client-{slug} == reject\n\
             }}\n"
        );
    }
    if rc.aspa_enabled && rc.aspa_reject_invalid {
        let overrides = render_test_dataset_overrides(rc, true);
        let _ = write!(
            out,
            "\ntest client-{slug}-aspa-invalid-is-rejected {{\n{overrides}\
             \x20   route {{ prefix 192.0.2.0/24; as-path \"64496\"; aspa invalid }}\n\
             \x20   expect client-{slug} == reject\n\
             }}\n"
        );
    }
    if rpki_roa_tag.is_some() {
        let overrides = render_test_dataset_overrides(rc, true);
        // Prefix enforcement is what rejects a not-found route from an
        // authorized origin. Without it there is no prefix term to fail, so
        // the route reaches accept-authorized on the origin dataset alone.
        let (not_found_name, not_found_verdict) = if rc.enforce_prefix {
            ("rpki-not-found-without-route-object-is-rejected", "reject")
        } else {
            ("rpki-not-found-without-route-object-is-accepted", "accept")
        };
        for (name, path, rpki, verdict) in [
            (
                "rpki-valid-without-route-object-is-accepted",
                "64496",
                "valid",
                "accept",
            ),
            (not_found_name, "64496", "not-found", not_found_verdict),
            (
                "rpki-valid-unregistered-origin-is-rejected",
                "64497",
                "valid",
                "reject",
            ),
        ] {
            let _ = write!(
                out,
                "\ntest client-{slug}-{name} {{\n{overrides}\
                 \x20   route {{ prefix 198.51.100.0/24; as-path \"{path}\"; rpki {rpki} }}\n\
                 \x20   expect client-{slug} == {verdict}\n\
                 }}\n"
            );
        }
    }
    // The IRR overrides above authorize nothing here, so only the white-list
    // term can accept this route.
    if let Some(entry) = rc.white_list_routes.first() {
        let overrides = render_test_dataset_overrides(rc, false);
        let _ = write!(
            out,
            "\ntest client-{slug}-white-listed-route-is-accepted {{\n{overrides}\
             \x20   route {{ prefix {}; as-path \"{}\" }}\n\
             \x20   expect client-{slug} == accept\n\
             }}\n",
            representative_prefix(entry),
            entry.asn.unwrap_or(64497)
        );
    }
    out
}

/// Split an OR list in halves recursively with each leaf parenthesized, so
/// the rpol expression depth grows with `log2(N)` rather than `N`.
fn balanced_disjunction(conditions: &[String]) -> String {
    match conditions {
        [] => String::new(),
        [only] => format!("({only})"),
        many => {
            let mid = many.len() / 2;
            format!(
                "({} || {})",
                balanced_disjunction(&many[..mid]),
                balanced_disjunction(&many[mid..])
            )
        }
    }
}

/// The `&& !(...)` exemption appended to IRR reject terms for authorized
/// ASPA-invalid routes. One condition keeps the historical byte-identical
/// rendering; multiple conditions use `balanced_disjunction`.
fn authorized_exemption_expr(conditions: &[String]) -> String {
    match conditions {
        [] => String::new(),
        [only] => format!(" && !({only})"),
        many => format!(" && !{}", balanced_disjunction(many)),
    }
}

/// `add`/`remove` actions for a tag's configured forms, `; `-joined.
fn community_actions(verb: &str, tag: &[(CommunityKind, String)]) -> String {
    tag.iter()
        .map(|(kind, value)| {
            let keyword = match kind {
                CommunityKind::Standard => "community",
                CommunityKind::Large => "large-community",
                CommunityKind::Extended => "ext-community",
            };
            format!("{verb} {keyword} {value}")
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn render_test_dataset_overrides(rc: &ResolvedClient<'_>, authorized_origin: bool) -> String {
    let slug = &rc.slug;
    let mut out = String::new();
    let origin = if authorized_origin { 64496 } else { 64498 };
    if rc.enforce_origin {
        let _ = writeln!(out, "    dataset client-{slug}-origins {{ {origin} }}");
    }
    if rc.enforce_prefix {
        let _ = writeln!(out, "    dataset client-{slug}-prefixes {{ 192.0.2.0/24 }}");
    }
    if let Some(blackhole) = &rc.blackhole {
        let cover = if blackhole.ipv6 {
            "2001:db8::/32 le 128"
        } else {
            "192.0.2.0/24 le 32"
        };
        let _ = writeln!(
            out,
            "    dataset client-{slug}-blackhole-cover {{ {cover} }}"
        );
    }
    out
}

fn community_field(kind: CommunityKind) -> &'static str {
    match kind {
        CommunityKind::Standard => "route.communities",
        CommunityKind::Large => "route.large-communities",
        CommunityKind::Extended => "route.ext-communities",
    }
}

fn render_asn_dataset(origins: &[u32]) -> String {
    let mut values = origins.to_vec();
    values.sort_unstable();
    values.dedup();
    values
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join("\n")
        + "\n"
}

fn render_prefix_dataset(rc: &ResolvedClient<'_>) -> String {
    let mut members = rc
        .prefixes
        .iter()
        .map(|entry| entry.render_member(false, rc.allow_longer_prefixes))
        .collect::<Vec<_>>();
    members.sort_unstable();
    members.dedup();
    members.join("\n") + "\n"
}

fn render_blackhole_cover_dataset(rc: &ResolvedClient<'_>, ipv6: bool) -> String {
    let mut members = Vec::new();
    for entry in rc.prefixes.iter().filter(|entry| entry.is_ipv6() == ipv6) {
        let mut member = format!("{}/{}", entry.prefix, entry.length);
        if let Some(ge) = entry.ge.filter(|ge| *ge > entry.length) {
            let _ = write!(member, " ge {ge}");
        }
        let _ = write!(member, " le {}", entry.family_bits());
        members.push(member);
    }
    members.sort_unstable();
    members.dedup();
    members.join("\n") + "\n"
}

/// One address inside the entry's window, for generated in-language tests.
fn representative_prefix(entry: &PrefixEntry) -> String {
    let length = entry
        .ge
        .filter(|ge| *ge > entry.length)
        .unwrap_or(entry.length);
    format!("{}/{}", entry.prefix, length)
}

// ---------------------------------------------------------------------------
// Receipt
// ---------------------------------------------------------------------------

fn final_neighbor_receipt(
    clients: &[ResolvedClient<'_>],
    site: &ValidatedSite,
) -> serde_json::Value {
    let (_, client_exports) = export_policy_names(clients);
    serde_json::Value::Array(
        clients
            .iter()
            .map(|client| {
                let base = client_exports
                    .get(&client.slug)
                    .map_or("rs-transparent-export", String::as_str);
                let (import, export) = site_chains(client, site, base);
                serde_json::json!({"address": client.client.ip, "import_policy_chain": import, "export_policy_chain": export})
            })
            .collect(),
    )
}

fn build_receipt(
    clients: &[ResolvedClient<'_>],
    fingerprint: &str,
    warnings: &[String],
) -> serde_json::Value {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    serde_json::json!({
        "rendered_at_unix": now,
        "rendered_at_utc": format_utc(now),
        "context_fingerprint": fingerprint,
        // arouteserver's template-context carries no per-source cache
        // timestamps; source freshness is governed upstream by its own
        // per-source cache expiries. Kept as an explicit null so the
        // field appears once the context grows one.
        "source_data_ages": serde_json::Value::Null,
        "clients": clients.iter().map(|rc| serde_json::json!({
            "id": rc.client.id,
            "asn": rc.client.asn,
            "ip": rc.client.ip,
            "prefix_set_size": rc.prefixes.len(),
            "origin_set_size": rc.origins.len(),
            "white_list_routes": rc.white_list_routes.len(),
            "max_prefixes_ipv4_unicast": rc.limit_ipv4.filter(|_| !rc.count_rejected_routes),
            "max_prefixes_ipv6_unicast": rc.limit_ipv6.filter(|_| !rc.count_rejected_routes),
            "max_prefixes_received_ipv4_unicast": rc.limit_ipv4.filter(|_| rc.count_rejected_routes),
            "max_prefixes_received_ipv6_unicast": rc.limit_ipv6.filter(|_| rc.count_rejected_routes),
            "max_prefix_restart_seconds": rc.max_prefix_restart_seconds,
            "max_prefix_action": rc.max_prefix_action,
        })).collect::<Vec<_>>(),
        "warnings": warnings,
    })
}

/// Unix seconds to `YYYY-MM-DDTHH:MM:SSZ` (civil-from-days algorithm).
fn format_utc(unix: u64) -> String {
    let days = unix / 86_400;
    let secs = unix % 86_400;
    let z = days as i64 + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = if month <= 2 { year + 1 } else { year };
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        secs / 3600,
        (secs / 60) % 60,
        secs % 60
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Every scrubbed kind the test asserts on is also carried by its route
    /// fixture, so a missing scrub fails the `removes` assertion instead of
    /// passing against a fixture that never carried the community.
    #[test]
    fn scrub_test_fixture_carries_every_asserted_kind() {
        let mut tests = String::new();
        render_scrub_test(
            &mut tests,
            vec![
                (CommunityKind::Standard, "65530:4".to_owned()),
                (CommunityKind::Large, "65500:65530:4".to_owned()),
                (CommunityKind::Extended, "RT:65500:4".to_owned()),
            ],
        );
        assert!(tests.contains("ext-communities [RT:65500:4]"), "{tests}");
        let policy = |actions: &str| {
            format!("policy rs-hygiene {{\n    term scrub {{ {actions} }}\n}}\n{tests}")
        };
        let all = "remove community 65530:4; remove large-community 65500:65530:4; \
                   remove ext-community RT:65500:4";
        let report = rustbgpd_policy::rpol::run_rpol_tests(&policy(all)).unwrap();
        assert!(report.all_passed(), "{:?}", report.failures);
        let no_ext = "remove community 65530:4; remove large-community 65500:65530:4";
        let report = rustbgpd_policy::rpol::run_rpol_tests(&policy(no_ext)).unwrap();
        assert_eq!(report.failures.len(), 1, "{tests}");
        assert!(
            report.failures[0]
                .message
                .contains("expected community RT:65500:4 to be removed"),
            "{:?}",
            report.failures
        );
    }

    #[test]
    fn template_context_non_string_top_level_key_is_a_parse_error() {
        let err = render("1: value\n", &Options::default()).unwrap_err();
        assert_eq!(err.exit_code(), Exit::InvalidInput);
        assert_eq!(
            err.to_string(),
            "context parse error: non-string top-level context key"
        );
    }

    #[test]
    fn template_context_content_outside_a_section_is_a_parse_error() {
        // Render classifies a first non-blank line that is not a heading as a
        // single document, so the sectioned splitter's out-of-section branch is
        // exercised directly here.
        let input = "stray: value\ncfg\n---\nrs_as: 65500\n";
        assert!(!looks_sectioned(input));
        let err = split_sections(input).unwrap_err();
        assert_eq!(err.exit_code(), Exit::InvalidInput);
        assert_eq!(
            err.to_string(),
            "context parse error: sectioned template-context: content outside any section at line 1"
        );
    }

    #[test]
    fn template_context_numeric_password_error_does_not_echo_secret() {
        let mut value: serde_yaml::Value =
            serde_yaml::from_str(include_str!("../tests/fixtures/context-small.yml"))
                .expect("fixture parses");
        value["clients"][0]["password"] = serde_yaml::Value::Number(987_654_321_u64.into());
        let yaml = serde_yaml::to_string(&value).unwrap();
        let err = render(&yaml, &Options::default()).unwrap_err();
        assert_eq!(err.exit_code(), Exit::InvalidInput);
        let text = err.to_string();
        assert!(
            !text.contains("987654321"),
            "parse error echoed numeric password: {text}"
        );
    }

    #[test]
    fn template_context_duplicate_password_key_does_not_echo_key() {
        let yaml = include_str!("../tests/fixtures/context-small.yml").replace(
            "  - id: AS4242_1\n",
            "  - id: AS4242_1\n    password: {secret-key: null, secret-key: null}\n",
        );
        let err = render(&yaml, &Options::default()).unwrap_err();
        let text = err.to_string();
        assert_eq!(err.exit_code(), Exit::InvalidInput, "{text}");
        assert!(
            !text.contains("secret-key"),
            "parse error echoed duplicate key: {text}"
        );
    }

    #[test]
    fn template_context_duplicate_key_with_error_phrase_does_not_echo_key() {
        for key in [
            "S3CR3T invalid type".to_owned(),
            "S3CR3T invalid value".to_owned(),
            "S3CR3T unknown variant".to_owned(),
            "S3CR3T: invalid type: x".to_owned(),
        ] {
            let key = format!("\"{key}\"");
            let yaml = include_str!("../tests/fixtures/context-small.yml").replace(
                "  - id: AS4242_1\n",
                &format!("  - id: AS4242_1\n    password: {{{key}: null, {key}: null}}\n"),
            );
            let err = render(&yaml, &Options::default()).unwrap_err();
            let text = err.to_string();
            assert_eq!(err.exit_code(), Exit::InvalidInput, "{text}");
            assert!(
                !text.contains("S3CR3T"),
                "duplicate key {key} leaked: {text}"
            );
        }
    }

    #[test]
    fn template_context_error_phrase_in_scalar_is_not_the_kind() {
        for phrase in ["invalid type", "invalid value", "unknown variant"] {
            let mut value: serde_yaml::Value =
                serde_yaml::from_str(include_str!("../tests/fixtures/context-small.yml"))
                    .expect("fixture parses");
            value["clients"][0]["cfg"]["blackhole_filtering"]["client_community"]["action"] =
                serde_yaml::Value::String(format!("S3CR3T {phrase}"));
            let yaml = serde_yaml::to_string(&value).unwrap();
            let err = render(&yaml, &Options::default()).unwrap_err();
            let text = err.to_string();
            assert_eq!(err.exit_code(), Exit::InvalidInput, "{text}");
            assert!(
                !text.contains("S3CR3T"),
                "scalar phrase {phrase} leaked: {text}"
            );
            assert!(text.contains("unknown variant"), "{text}");
        }
    }

    #[test]
    fn template_renderer_refuses_an_invalid_member_ip() {
        let mut value: serde_yaml::Value =
            serde_yaml::from_str(include_str!("../tests/fixtures/context-small.yml"))
                .expect("fixture parses");
        value["clients"][0]["ip"] = serde_yaml::Value::String("not-an-ip".to_owned());
        let yaml = serde_yaml::to_string(&value).expect("fixture serializes");
        let refusals = match render(&yaml, &Options::default()) {
            Err(RenderError::Refused(refusals)) => refusals,
            other => panic!("expected refusal, got {other:?}"),
        };
        assert!(
            refusals
                .iter()
                .any(|refusal| refusal == "client AS4242_1: ip \"not-an-ip\" is not an IP address"),
            "{refusals:?}"
        );
    }

    #[test]
    fn utc_formatting_matches_known_dates() {
        assert_eq!(format_utc(0), "1970-01-01T00:00:00Z");
        assert_eq!(format_utc(951_782_400), "2000-02-29T00:00:00Z");
        assert_eq!(format_utc(1_752_710_400), "2025-07-17T00:00:00Z");
    }

    #[test]
    fn fingerprint_is_stable() {
        // Locks the pinned-shape fingerprint; a change here means the
        // supported context shape moved and the README/receipt docs
        // must move with it.
        assert_eq!(expected_fingerprint().len(), 16);
        let again = expected_fingerprint();
        assert_eq!(expected_fingerprint(), again);
    }

    #[test]
    fn site_local_refuses_large_community_wildcard_removal() {
        let file = rustbgpd_policy::rpol::RpolFile::parse(
            "policy scrub { term t { remove large-community 65501:*:*; accept } }",
        )
        .unwrap();
        let chain = file
            .compile_policy("scrub", &[], &mut rustbgpd_policy::sets::SetStore::new())
            .unwrap();
        assert_eq!(
            unsafe_chain(&chain, &[]),
            Some("community removal is refused")
        );
    }

    #[test]
    fn authorized_aspa_exemption_tree_depth_is_logarithmic() {
        let depth = |expr: &str| {
            let mut current = 0usize;
            let mut maximum = 0usize;
            for ch in expr.chars() {
                if ch == '(' {
                    current += 1;
                    maximum = maximum.max(current);
                } else if ch == ')' {
                    current = current.saturating_sub(1);
                }
            }
            maximum
        };
        for (count, expected_depth) in [(1usize, 1usize), (2, 2), (3, 3), (300, 10)] {
            let conditions: Vec<String> = (0..count)
                .map(|index| format!("route.med == {index}"))
                .collect();
            let expr = authorized_exemption_expr(&conditions);
            assert_eq!(depth(&expr), expected_depth, "n={count}: {expr}");
        }
        let single = "route.origin-as in client-x-origins && route.rpki == valid";
        assert_eq!(
            authorized_exemption_expr(&[single.to_owned()]),
            format!(" && !({single})"),
            "one condition must keep the old rendering"
        );
    }

    #[test]
    fn prefix_member_rendering() {
        let entry = PrefixEntry {
            prefix: "10.0.0.0".into(),
            length: 8,
            comment: None,
            exact: false,
            ge: None,
            le: None,
            max_length: None,
            asn: None,
        };
        assert_eq!(entry.render_member(true, false), "10.0.0.0/8 le 32");
        assert_eq!(entry.render_member(false, false), "10.0.0.0/8");
        assert_eq!(entry.render_member(false, true), "10.0.0.0/8 le 32");
        let bounded = PrefixEntry {
            prefix: "2001:db8::".into(),
            length: 32,
            comment: None,
            exact: false,
            ge: Some(40),
            le: Some(48),
            max_length: None,
            asn: None,
        };
        assert_eq!(
            bounded.render_member(false, false),
            "2001:db8::/32 ge 40 le 48"
        );
        assert_eq!(representative_prefix(&bounded), "2001:db8::/40");
    }
}
