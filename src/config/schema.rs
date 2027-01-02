use std::borrow::Cow;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::net::IpAddr;
use std::num::{NonZeroU8, NonZeroU32};
use std::path::PathBuf;

use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::ser::SerializeMap as _;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use rustbgpd_wire::BgpRole;

/// Sourced from the fsm crate so the daemon hold-time default lives in
/// exactly one place (completes the LAN-211 dedup; `PeerConfig::default()`
/// and the gRPC send-hold-time validation use the same constant).
pub(super) const DEFAULT_HOLD_TIME: u16 = rustbgpd_fsm::DEFAULT_HOLD_TIME;
/// Runtime cap used when `global.dynamic_neighbor_limit` is omitted.
pub(super) const DEFAULT_DYNAMIC_NEIGHBOR_LIMIT: u32 = 100;
/// Runtime default for `connect_retry_time` when a neighbor stanza omits
/// it. `pub(crate)`: config resolution and the peer manager's
/// non-config peer construction both apply the same default, so peers
/// built outside config resolution can never sit on a stale value.
pub(crate) const DEFAULT_CONNECT_RETRY_TIME: u16 = 5;
pub(crate) const BGP_PORT: u16 = 179;
/// The port a neighbor is dialed on. Unit tests run real sessions against
/// loopback addresses, where whatever serves the BGP port of the machine would
/// answer; nothing can listen on port 0, so their dials are always refused.
pub(crate) const DIAL_PORT: u16 = if cfg!(test) { 0 } else { BGP_PORT };

#[cfg(test)]
pub(super) static PERSISTENCE_PROBE_DIRECT_MAPS: std::sync::atomic::AtomicUsize =
    std::sync::atomic::AtomicUsize::new(0);

fn serialize_hash_map_sorted<K, V, S>(map: &HashMap<K, V>, serializer: S) -> Result<S::Ok, S::Error>
where
    K: Ord + Serialize,
    V: Serialize,
    S: Serializer,
{
    let mut entries: Vec<_> = map.iter().collect();
    entries.sort_unstable_by_key(|(key, _)| *key);
    let mut map_out = serializer.serialize_map(Some(entries.len()))?;
    for (key, value) in entries {
        map_out.serialize_entry(key, value)?;
    }
    map_out.end()
}

#[cfg(not(test))]
pub(super) fn serialize_sorted_hash_map<K, V, S>(
    map: &HashMap<K, V>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    K: Ord + Serialize,
    V: Serialize,
    S: Serializer,
{
    serialize_hash_map_sorted(map, serializer)
}

#[cfg(test)]
pub(super) fn serialize_sorted_hash_map<K, V, S>(
    map: &HashMap<K, V>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    K: Ord + Serialize,
    V: Serialize,
    S: Serializer,
{
    if matches!(
        std::env::var("RUSTBGPD_PERSISTENCE_PROBE_ARM").as_deref(),
        Ok("direct")
    ) {
        PERSISTENCE_PROBE_DIRECT_MAPS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut map_out = serializer.serialize_map(Some(map.len()))?;
        for (key, value) in map {
            map_out.serialize_entry(key, value)?;
        }
        return map_out.end();
    }
    serialize_hash_map_sorted(map, serializer)
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Configuration semantics epoch. Omission permanently means epoch 1;
    /// only explicit integer values 1 and 2 are accepted. Epoch 2 activates
    /// the RFC 8212 secure default: an omitted
    /// `[global].ebgp_requires_policy` resolves to effective true.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "ConfigEpoch", extend("default" = 1))]
    #[expect(
        clippy::struct_field_names,
        reason = "config_epoch is the ADR-0119 operator-facing root key"
    )]
    pub config_epoch: Option<ConfigEpoch>,
    /// Daemon-wide BGP settings (ASN, router ID, listeners, telemetry).
    pub global: Global,
    /// Security policy and authorization configuration. Empty by
    /// default: tier enforcement applies, and owner-only UDS clients are
    /// the implicit `local-operator`.
    #[serde(default)]
    pub security: SecurityConfig,
    /// Statically configured BGP neighbors, including interface-only
    /// neighbors (an `interface` and no `address`).
    #[serde(default)]
    pub neighbors: super::NeighborList,
    /// Named peer groups providing inherited defaults for neighbors.
    #[serde(default, serialize_with = "serialize_sorted_hash_map")]
    pub peer_groups: HashMap<String, PeerGroupConfig>,
    /// Routing policy: inline statements, named definitions, chains,
    /// and `.rpol` files.
    #[serde(default)]
    pub policy: PolicyConfig,
    /// Prefix-based dynamic neighbor ranges.
    #[serde(default)]
    pub dynamic_neighbors: Vec<DynamicNeighborConfig>,
    /// RPKI route-origin validation via RTR cache servers.
    #[serde(default)]
    pub rpki: Option<RpkiConfig>,
    /// `FlowSpec` cross-RIB feasibility validation. Default off preserves
    /// existing deployments; changes require a daemon restart.
    #[serde(default)]
    pub flowspec: FlowSpecConfig,
    /// BGP Monitoring Protocol (RFC 7854) export.
    #[serde(default)]
    pub bmp: Option<BmpConfig>,
    /// gNMI dial-out streaming telemetry (device-initiated push to
    /// central collectors).
    #[serde(default)]
    pub gnmi_dialout: Option<GnmiDialoutConfig>,
    /// Periodic MRT RIB dumps.
    #[serde(default)]
    pub mrt: Option<MrtConfig>,
    /// Local EVPN instances on this VTEP. Empty by default — only set
    /// when this daemon is acting as a leaf VTEP. Route
    /// reflector deployments leave this list empty; reflection has no
    /// dependency on local EVI state.
    #[serde(default)]
    pub evpn_instances: Vec<EvpnInstanceConfig>,
    /// Local Ethernet Segments this PE participates in (Gate 8
    /// multihoming foundation). Empty by default — single-homed
    /// VTEPs and route reflectors leave it empty. See ADR-0057 for
    /// the observable-without-enforcement scope decision.
    #[serde(default)]
    pub ethernet_segments: Vec<EthernetSegmentConfig>,
    /// ADR-0140 core-isolation hold for bound Ethernet Segments. Absent
    /// by default; `enabled = true` lets rustbgpd take the CE-facing
    /// members of each bound segment administratively down while the PE
    /// is core-isolated and at startup until EVPN syncs.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub evpn_core_isolation: Option<EvpnCoreIsolationConfig>,
    /// Local IP-VRFs / L3VNIs this VTEP serves (Gate 9 symmetric
    /// Interface-less IRB, RFC 9136 §4.4.1). Empty by default —
    /// L2-only VTEPs and route reflectors leave it empty. See
    /// ADR-0058 for the IP-VRF lifecycle, Router MAC, and the devices each
    /// entry needs.
    #[serde(default)]
    pub evpn_ip_vrfs: Vec<EvpnIpVrfConfig>,
    /// General-purpose Linux unicast FIB export tables (ADR-0061).
    /// Empty by default — route-server / route-reflector deployments
    /// leave this empty and never spawn the ordinary unicast kernel
    /// FIB actor. Each entry is an explicit operator opt-in for one
    /// Linux route table; when at least one table is present the
    /// default-off FIB reconciler starts and programs unicast best
    /// routes into the configured non-reserved tables. Table edits
    /// hot-apply on SIGHUP while the reconciler runs; starting it from an
    /// empty config requires a restart.
    #[serde(default)]
    pub fib_tables: Vec<FibTableConfig>,
    /// Alpha Linux VRFs for `SRv6` VPN import and export, keyed by table ID.
    #[serde(default)]
    pub vrfs: Vec<VrfConfig>,
    /// Alpha global `SRv6` settings. Absent by default.
    #[serde(default)]
    pub srv6: Option<Srv6Config>,
    /// Alpha `SRv6` locators whose prefixes carry per-VRF SIDs. Empty by
    /// default.
    #[serde(default)]
    pub srv6_locators: Vec<Srv6LocatorConfig>,
    /// IPv4 and IPv6 prefixes this daemon originates itself. Empty by
    /// default. Changes apply live, without touching a session.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub networks: Vec<NetworkConfig>,
    /// Optional rustbgpd-managed EVPN Linux netdev lifecycle
    /// (ADR-0091). Empty by default — existing deployments keep the
    /// operator-provisioned / observe-only contract. Configured rows opt
    /// into class-scoped bridge, fixed-VNI VXLAN, SVD VXLAN, VLAN upper,
    /// VRF, and L3VXLAN create/adopt/reap.
    #[serde(default)]
    pub managed_netdevs: ManagedNetdevsConfig,
    /// Named BFD timing profiles (RFC 5880/5881/5883, ADR-0067) referenced by
    /// `[neighbors.bfd]` / `[peer_groups.<name>.bfd]`. Add profiles and edit or remove
    /// unused profiles live. Changing a profile in use requires a restart.
    #[serde(default)]
    pub bfd_profiles: Vec<BfdProfileConfig>,
    /// Apply Gate 8b BUM-suppression filters to the kernel
    /// (per-port `IFLA_BRPORT_*_FLOOD` triplet on CE-facing bridge
    /// ports). **Default `true` since v0.23.0** — kernel enforcement
    /// is the production posture after the Gate 8b MAC-churn 24h soak
    /// (2026-05-16, postmortem `docs/soaks/soak-gate8b-mac-churn-24h.md`)
    /// and the M37 local-origination 24h soak (2026-05-19,
    /// postmortem `docs/soaks/soak-m37-local-origination-churn-24h.md`)
    /// both passed clean. Operators who need the prior observe-only
    /// behavior can still opt out explicitly with
    /// `apply_bum_enforcement = false`; the deserializer honors
    /// explicit values unchanged. The resolved enforcement plan is
    /// always reported via `DataplaneReport.bum_enforcement`
    /// regardless of this flag, so observability does not depend on
    /// the flip.
    #[serde(default = "default_enabled")]
    pub apply_bum_enforcement: bool,
    /// Per-source inbound accept-rate limiting (ADR-0120). **Opt-in
    /// (default off)** — existing deployments keep their accept behavior
    /// unchanged. All fields are restart-required.
    #[serde(default)]
    pub inbound_admission: InboundAdmissionConfig,
    /// Path of the config file (populated by `Config::load`, not serialized).
    #[serde(skip)]
    pub file_path: Option<PathBuf>,
    /// Descriptor-pinned target of the accepted config, separate from its lexical launch path.
    #[serde(skip)]
    #[schemars(skip)]
    pub source_file_target: Option<rustbgpd_policy::datasets::SourceFileTarget>,
}

/// Startup-only `FlowSpec` receive-side feasibility validation.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FlowSpecConfig {
    /// `off` preserves existing admission and selection; `rfc9117` enables
    /// cross-RIB validation for received IPv4 and IPv6 `FlowSpec` candidates.
    #[serde(default)]
    pub validation: FlowSpecValidationMode,
}

/// `FlowSpec` feasibility mode. Omission deliberately preserves compatibility.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum FlowSpecValidationMode {
    /// Keep existing import-policy admission without cross-RIB validation.
    #[default]
    Off,
    /// Apply RFC 8955 validation as revised by RFC 9117, with RFC 8956 IPv6 rules.
    Rfc9117,
}

/// Versioned configuration-semantics boundary.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ConfigEpoch {
    /// Legacy semantics, including omitted RFC 8212 enforcement.
    V1,
    /// Secure-default representation; activation is separately gated.
    V2,
}

impl ConfigEpoch {
    /// Stable numeric representation written to TOML and JSON Schema.
    #[must_use]
    pub const fn value(self) -> u8 {
        match self {
            Self::V1 => 1,
            Self::V2 => 2,
        }
    }
}

impl Serialize for ConfigEpoch {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_u8(self.value())
    }
}

impl<'de> Deserialize<'de> for ConfigEpoch {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        match i64::deserialize(deserializer)? {
            1 => Ok(Self::V1),
            2 => Ok(Self::V2),
            value => Err(serde::de::Error::custom(format!(
                "invalid config_epoch {value}: expected integer 1 or 2"
            ))),
        }
    }
}

impl JsonSchema for ConfigEpoch {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("ConfigEpoch")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "type": "integer",
            "enum": [1, 2]
        })
    }
}

/// Whether the root config epoch was present in the operator input.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfigEpochSource {
    Omitted,
    Explicit,
}

/// Why the effective RFC 8212 enforcement value has its current value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Rfc8212PolicySource {
    LegacyOmission,
    ExplicitFalse,
    ExplicitTrue,
    /// ADR-0119 activated secure default: `config_epoch = 2` with the
    /// boolean omitted resolves to effective `true`.
    #[serde(rename = "epoch_2_default")]
    Epoch2Default,
}

/// Lossless RFC 8212 representation derived from one raw config snapshot.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rfc8212Posture {
    pub config_epoch_raw: Option<ConfigEpoch>,
    pub config_epoch_effective: ConfigEpoch,
    pub config_epoch_source: ConfigEpochSource,
    pub policy_raw: Option<bool>,
    pub policy_effective: bool,
    pub policy_source: Rfc8212PolicySource,
}

impl Config {
    /// Derive the complete RFC 8212 posture without erasing raw presence.
    ///
    /// ADR-0119 activation matrix: an explicit boolean always retains its
    /// stated value; epoch-less and epoch-1 omission remain effective `false`
    /// forever; `config_epoch = 2` with the boolean omitted resolves to the
    /// activated secure default, effective `true` with source
    /// `epoch_2_default`.
    #[must_use]
    pub const fn rfc8212_posture(&self) -> Rfc8212Posture {
        let config_epoch_effective = match self.config_epoch {
            Some(epoch) => epoch,
            None => ConfigEpoch::V1,
        };
        let config_epoch_source = match self.config_epoch {
            Some(_) => ConfigEpochSource::Explicit,
            None => ConfigEpochSource::Omitted,
        };
        let (policy_effective, policy_source) =
            match (self.global.ebgp_requires_policy, config_epoch_effective) {
                (Some(true), _) => (true, Rfc8212PolicySource::ExplicitTrue),
                (Some(false), _) => (false, Rfc8212PolicySource::ExplicitFalse),
                (None, ConfigEpoch::V2) => (true, Rfc8212PolicySource::Epoch2Default),
                (None, ConfigEpoch::V1) => (false, Rfc8212PolicySource::LegacyOmission),
            };
        Rfc8212Posture {
            config_epoch_raw: self.config_epoch,
            config_epoch_effective,
            config_epoch_source,
            policy_raw: self.global.ebgp_requires_policy,
            policy_effective,
            policy_source,
        }
    }
}

/// Per-source inbound connection admission rate limiting (ADR-0120).
///
/// A token bucket per aggregated source address bounds how fast a
/// dynamic-range-matched source can cycle the passive accept path.
/// Statically configured neighbor addresses are exempt — a flapping
/// legitimate peer must never lock itself out of re-establishment.
/// All fields are restart-required; the reload matrix documents the
/// classification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct InboundAdmissionConfig {
    /// Enable the accept-rate limiter. **Default `false`** — when off,
    /// inbound admission behavior is unchanged and only the
    /// `bgp_inbound_connections_dropped_total` accounting for the
    /// pre-existing drop sites is recorded.
    #[serde(default)]
    pub enabled: bool,
    /// Sustained accepts allowed per source aggregate per minute
    /// (token-bucket refill rate). Must be > 0 when enabled.
    #[serde(default = "default_inbound_admission_rate_per_minute")]
    pub rate_per_minute: u32,
    /// Accepts a source aggregate may burst before the sustained rate
    /// applies (token-bucket depth). Must be > 0 when enabled.
    #[serde(default = "default_inbound_admission_burst")]
    pub burst: u32,
    /// IPv4 source aggregation prefix length (8–32). Default 32:
    /// per-host accounting.
    #[serde(default = "default_inbound_admission_v4_aggregation_len")]
    #[schemars(range(min = 8, max = 32))]
    pub v4_aggregation_len: u8,
    /// IPv6 source aggregation prefix length (16–128). Default 64:
    /// per-/128 accounting is trivially evadable within one on-link
    /// allocation, so accounting aggregates at the /64 boundary.
    #[serde(default = "default_inbound_admission_v6_aggregation_len")]
    #[schemars(range(min = 16, max = 128))]
    pub v6_aggregation_len: u8,
    /// Maximum tracked source aggregates (64–65536 when enabled). The tracking
    /// table evicts least-recently-used entries at capacity, bounding
    /// limiter memory regardless of offered load.
    #[serde(default = "default_inbound_admission_table_capacity")]
    pub table_capacity: usize,
}

impl Default for InboundAdmissionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            rate_per_minute: default_inbound_admission_rate_per_minute(),
            burst: default_inbound_admission_burst(),
            v4_aggregation_len: default_inbound_admission_v4_aggregation_len(),
            v6_aggregation_len: default_inbound_admission_v6_aggregation_len(),
            table_capacity: default_inbound_admission_table_capacity(),
        }
    }
}

fn default_inbound_admission_rate_per_minute() -> u32 {
    12
}
fn default_inbound_admission_burst() -> u32 {
    5
}
fn default_inbound_admission_v4_aggregation_len() -> u8 {
    32
}
fn default_inbound_admission_v6_aggregation_len() -> u8 {
    64
}
fn default_inbound_admission_table_capacity() -> usize {
    4096
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct SecurityConfig {
    /// gRPC authorization policy (ADR-0064).
    #[serde(default)]
    pub grpc: GrpcSecurityConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(deny_unknown_fields)]
pub struct GrpcSecurityConfig {
    /// Role-enforcement mode. `"tier"` is the only accepted mode.
    #[serde(default)]
    pub enforcement: GrpcEnforcementConfig,
    /// Per-principal role assignments (principal name -> role).
    #[serde(default, serialize_with = "serialize_sorted_hash_map")]
    pub roles: HashMap<String, GrpcRoleConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum GrpcEnforcementConfig {
    /// Enforce per-principal role ceilings in addition to listener
    /// `max_tier` caps. **Default since v0.24.0** and the only mode
    /// since v0.63.0. Deployments whose listeners have no role
    /// identity fail validation at startup with a message pointing
    /// at the migration checklist in `docs/reference/configuration.md`.
    #[default]
    Tier,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GrpcRoleConfig {
    Observer,
    Automation,
    Operator,
}

/// Prefix-based dynamic neighbor range. Inbound connections from IPs
/// within `prefix` are automatically accepted and inherit configuration
/// from the referenced `peer_group`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DynamicNeighborConfig {
    /// IP prefix range (e.g., `10.0.0.0/24` or `2001:db8::/32`).
    pub prefix: String,
    /// Peer group whose config the dynamic peer inherits.
    pub peer_group: String,
    /// Expected remote ASN. With 0, eBGP-only groups exclude the local ASN; other groups accept any valid ASN.
    #[serde(default)]
    pub remote_asn: u32,
    /// Description applied to dynamic peers from this range.
    #[serde(default)]
    pub description: Option<String>,
    /// TCP-AO keyring installed as prefix MKTs on the passive listener and
    /// inherited accepted sockets. Separate SIGHUP generations can append a
    /// nonpreferred successor, observation-gate its selection/deprecation,
    /// then delete deprecated unselected keys. Configure TCP-AO on the range,
    /// not the peer group. A group `md5_password` protects the entire range
    /// and cannot be combined with TCP-AO.
    #[serde(default)]
    pub tcp_ao: Option<TcpAoKeyringConfig>,
    /// Single-hop BFD (RFC 5881) run by every session accepted through this
    /// range, to the session's source address, with the referenced
    /// `[[bfd_profiles]]` timers. Ranges never inherit `bfd` from their peer
    /// group; an enabled `strict` or `multihop` is rejected here. Each session
    /// registers its BFD session when it is accepted and removes it when it
    /// ends. Applies on SIGHUP to running sessions; runtime range CRUD and
    /// config transactions cannot change it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bfd: Option<BfdConfig>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct RpkiConfig {
    /// RTR cache servers to connect to.
    #[serde(default)]
    pub cache_servers: Vec<CacheServer>,
    /// RFC 9324 local re-evaluation. When `true`, a session whose import
    /// policy matches RPKI or ASPA state keeps its pre-policy IPv4/IPv6
    /// unicast input (accepted routes plus rejects that validation decided),
    /// and a VRP or ASPA change is re-evaluated locally instead of requesting
    /// inbound Route Refresh. A session whose retained rejects exceed the
    /// per-session bound falls back to Route Refresh. Default `false`;
    /// restart-required like the rest of `[rpki]`.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub local_revalidation: bool,
    /// Keep the old IPv4/IPv6 unicast order: rank Invalid origins last,
    /// then Invalid ASPA paths last, before comparing `LOCAL_PREF`.
    /// By default only policy acts on validation state. Requires a restart.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    #[schemars(extend("default" = false))]
    pub rank_by_validation: bool,
    /// Most RPKI records one cache may hold, counting each VRP and each
    /// ASPA provider ASN. A cache transfer that would exceed it is refused
    /// while it is received; the cache keeps its last accepted data and
    /// resynchronizes with a full table. Unset: 4000000. Must be >= 1 and
    /// <= `max_records_total`. Restart-required like the rest of `[rpki]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1), extend("default" = rustbgpd_rpki::DEFAULT_MAX_CACHE_RECORDS))]
    pub max_records_per_cache: Option<u64>,
    /// Most RPKI records held across all caches, counted as for
    /// `max_records_per_cache`. A full resynchronization counts the cache's
    /// old and new data together until it completes. Unset: 10000000. Must
    /// be >= 1. Restart-required like the rest of `[rpki]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1), extend("default" = rustbgpd_rpki::DEFAULT_MAX_TOTAL_RECORDS))]
    pub max_records_total: Option<u64>,
}

impl RpkiConfig {
    /// Effective per-cache record cap.
    #[must_use]
    pub fn max_records_per_cache(&self) -> u64 {
        self.max_records_per_cache
            .unwrap_or(rustbgpd_rpki::DEFAULT_MAX_CACHE_RECORDS as u64)
    }

    /// Effective total record cap across caches.
    #[must_use]
    pub fn max_records_total(&self) -> u64 {
        self.max_records_total
            .unwrap_or(rustbgpd_rpki::DEFAULT_MAX_TOTAL_RECORDS as u64)
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct CacheServer {
    /// RTR cache endpoint as a numeric IPv4 `address:port`, bracketed IPv6 `[address]:port`, or DNS hostname `host:port`. Hostnames are resolved with the system resolver before each connection attempt; TCP MD5 and TCP-AO require a numeric address.
    pub address: String,
    /// TCP MD5 password (RFC 2385) installed on the RTR socket before
    /// connect; the cache must hold the same key. Mutually exclusive with
    /// `tcp_ao`. Restart-required like the rest of `[rpki]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md5_password: Option<String>,
    /// TCP-AO keyring (RFC 5925) installed on the RTR socket before connect,
    /// in the neighbor `tcp_ao` shape. Mutually exclusive with
    /// `md5_password`. Restart-required like the rest of `[rpki]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tcp_ao: Option<TcpAoKeyringConfig>,
    /// RTR refresh interval in seconds. Default 3600.
    #[serde(default = "default_rpki_refresh")]
    #[schemars(range(min = 1))]
    pub refresh_interval: u64,
    /// RTR retry interval in seconds. Default 600.
    #[serde(default = "default_rpki_retry")]
    #[schemars(range(min = 1))]
    pub retry_interval: u64,
    /// RTR expire interval in seconds. Default 7200.
    #[serde(default = "default_rpki_expire")]
    #[schemars(range(min = 1))]
    pub expire_interval: u64,
    /// Operator ceiling on the effective expire interval in seconds. The
    /// cache-advertised End of Data expire (and `expire_interval`) is clamped
    /// down to it, so this cache's VRPs are discarded once older than this
    /// regardless of what the cache advertises. Must be <= 172800 (the
    /// RFC 8210 two-day maximum) and > both `refresh_interval` and
    /// `retry_interval`. Unset: only the two-day maximum applies.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 2, max = 172_800))]
    pub max_expire_interval: Option<u64>,
}

// Manual Debug: never render `md5_password` (mirrors `NeighborConfig`;
// `TcpAoConfig` redacts its own key).
impl fmt::Debug for CacheServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CacheServer")
            .field("address", &self.address)
            .field(
                "md5_password",
                &self.md5_password.as_ref().map(|_| "<redacted>"),
            )
            .field("tcp_ao", &self.tcp_ao)
            .field("refresh_interval", &self.refresh_interval)
            .field("retry_interval", &self.retry_interval)
            .field("expire_interval", &self.expire_interval)
            .field("max_expire_interval", &self.max_expire_interval)
            .finish()
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BmpConfig {
    /// `sysName` information TLV sent in the BMP INITIATION message.
    #[serde(default = "default_bmp_sys_name")]
    pub sys_name: String,
    /// `sysDescr` information TLV sent in the BMP INITIATION message. Empty
    /// (the default) sends `rustbgpd <version>`.
    #[serde(default)]
    pub sys_descr: String,
    /// BMP collectors to stream route-monitoring data to.
    #[serde(default)]
    pub collectors: Vec<BmpCollector>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BmpCollector {
    /// Numeric collector `IP:port`. Bracket IPv6 addresses. DNS hostnames are not supported.
    pub address: String,
    /// Maximum retry delay in seconds. Default 30.
    #[serde(default = "default_bmp_reconnect")]
    #[schemars(range(min = 1))]
    pub reconnect_interval: u64,
    /// Which route-monitoring streams this collector receives.
    /// Default preserves pre-RFC 8671 behavior: pre-policy Adj-RIB-In only.
    #[serde(default = "default_bmp_monitor")]
    pub monitor: Vec<BmpMonitorView>,
    /// BMP wire version framed for this collector: 3 (RFC 7854,
    /// default) or 4 (TLV framing per draft-ietf-grow-bmp-tlv-21 —
    /// pre-IANA; Path Marking awaits a non-colliding assignment).
    #[serde(default = "default_bmp_version")]
    #[schemars(range(min = 3, max = 4))]
    pub version: u8,
    /// What a neighbor whose address another monitored neighbor already
    /// holds (link-local neighbors on different interfaces) does while this
    /// collector is configured, since the collector cannot tell the two
    /// sessions apart. `refuse` (default) keeps it down; `exclude` lets it
    /// establish without being reported to BMP. Any `refuse` collector
    /// refuses; the neighbor is excluded only when every collector says
    /// `exclude`.
    #[serde(default)]
    pub on_identity_conflict: BmpIdentityConflict,
}

/// A BMP collector's choice for a neighbor it could not tell apart from
/// another monitored neighbor at the same address.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BmpIdentityConflict {
    /// Refuse the conflicting session before it establishes.
    #[default]
    Refuse,
    /// Let the session establish, left out of BMP.
    Exclude,
}

/// A BMP route-monitoring stream selection (per collector).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum BmpMonitorView {
    /// Pre-policy Adj-RIB-In route monitoring (RFC 7854).
    RibInPre,
    /// Post-policy Adj-RIB-In route monitoring (RFC 7854, L=1, O=0):
    /// accepted routes with their attributes after import policy.
    RibInPost,
    /// Post-policy Adj-RIB-Out route monitoring (RFC 8671).
    RibOutPost,
    /// Loc-RIB instance monitoring with collector-connect table sync
    /// (RFC 9069).
    LocRib,
}

/// gNMI dial-out streaming telemetry: the daemon connects OUT
/// to each configured collector and pushes the same `SubscribeResponse`
/// stream a dial-in `gnmi.gNMI/Subscribe` STREAM subscription would
/// produce. Reload-applied: SIGHUP starts/stops/redials targets in place.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GnmiDialoutConfig {
    /// Collector targets to dial out to.
    #[serde(default)]
    pub targets: Vec<GnmiDialoutTarget>,
}

/// One gNMI dial-out collector target.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GnmiDialoutTarget {
    /// Unique target name — the `gnmi_dialout_connected{target}` metric
    /// label and the log key for this collector.
    pub name: String,
    /// Collector endpoint as `host:port` (DNS names allowed).
    pub address: String,
    /// `OpenConfig` gNMI paths to subscribe, in xpath form (the same paths
    /// a dial-in collector would put in a `SubscribeRequest`), e.g.
    /// `network-instances/network-instance[name=DEFAULT]/protocols/protocol[identifier=BGP][name=BGP]/bgp/neighbors/neighbor[neighbor-address=*]/state/session-state`.
    pub paths: Vec<String>,
    /// Delivery mode: `"sample"` (periodic resample, default) or
    /// `"on_change"` (event-driven; v1 supports the `session-state` leaf).
    #[serde(default)]
    pub mode: GnmiDialoutModeConfig,
    /// SAMPLE resample interval in seconds, 1–3600. Default 10. `on_change`
    /// ignores the value, but 0 is rejected in both modes.
    #[serde(default = "default_gnmi_dialout_sample_interval")]
    #[schemars(range(min = 1))]
    pub sample_interval: u64,
    /// First reconnect delay in seconds after a connection failure;
    /// doubles per consecutive failure. Default 1.
    #[serde(default = "default_gnmi_dialout_backoff_initial")]
    #[schemars(range(min = 1))]
    pub backoff_initial: u64,
    /// Reconnect delay cap in seconds. Default 30.
    #[serde(default = "default_gnmi_dialout_backoff_max")]
    #[schemars(range(min = 1))]
    pub backoff_max: u64,
    /// CA certificate(s) (PEM file path) used to verify the collector's
    /// server certificate. Setting this enables TLS for the target.
    pub tls_ca_file: Option<String>,
    /// Client certificate (PEM file path) presented to the collector for
    /// mutual TLS. Requires `tls_key_file` and `tls_ca_file`.
    pub tls_cert_file: Option<String>,
    /// Client private key (PEM file path). Required together with
    /// `tls_cert_file`.
    pub tls_key_file: Option<String>,
    /// Expected TLS server name, overriding the dialed host (needed when
    /// dialing a collector by IP whose certificate carries a DNS name).
    pub tls_server_name: Option<String>,
}

/// gNMI dial-out delivery mode.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GnmiDialoutModeConfig {
    /// Periodic resample of the subscribed paths.
    #[default]
    Sample,
    /// Event-driven updates from the live session-event stream.
    OnChange,
}

fn default_gnmi_dialout_sample_interval() -> u64 {
    10
}

fn default_gnmi_dialout_backoff_initial() -> u64 {
    1
}

fn default_gnmi_dialout_backoff_max() -> u64 {
    30
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct MrtConfig {
    /// Directory MRT dump files are written to.
    pub output_dir: String,
    /// Seconds between RIB dumps. Default 7200.
    #[serde(default = "default_mrt_dump_interval")]
    #[schemars(range(min = 1))]
    pub dump_interval: u64,
    /// Gzip-compress dump files.
    #[serde(default)]
    pub compress: bool,
    /// Dump filename prefix. Default `"rib"`.
    #[serde(default = "default_mrt_file_prefix")]
    pub file_prefix: String,
    /// Keep at most this many `<file_prefix>.*.mrt[.gz]` dumps; the oldest
    /// are deleted after each successful publish. Unset keeps every dump.
    /// Must be >= 1. Restart-required like the rest of `[mrt]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1))]
    pub max_files: Option<u32>,
}

fn default_mrt_dump_interval() -> u64 {
    7200
}

fn default_mrt_file_prefix() -> String {
    "rib".to_string()
}

/// Default BMP Initiation `sysName` when omitted or configured as `""`.
pub const DEFAULT_BMP_SYS_NAME: &str = "rustbgpd";

fn default_bmp_sys_name() -> String {
    DEFAULT_BMP_SYS_NAME.to_string()
}

fn default_bmp_reconnect() -> u64 {
    30
}

fn default_bmp_version() -> u8 {
    3
}

fn default_bmp_monitor() -> Vec<BmpMonitorView> {
    vec![BmpMonitorView::RibInPre]
}

fn default_rpki_refresh() -> u64 {
    3600
}
fn default_rpki_retry() -> u64 {
    600
}
fn default_rpki_expire() -> u64 {
    7200
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[allow(
    clippy::struct_excessive_bools,
    reason = "global configuration switches are independently meaningful operator settings"
)]
#[serde(deny_unknown_fields)]
pub struct Global {
    /// Local autonomous system number.
    #[schemars(range(min = 1))]
    pub asn: u32,
    /// BGP router ID in IPv4 dotted-quad form (e.g. `"192.0.2.1"`).
    pub router_id: String,
    /// TCP listen port for inbound BGP sessions (conventionally 179). When
    /// `listen_addresses` is absent, the daemon uses both wildcard addresses
    /// (`0.0.0.0` and `[::]`); a family that cannot be bound is skipped while
    /// the other keeps serving. Explicit endpoints instead bind atomically.
    pub listen_port: u16,
    /// Optional exact BGP listener addresses. When present, enables only the
    /// declared address families and also selects the matching source address
    /// for active opens. At most one address per family is supported.
    #[serde(default)]
    pub listen_addresses: Option<Vec<IpAddr>>,
    /// Cluster ID for route reflection (RFC 4456). Defaults to `router_id`
    /// when any neighbor is configured as a route reflector client.
    pub cluster_id: Option<String>,
    /// Maximum number of dynamic (prefix-based) neighbors. Default 100.
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub dynamic_neighbor_limit: Option<u32>,
    /// Number of tokio runtime worker threads. Unset (the default) caps to
    /// `min(available CPU parallelism, 8)`: spawning one worker per core on a
    /// high-core-count host over-provisions the async runtime (each worker
    /// reserves a stack and a scheduler slot) for what is an I/O-bound daemon,
    /// not a CPU-bound one. Capping reduces virtual-address reservation and
    /// scheduler footprint — same-host benchmarks showed it to be RSS-neutral,
    /// so this is runtime right-sizing, not a memory optimization. A value of `0` is
    /// treated as unset. The `RUSTBGPD_WORKER_THREADS` environment variable
    /// overrides this field. **Restart-required:** the runtime is built once at
    /// startup, so a change only takes effect on the next restart, not on SIGHUP.
    #[serde(default)]
    pub worker_threads: Option<usize>,
    /// Honor RFC 8326 `GRACEFUL_SHUTDOWN` community on inbound EBGP routes
    /// by appending an implicit chain-tail rule that sets `local_pref = 0`
    /// on tagged routes. Off by default. Per RFC 8326 §4 receivers
    /// SHOULD apply this on EBGP sessions; iBGP is unaffected because
    /// `LOCAL_PREF` is preserved within an AS and re-clobbering it here
    /// would overwrite values set legitimately upstream.
    ///
    /// SIGHUP hot-applies through the peer manager, recomputing EBGP
    /// runtime policies for already-managed peers.
    #[serde(default)]
    pub honor_graceful_shutdown: bool,
    /// Honor RFC 7999 `BLACKHOLE` community on inbound EBGP routes by
    /// appending an implicit chain-tail rule that preserves the `BLACKHOLE`
    /// marker and adds `NO_ADVERTISE` to keep the request local. Off by
    /// default; RFC 7999 §4 says receivers should not discard traffic without
    /// an explicit operator directive. This knob scopes the control-plane
    /// route; kernel discard/null-route installation requires the separate
    /// `install_blackhole_discard` opt-in.
    ///
    /// SIGHUP hot-applies through the peer manager, matching
    /// `honor_graceful_shutdown`, unless the running or the new config sets
    /// `install_blackhole_discard = true`; then a change is restart-required.
    #[serde(default)]
    pub honor_blackhole: bool,
    /// ADR-0066 multipath-relax (FRR's `bgp bestpath as-path multipath-relax`).
    /// When `true`, unicast ECMP groups equal-cost candidates by `AS_PATH`
    /// *length* instead of an exact `AS_PATH` match, so equal-length paths through
    /// different ASes co-install as multipath. Off by default (exact match). It
    /// is a best-path-wide knob, so it lives here rather than per
    /// `[[fib_tables]]`; it is inert unless a table sets `maximum_paths`,
    /// `maximum_paths_ebgp`, or `maximum_paths_ibgp` above 1.
    #[serde(default)]
    pub multipath_relax: bool,
    /// ADR-0068 weighted multipath (FRR's `bgp bestpath bandwidth`). When `true`,
    /// unicast ECMP next-hops are weighted using the lowest finite nonnegative
    /// RFC 10005 Link Bandwidth value on each route. Weighting applies only when
    /// every path in the equal-cost group has a positive value; zero, missing,
    /// or unusable values keep the whole group equal-cost. Off by default. Like
    /// `multipath_relax` it is a best-path-wide knob and is inert unless a table
    /// sets `maximum_paths`, `maximum_paths_ebgp`, or `maximum_paths_ibgp` above
    /// 1.
    #[serde(default)]
    pub link_bandwidth_weighted: bool,
    /// Daemon-wide default for fast external failover (see the neighbor-level
    /// `fast_external_failover`). Unset means on. A peer group or neighbor
    /// value overrides it. **Restart-required:** a SIGHUP keeps the startup
    /// value.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "bool", extend("default" = true))]
    pub fast_external_failover: Option<bool>,
    /// Install local kernel blackhole routes for accepted EBGP best
    /// routes carrying RFC 7999 `BLACKHOLE`. Off by default and only
    /// effective when `honor_blackhole = true`. The first FIB slice is
    /// intentionally conservative: host routes only unless
    /// `allow_blackhole_broad_prefixes = true`, no overwrite of existing
    /// kernel routes, and daemon-owned cleanup on withdraw / shutdown.
    #[serde(default)]
    pub install_blackhole_discard: bool,
    /// Permit non-host BLACKHOLE routes to install kernel discard rows.
    /// Defaults to false so IPv4 `/32` and IPv6 `/128` are the only
    /// installable prefixes. This knob has no effect unless
    /// `install_blackhole_discard = true`.
    #[serde(default)]
    pub allow_blackhole_broad_prefixes: bool,
    /// Maximum receipt-authorized BLACKHOLE discard rows. Existing rows are
    /// preserved above the limit; only new installs are rejected. Unset means unlimited.
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub blackhole_discard_max_active: Option<u32>,
    /// Sustained actor-wide BLACKHOLE kernel-install attempt rate per minute.
    /// Must be configured together with `blackhole_discard_install_burst`.
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub blackhole_discard_install_rate_per_minute: Option<u32>,
    /// Maximum BLACKHOLE install-attempt token-bucket burst. Must be configured
    /// together with `blackhole_discard_install_rate_per_minute`.
    #[serde(default)]
    #[schemars(range(min = 1))]
    pub blackhole_discard_install_burst: Option<u32>,
    /// Require explicit operator import/export policy on EBGP sessions
    /// (RFC 8212). Default: `false`, or `true` with `config_epoch = 2`. Raw
    /// omission is retained alongside `config_epoch`; an explicit value
    /// always keeps its stated meaning. Epoch-less and
    /// epoch-1 omission remain effective false forever, preserving the
    /// historical treatment of an EBGP session with no resolved policy
    /// chain as permit-all. Under `config_epoch = 2`, omission resolves to
    /// the ADR-0119 activated secure default: effective true
    /// (source `epoch_2_default`), so unpoliced EBGP directions fail
    /// closed as RFC 8212 requires.
    ///
    /// **Restart-required.** The enforcement mode is read once at startup and
    /// pinned across SIGHUP: a reload reports a changed value as
    /// restart-required and keeps the running daemon on its startup value, so a
    /// fleet-wide, two-direction import/export transition cannot hide inside a
    /// hot reload.
    ///
    /// When on, an EBGP session with no explicit operator policy in a
    /// direction runs a reserved internal deny-all chain there: a missing
    /// import policy makes received routes ineligible, a missing export policy
    /// keeps routes out of that peer's Adj-RIB-Out. The session stays
    /// Established. The verdict is directional and independent, is decided
    /// before the implicit RFC 8326 / RFC 7999 import tails (which never count
    /// as operator policy), and covers every negotiated family because
    /// rustbgpd's policy model is neighbor-wide.
    ///
    /// The directional policy-presence status is observable per peer.
    /// Neighbor detail prints an `RFC 8212 Policy:` block with separate
    /// import and export verdicts (`not_required`, `present`, `missing` or
    /// `unknown`), and `--json` carries the same pair as
    /// `rfc8212_import_policy` / `rfc8212_export_policy`. The
    /// `bgp_rfc8212_missing_import_policy` and
    /// `bgp_rfc8212_missing_export_policy` gauges report where a reserved
    /// deny-all chain is installed. Export explain attributes a route held
    /// out of a peer's Adj-RIB-Out to the `export_policy` gate with the
    /// distinct code `rfc8212_missing_export_policy`, and import explain
    /// annotates the deciding statement rather than reporting a plain
    /// operator deny. `rbgp doctor` raises `peer.<address>.rfc8212_policy`,
    /// naming the direction that is missing a policy.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(with = "bool")]
    pub ebgp_requires_policy: Option<bool>,
    /// Publish one durable, daemon-private MRT warm-cache checkpoint during
    /// coordinated shutdown. Off by default. This tranche only publishes the
    /// checkpoint and a generation-bound restart marker; boot never loads or
    /// serves routes from the cache.
    ///
    /// The checkpoint directory is fixed at
    /// `<runtime_state_dir>/warm-bundle-v1`. The setting is read at startup;
    /// changing it requires a daemon restart.
    #[serde(default)]
    pub warm_cache_checkpoint_on_shutdown: bool,
    /// Maximum number of AS numbers accepted in a received `AS_PATH`,
    /// counted across every segment with prepends and `AS_SET` members
    /// included. An over-ceiling path carrying reachable NLRI is RFC 7606
    /// treat-as-withdraw; without reachable NLRI, RFC 7606 section 5.2
    /// requires a session reset. `0` disables the ceiling.
    #[serde(default = "default_max_as_path_length")]
    pub max_as_path_length: u16,
    /// Injection controllers whose replay-complete signal
    /// (`InjectionService.MarkReplayComplete`) releases the planned-restart
    /// End-of-RIB grace window (`gr_eor_grace_time`) early. The held
    /// End-of-RIB is released once every listed controller has signalled
    /// for the current daemon incarnation, or at the window's deadline,
    /// whichever comes first. Names use the lease owner syntax: 1-64 bytes
    /// of `[A-Za-z0-9._-]`. Empty (the default) keeps the timer-only window.
    /// **Restart-required:** read once at startup.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(extend("default" = []))]
    pub gr_eor_replay_owners: Vec<String>,
    /// Directory for daemon-owned runtime state files.
    #[serde(default = "default_runtime_state_dir")]
    pub runtime_state_dir: String,
    /// Router Advertisement settings for interface-only unnumbered
    /// neighbors (ADR-0142). Restart-required.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub unnumbered: Option<super::UnnumberedConfig>,
    /// Linux kernel next-hop reachability tracking for route reflectors.
    /// Empty IPv4 and IPv6 lists mean off; an empty table is omitted from
    /// canonical persistence. Restart-required.
    #[serde(default, skip_serializing_if = "NextHopTrackingConfig::is_empty")]
    pub next_hop_tracking: NextHopTrackingConfig,
    /// Telemetry and control-plane listeners (Prometheus, gRPC,
    /// looking glass) plus logging format.
    pub telemetry: TelemetryConfig,
}

/// Opt-in Linux kernel next-hop reachability tracking for received unicast
/// and VPN routes. Empty lists disable tracking; the table is omitted from
/// serialized output while empty.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NextHopTrackingConfig {
    /// IPv4 next-hop ranges to watch, as IPv4 CIDR strings
    /// (for example `10.239.0.0/24`). Empty means off for IPv4.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(extend("default" = []))]
    pub ipv4: Vec<String>,
    /// IPv6 next-hop ranges to watch, as IPv6 CIDR strings
    /// (for example `2001:db8:1::/64`). Empty means off for IPv6.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(extend("default" = []))]
    pub ipv6: Vec<String>,
}

impl NextHopTrackingConfig {
    /// Whether any next-hop range is configured for either address family.
    #[must_use]
    pub fn enabled(&self) -> bool {
        !self.ipv4.is_empty() || !self.ipv6.is_empty()
    }

    fn is_empty(&self) -> bool {
        !self.enabled()
    }
}

fn default_runtime_state_dir() -> String {
    "/var/lib/rustbgpd".to_string()
}

fn default_max_as_path_length() -> u16 {
    rustbgpd_transport::DEFAULT_MAX_AS_PATH_LENGTH
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct TelemetryConfig {
    /// Prometheus metrics HTTP listener address (e.g., "0.0.0.0:9179").
    /// If absent, no metrics HTTP server is started. Metrics are still
    /// collected for gRPC health and internal counters.
    #[serde(default)]
    pub prometheus_addr: Option<String>,
    /// Enable the alpha `/dp-readyz` worker-progress probe on the metrics listener.
    /// Startup-only; this does not change core readiness or prove forwarding.
    #[serde(default)]
    pub dataplane_readiness: bool,
    /// Log output format: `"json"` (one JSON object per line) or `"text"`
    /// (human-readable lines for a foreground lab run).
    pub log_format: LogFormatConfig,
    /// gRPC TCP listener.
    #[serde(default)]
    pub grpc_tcp: Option<GrpcTcpListenerConfig>,
    /// gRPC Unix-domain-socket listener.
    #[serde(default)]
    pub grpc_uds: Option<GrpcUdsListenerConfig>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum LogFormatConfig {
    Json,
    Text,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrpcTcpListenerConfig {
    /// Enable this listener. Default `true`.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Listen address (e.g. `"127.0.0.1:50051"`).
    pub address: Option<String>,
    /// ADR-0064 per-method listener ceiling. When omitted, the listener
    /// serves every tier (`operator_only`). A ceiling below `mutating`
    /// makes the listener read-only.
    #[schemars(extend("default" = "operator_only"))]
    pub max_tier: Option<GrpcMaxTierConfig>,
    /// Path to a bearer-token file for client authentication.
    pub token_file: Option<String>,
    /// Stable audit principal label for non-mTLS bearer-token
    /// listeners. Native mTLS listeners derive the audit principal
    /// from the client certificate instead.
    pub principal: Option<String>,
    /// Server certificate (PEM file path). Required to enable mTLS.
    pub tls_cert_file: Option<String>,
    /// Server private key (PEM file path). Required when `tls_cert_file`
    /// is set.
    pub tls_key_file: Option<String>,
    /// CA certificate(s) (PEM file path) used to verify client
    /// certificates. Required when `tls_cert_file` is set — rustbgpd
    /// always enforces client-cert auth when TLS is on (no
    /// "TLS-without-mTLS" half-mode).
    pub tls_client_ca_file: Option<String>,
    /// Optional certificate revocation lists (PEM file path, one or more
    /// `X509 CRL` blocks) checked against every client certificate chain.
    /// Requires the three TLS fields. Re-read on every credential reload;
    /// once configured, a missing, unparsable, or expired CRL fails closed.
    pub tls_client_crl_file: Option<String>,
    /// Warn when a TLS certificate notAfter is within this many seconds,
    /// including past dates. Default 0 disables warnings only; expiry metrics
    /// and successful client handshake metadata remain available. Restart-required.
    #[serde(default)]
    pub tls_expiry_warning_seconds: u32,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct GrpcUdsListenerConfig {
    /// Enable this listener. Default `true`.
    #[serde(default = "default_enabled")]
    pub enabled: bool,
    /// Unix socket path.
    pub path: Option<String>,
    /// Socket file mode bits. Default `0o600`.
    #[serde(default = "default_grpc_uds_mode")]
    pub mode: u32,
    /// ADR-0064 per-method listener ceiling. When omitted, the listener
    /// serves every tier (`operator_only`). A ceiling below `mutating`
    /// makes the listener read-only.
    #[schemars(extend("default" = "operator_only"))]
    pub max_tier: Option<GrpcMaxTierConfig>,
    /// Path to a bearer-token file for client authentication.
    pub token_file: Option<String>,
    /// Stable audit principal label for this Unix-domain-socket
    /// listener. Filesystem permissions authenticate the socket, but
    /// this gives audit logs an operator-controlled identity.
    pub principal: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum GrpcMaxTierConfig {
    Read,
    SensitiveRead,
    Mutating,
    OperatorOnly,
}

/// EVPN service interface of one `[[evpn_instances]]` row (RFC 7432 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum EvpnServiceInterfaceConfig {
    /// One broadcast domain per EVI, Ethernet Tag ID `0` (ADR-0089).
    #[default]
    VlanBased,
    /// Member of an RFC 8365 VLAN-aware bundle, identified by its shared
    /// route targets and its own non-zero `ethernet_tag` (ADR-0092).
    VlanAwareBundle,
}

impl EvpnServiceInterfaceConfig {
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "serde skip_serializing_if passes the field by reference"
    )]
    fn is_vlan_based(&self) -> bool {
        *self == Self::VlanBased
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum EvpnDuplicateMacActionConfig {
    /// Count/report threshold crossings but do not suppress local
    /// originations. This preserves pre-quarantine behavior.
    #[default]
    Detect,
    /// Withdraw and suppress locally-originated Type 2 routes for the
    /// quarantined `(VNI, MAC)` until `recovery_seconds` elapses.
    SuppressLocal,
}

/// Per-instance detect-only duplicate-IP accounting (RFC 9721 §8.2).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvpnDuplicateIpDetectionConfig {
    /// Enable diagnostic accounting without changing route actions. Default false.
    #[serde(default)]
    pub enabled: bool,
    /// M window in seconds. Default 180.
    #[serde(default = "default_duplicate_mac_window_seconds")]
    #[schemars(range(min = 1))]
    pub window_seconds: u64,
    /// N move threshold. Default 5.
    #[serde(default = "default_duplicate_mac_threshold")]
    #[schemars(range(min = 1))]
    pub threshold: u32,
}

impl Default for EvpnDuplicateIpDetectionConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            window_seconds: default_duplicate_mac_window_seconds(),
            threshold: default_duplicate_mac_threshold(),
        }
    }
}

/// Per-`[[evpn_instances]]` RFC 7432 §15.1 duplicate-MAC detector.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvpnDuplicateMacDetectionConfig {
    /// Action to take when `threshold` moves occur within
    /// `window_seconds`. Defaults to detect-only.
    #[serde(default)]
    pub action: EvpnDuplicateMacActionConfig,
    /// RFC 7432 M window in seconds. Default 180.
    #[serde(default = "default_duplicate_mac_window_seconds")]
    #[schemars(range(min = 1))]
    pub window_seconds: u64,
    /// RFC 7432 N move threshold. Default 5.
    #[serde(default = "default_duplicate_mac_threshold")]
    #[schemars(range(min = 1))]
    pub threshold: u32,
    /// Suppression hold time in seconds for `suppress_local`. Default
    /// 540 (three M windows), range `1..=31536000` (one year). Must still
    /// be non-zero in detect-only mode so reloads can flip the action
    /// without introducing invalid state.
    #[serde(default = "default_duplicate_mac_recovery_seconds")]
    #[schemars(range(min = 1, max = 31_536_000))]
    pub recovery_seconds: u64,
}

impl Default for EvpnDuplicateMacDetectionConfig {
    fn default() -> Self {
        Self {
            action: EvpnDuplicateMacActionConfig::default(),
            window_seconds: default_duplicate_mac_window_seconds(),
            threshold: default_duplicate_mac_threshold(),
            recovery_seconds: default_duplicate_mac_recovery_seconds(),
        }
    }
}

fn default_enabled() -> bool {
    true
}

fn default_duplicate_mac_window_seconds() -> u64 {
    rustbgpd_evpn::DEFAULT_DUPLICATE_MAC_WINDOW.as_secs()
}

const fn default_duplicate_mac_threshold() -> u32 {
    rustbgpd_evpn::DEFAULT_DUPLICATE_MAC_THRESHOLD
}

fn default_duplicate_mac_recovery_seconds() -> u64 {
    rustbgpd_evpn::DEFAULT_DUPLICATE_MAC_RECOVERY.as_secs()
}

fn default_grpc_uds_mode() -> u32 {
    0o600
}

macro_rules! define_neighbor_and_peer_group_configs {
    (
        before_security {
            $(
                $before_field:ident: $before_ty:ty {
                    neighbor { $(#[$before_neighbor_attr:meta])* }
                    peer_group { $(#[$before_peer_group_attr:meta])* }
                }
            )*
        }
        bfd: $bfd_ty:ty {
            neighbor { $(#[$bfd_neighbor_attr:meta])* }
            peer_group { $(#[$bfd_peer_group_attr:meta])* }
        }
        ttl_security: $ttl_security_ty:ty {
            neighbor { $(#[$ttl_neighbor_attr:meta])* }
            peer_group { $(#[$ttl_peer_group_attr:meta])* }
        }
        after_security {
            $(
                $after_field:ident: $after_ty:ty {
                    neighbor { $(#[$after_neighbor_attr:meta])* }
                    peer_group { $(#[$after_peer_group_attr:meta])* }
                }
            )*
        }
    ) => {
        #[derive(Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
        #[serde(deny_unknown_fields)]
        pub struct Neighbor {
            /// Peer IP address (IPv4 or IPv6). Omit it, and name only the
            /// `interface`, for an interface-only unnumbered neighbor whose
            /// IPv6 link-local address is discovered (ADR-0142).
            #[serde(default, skip_serializing_if = "String::is_empty")]
            pub address: String,
            /// Interface name required for IPv6 link-local / BGP unnumbered peers.
            pub interface: Option<String>,
            /// VRF of the neighbor (alpha): the name of a `[[vrfs]]` entry
            /// without `SRv6` settings. Its sessions, routes and kernel routes
            /// stay apart from those of the global table, so two VRFs can have
            /// a neighbor at the same address. Omitted: the global table.
            #[serde(default, skip_serializing_if = "Option::is_none")]
            pub vrf: Option<String>,
            /// Peer autonomous system number, or `"external"` (any ASN except
            /// `global.asn`) or `"internal"` (`global.asn`). Equal to
            /// `global.asn` for iBGP.
            pub remote_asn: super::RemoteAsn,
            /// Free-form operator description.
            pub description: Option<String>,
            /// Optional peer-group reference for inherited transport/policy defaults.
            pub peer_group: Option<String>,
            $(
                $(#[$before_neighbor_attr])*
                pub $before_field: $before_ty,
            )*
            /// Static-neighbor TCP-AO (RFC 5925) keyring. Installed on active-open
            /// sockets and the passive listener when configured. Separate SIGHUP
            /// generations can append a nonpreferred successor, observation-gate its
            /// selection/deprecation, then delete deprecated unselected keys.
            pub tcp_ao: Option<TcpAoKeyringConfig>,
            $(#[$bfd_neighbor_attr])*
            pub bfd: $bfd_ty,
            $(#[$ttl_neighbor_attr])*
            pub ttl_security: $ttl_security_ty,
            $(
                $(#[$after_neighbor_attr])*
                pub $after_field: $after_ty,
            )*
        }

        #[derive(Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
        #[serde(deny_unknown_fields)]
        pub struct PeerGroupConfig {
            $(
                $(#[$before_peer_group_attr])*
                pub $before_field: $before_ty,
            )*
            $(#[$ttl_peer_group_attr])*
            pub ttl_security: $ttl_security_ty,
            $(#[$bfd_peer_group_attr])*
            pub bfd: $bfd_ty,
            $(
                $(#[$after_peer_group_attr])*
                pub $after_field: $after_ty,
            )*
        }
    };
}

define_neighbor_and_peer_group_configs! {
    before_security {
        admin_down: Option<bool> {
            neighbor {
                /// Keep this configured neighbor administratively down: it is
                /// added disabled at startup, makes no connection attempts and
                /// refuses inbound connections, but stays visible in `rbgp
                /// neighbor`, the looking glass, and per-peer metrics. On
                /// reload, setting it sends Cease/Administrative Shutdown
                /// (RFC 4486 subcode 2) and clearing it enables the peer,
                /// unless a max-prefix latch, a session-crash latch or a
                /// dampening capacity block holds it down until
                /// `rbgp neighbor <addr> enable`. The runtime
                /// `rbgp neighbor <addr> enable|disable` toggle stays
                /// transient: it holds until a restart or a reload that changes
                /// this key. Default: false.
            }
            peer_group {
                /// Administrative-down boot state inherited by neighbors in this
                /// group. See the neighbor-level `admin_down`. Not allowed on a
                /// group referenced by `[[dynamic_neighbors]]`.
            }
        }
        admin_down_reason: Option<String> {
            neighbor {
                /// RFC 9003 shutdown communication sent with the
                /// Cease/Administrative Shutdown when `admin_down` takes an
                /// Established session down. UTF-8, at most 128 bytes: RFC 9003
                /// allows 255 octets, but rustbgpd sends at most 128 so a peer
                /// that only implements RFC 8203 still accepts it.
            }
            peer_group {
                /// Shutdown communication inherited by neighbors in this group.
                /// See the neighbor-level `admin_down_reason`.
            }
        }
        hold_time: Option<u16> {
            neighbor {
                /// Hold time in seconds: 0 disables, otherwise >= 3. Default 90.
            }
            peer_group {
                /// Hold time inherited by neighbors in this group. See the
                /// neighbor-level `hold_time`.
            }
        }
        min_hold_time: Option<u16> {
            neighbor {
                /// Minimum hold time accepted from this peer (3..=65535). When set,
                /// the effective local `hold_time` must be non-zero and at least this
                /// value. A peer proposal of zero is rejected.
                #[schemars(default, range(min = 3))]
            }
            peer_group {
                /// Minimum accepted peer hold time inherited by group members. See the
                /// neighbor-level `min_hold_time`.
                #[schemars(default, range(min = 3))]
            }
        }
        send_hold_time: Option<u32> {
            neighbor {
                /// Send hold time in seconds (RFC 9687): tear the session down when
                /// the peer stops draining its TCP socket for this long. 0 disables.
                /// Non-zero values must be greater than the effective `hold_time`
                /// (RFC 9687 §4.4). Default: the greater of 480s (8 minutes) or 2×
                /// the effective `hold_time` (RFC 9687 §6).
            }
            peer_group {
                /// Send hold time in seconds (RFC 9687) inherited by neighbors in
                /// this group. See the neighbor-level `send_hold_time`.
            }
        }
        slow_peer_threshold_pct: Option<u8> {
            neighbor {
                /// Slow-peer detection: backlog threshold as a percentage (1-100)
                /// of the outbound writer buffer. The peer is a slow-peer candidate
                /// while its buffered outbound frames stay at or above this
                /// fraction. Default: 50.
                #[schemars(range(min = 1, max = 100))]
            }
            peer_group {
                /// Slow-peer backlog threshold inherited by neighbors in this
                /// group. See the neighbor-level `slow_peer_threshold_pct`.
                #[schemars(range(min = 1, max = 100))]
            }
        }
        slow_peer_duration: Option<u32> {
            neighbor {
                /// Slow-peer detection: how long (seconds) the backlog must stay
                /// above `slow_peer_threshold_pct` before the peer is flagged slow
                /// (status flag, warn log, `bgp_peer_slow` metric). 0 disables
                /// detection. Default: 30.
            }
            peer_group {
                /// Slow-peer persistence duration inherited by neighbors in this
                /// group. See the neighbor-level `slow_peer_duration`.
            }
        }
        slow_peer_isolation: Option<bool> {
            neighbor {
                /// Move a flagged-slow peer onto the per-peer (ungrouped) update
                /// path so it stops holding back its update-group's shared encode;
                /// it regroups when the flag clears. Requires detection
                /// (`slow_peer_duration` > 0). Default: false (detection alone is
                /// purely observational).
            }
            peer_group {
                /// Slow-peer isolation inherited by neighbors in this group. See
                /// the neighbor-level `slow_peer_isolation`.
            }
        }
        fast_external_failover: Option<bool> {
            neighbor {
                /// Fast external failover. When the kernel confirms that the
                /// interface carrying this session lost carrier, went
                /// administratively down, was removed, or lost the session's
                /// local address, close the session at once instead of waiting
                /// for the hold timer. The stop sends no NOTIFICATION and does
                /// not retain routes under Graceful Restart or LLGR; the session
                /// reconnects normally. Applies only to eBGP sessions whose own
                /// socket proves the peer is directly connected: the local
                /// address is configured on the interface and the peer is inside
                /// its connected prefix, or the peer is an IPv6 link-local
                /// neighbor on that interface. Default: inherited from the peer
                /// group, then `global.fast_external_failover`, then true.
            }
            peer_group {
                /// Fast external failover inherited by neighbors in this group.
                /// See the neighbor-level `fast_external_failover`.
            }
        }
        max_prefixes: Option<u32> {
            neighbor {
                /// Maximum prefixes accepted from this peer, all families together.
                /// Crossing it applies `max_prefix_action`: `"shutdown"` (default)
                /// tears the session down with Cease/1, latched unless
                /// `max_prefix_restart_seconds` is set; `"warning"` logs and keeps
                /// accepting. `"block"` applies only to the per-family bounds and
                /// is rejected while this is set. Unset = unlimited.
            }
            peer_group {
                /// Prefix limit inherited by neighbors in this group. See the
                /// neighbor-level `max_prefixes`.
            }
        }
        max_prefixes_ipv4_unicast: Option<u32> {
            neighbor {
                /// Maximum unique accepted (post-import-policy) IPv4-unicast
                /// prefixes from this peer before `max_prefix_action` applies
                /// (Cease/1 carrying the AFI/SAFI under `shutdown`). Enforced
                /// independently of `max_prefixes` (ADR-0108). Unset = unlimited.
            }
            peer_group {
                /// IPv4-unicast prefix limit inherited by neighbors in this group.
                /// See the neighbor-level `max_prefixes_ipv4_unicast`.
            }
        }
        max_prefixes_ipv6_unicast: Option<u32> {
            neighbor {
                /// Maximum unique accepted (post-import-policy) IPv6-unicast
                /// prefixes from this peer before `max_prefix_action` applies
                /// (Cease/1 carrying the AFI/SAFI under `shutdown`). Enforced
                /// independently of `max_prefixes` (ADR-0108). Unset = unlimited.
            }
            peer_group {
                /// IPv6-unicast prefix limit inherited by neighbors in this group.
                /// See the neighbor-level `max_prefixes_ipv6_unicast`.
            }
        }
        max_prefixes_received_ipv4_unicast: Option<u32> {
            neighbor {
                /// Maximum unique IPv4-unicast prefixes this peer may announce,
                /// counted before import policy (accepted and rejected alike),
                /// before `max_prefix_action` applies (Cease/1 carrying the
                /// AFI/SAFI under `shutdown`). Enforced independently of
                /// `max_prefixes_ipv4_unicast` (ADR-0108 amendment). Unset =
                /// unlimited.
            }
            peer_group {
                /// Pre-policy IPv4-unicast received-prefix limit inherited by
                /// neighbors in this group. See the neighbor-level
                /// `max_prefixes_received_ipv4_unicast`.
            }
        }
        max_prefixes_received_ipv6_unicast: Option<u32> {
            neighbor {
                /// Maximum unique IPv6-unicast prefixes this peer may announce,
                /// counted before import policy (accepted and rejected alike),
                /// before `max_prefix_action` applies (Cease/1 carrying the
                /// AFI/SAFI under `shutdown`). Enforced independently of
                /// `max_prefixes_ipv6_unicast` (ADR-0108 amendment). Unset =
                /// unlimited.
            }
            peer_group {
                /// Pre-policy IPv6-unicast received-prefix limit inherited by
                /// neighbors in this group. See the neighbor-level
                /// `max_prefixes_received_ipv6_unicast`.
            }
        }
        max_prefixes_l3vpn_ipv4_unicast: Option<u32> {
            neighbor {
                /// Maximum unique accepted VPN-IPv4 (`l3vpn_ipv4_unicast`) routes, unique by RD + prefix
                /// from this peer, Add-Path paths collapsed, before
                /// `max_prefix_action` applies (Cease/1 carrying the AFI/SAFI
                /// under `shutdown`). Enforced independently of every other
                /// bound. Unset = unlimited.
            }
            peer_group {
                /// Per-family limit inherited by neighbors in this group. See
                /// the neighbor-level `max_prefixes_l3vpn_ipv4_unicast`.
            }
        }
        max_prefixes_l3vpn_ipv6_unicast: Option<u32> {
            neighbor {
                /// Maximum unique accepted VPN-IPv6 (`l3vpn_ipv6_unicast`) routes, unique by RD + prefix
                /// from this peer, Add-Path paths collapsed, before
                /// `max_prefix_action` applies (Cease/1 carrying the AFI/SAFI
                /// under `shutdown`). Enforced independently of every other
                /// bound. Unset = unlimited.
            }
            peer_group {
                /// Per-family limit inherited by neighbors in this group. See
                /// the neighbor-level `max_prefixes_l3vpn_ipv6_unicast`.
            }
        }
        max_prefixes_ipv4_labeled_unicast: Option<u32> {
            neighbor {
                /// Maximum unique accepted IPv4 labeled-unicast prefixes
                /// from this peer, Add-Path paths collapsed, before
                /// `max_prefix_action` applies (Cease/1 carrying the AFI/SAFI
                /// under `shutdown`). Enforced independently of every other
                /// bound. Unset = unlimited.
            }
            peer_group {
                /// Per-family limit inherited by neighbors in this group. See
                /// the neighbor-level `max_prefixes_ipv4_labeled_unicast`.
            }
        }
        max_prefixes_ipv6_labeled_unicast: Option<u32> {
            neighbor {
                /// Maximum unique accepted IPv6 labeled-unicast prefixes
                /// from this peer, Add-Path paths collapsed, before
                /// `max_prefix_action` applies (Cease/1 carrying the AFI/SAFI
                /// under `shutdown`). Enforced independently of every other
                /// bound. Unset = unlimited.
            }
            peer_group {
                /// Per-family limit inherited by neighbors in this group. See
                /// the neighbor-level `max_prefixes_ipv6_labeled_unicast`.
            }
        }
        max_prefixes_l2vpn_evpn: Option<u32> {
            neighbor {
                /// Maximum unique accepted EVPN routes (unique RFC 7432 route keys)
                /// from this peer, Add-Path paths collapsed, before
                /// `max_prefix_action` applies (Cease/1 carrying the AFI/SAFI
                /// under `shutdown`). Enforced independently of every other
                /// bound. Unset = unlimited.
            }
            peer_group {
                /// Per-family limit inherited by neighbors in this group. See
                /// the neighbor-level `max_prefixes_l2vpn_evpn`.
            }
        }
        max_prefixes_ipv4_flowspec: Option<u32> {
            neighbor {
                /// Maximum unique accepted IPv4 `FlowSpec` rules
                /// from this peer, Add-Path paths collapsed, before
                /// `max_prefix_action` applies (Cease/1 carrying the AFI/SAFI
                /// under `shutdown`). Enforced independently of every other
                /// bound. Unset = unlimited.
            }
            peer_group {
                /// Per-family limit inherited by neighbors in this group. See
                /// the neighbor-level `max_prefixes_ipv4_flowspec`.
            }
        }
        max_prefixes_ipv6_flowspec: Option<u32> {
            neighbor {
                /// Maximum unique accepted IPv6 `FlowSpec` rules
                /// from this peer, Add-Path paths collapsed, before
                /// `max_prefix_action` applies (Cease/1 carrying the AFI/SAFI
                /// under `shutdown`). Enforced independently of every other
                /// bound. Unset = unlimited.
            }
            peer_group {
                /// Per-family limit inherited by neighbors in this group. See
                /// the neighbor-level `max_prefixes_ipv6_flowspec`.
            }
        }
        max_prefixes_rtc: Option<u32> {
            neighbor {
                /// Maximum unique accepted RT-Constrain membership routes
                /// from this peer, Add-Path paths collapsed, before
                /// `max_prefix_action` applies (Cease/1 carrying the AFI/SAFI
                /// under `shutdown`). Enforced independently of every other
                /// bound. Unset = unlimited.
            }
            peer_group {
                /// Per-family limit inherited by neighbors in this group. See
                /// the neighbor-level `max_prefixes_rtc`.
            }
        }
        max_prefixes_linkstate: Option<u32> {
            neighbor {
                /// Maximum unique accepted BGP-LS objects (AFI 16388, SAFI 71)
                /// before `max_prefix_action` applies. Independent of BGP-LS
                /// VPN. Unset = unlimited.
            }
            peer_group {
                /// Per-family limit inherited by neighbors in this group. See
                /// the neighbor-level `max_prefixes_linkstate`.
            }
        }
        max_prefixes_linkstate_vpn: Option<u32> {
            neighbor {
                /// Maximum unique accepted BGP-LS VPN objects (AFI 16388,
                /// SAFI 72) before `max_prefix_action` applies. The route
                /// distinguisher is part of the key. Unset = unlimited.
            }
            peer_group {
                /// Per-family limit inherited by neighbors in this group. See
                /// the neighbor-level `max_prefixes_linkstate_vpn`.
            }
        }
        max_prefix_action: Option<String> {
            neighbor {
                /// What a crossed max-prefix bound does: `"shutdown"` (default;
                /// Cease/1 teardown and latch, optionally followed by a timed
                /// restart), `"block"` (withhold net-new prefixes beyond the
                /// bound while the session stays Established), or `"warning"`
                /// (warn once per crossing and keep accepting). `block` applies
                /// to the per-family bounds and requires the aggregate
                /// `max_prefixes` to be unset; `block` and `warning` exclude
                /// `max_prefix_restart_seconds`.
                #[schemars(extend("enum" = ["shutdown", "block", "warning", null]))]
            }
            peer_group {
                /// Max-prefix action inherited by neighbors in this group. See
                /// the neighbor-level `max_prefix_action`.
                #[schemars(extend("enum" = ["shutdown", "block", "warning", null]))]
            }
        }
        max_prefix_warning_percent: Option<u8> {
            neighbor {
                /// Warning threshold as a percentage (1..=100) of every finite
                /// max-prefix bound. Each crossing logs a warning and increments
                /// the counter. A queued event can report several crossings.
                /// Falling below the threshold re-arms it. Never a teardown.
                /// Unset warns only at the bound under `max_prefix_action =
                /// "warning"`.
                #[schemars(range(min = 1, max = 100))]
            }
            peer_group {
                /// Warning threshold inherited by neighbors in this group. See
                /// the neighbor-level `max_prefix_warning_percent`.
                #[schemars(range(min = 1, max = 100))]
            }
        }
        max_prefixes_out_ipv4_unicast: Option<NonZeroU32> {
            neighbor {
                /// Maximum distinct IPv4-unicast prefixes advertised TO this peer
                /// (ADR-0113). Excess prefixes are withheld without resetting the
                /// session. During recovery without a record of sent routes, a
                /// blocked replacement withdraws the old route. Unset = unlimited.
            }
            peer_group {
                /// Outbound IPv4-unicast prefix maximum inherited by neighbors in this
                /// group. See the neighbor-level `max_prefixes_out_ipv4_unicast`.
            }
        }
        max_prefixes_out_ipv6_unicast: Option<NonZeroU32> {
            neighbor {
                /// IPv6-unicast sibling of `max_prefixes_out_ipv4_unicast` (ADR-0113).
            }
            peer_group {
                /// Outbound IPv6-unicast prefix maximum inherited by neighbors in this
                /// group. See the neighbor-level `max_prefixes_out_ipv6_unicast`.
            }
        }
        max_prefix_restart_seconds: Option<NonZeroU32> {
            neighbor {
                /// Optional hold-down before one automatic restart attempt after any
                /// max-prefix shutdown. Unset preserves the fail-closed operator latch.
            }
            peer_group {
                /// Max-prefix restart hold-down inherited by neighbors in this group.
                /// See the neighbor-level `max_prefix_restart_seconds`.
            }
        }
        md5_password: Option<String> {
            neighbor {
                /// TCP MD5 signature password (RFC 2385).
            }
            peer_group {
                /// TCP MD5 signature password (RFC 2385) inherited by neighbors in
                /// this group.
            }
        }
        tcp_mss: Option<u16> {
            neighbor {
                /// TCP maximum segment size clamp in bytes (`TCP_MAXSEG`,
                /// 88..=32767); omit to leave it unset. Installed on the
                /// active-open socket before connect. Each passive listener socket
                /// gets the smallest effective value across resolved static
                /// neighbors of its address family before listen, and every
                /// accepted child inherits it. Restart-required.
                #[schemars(range(min = 88, max = 32767))]
            }
            peer_group {
                /// TCP maximum segment size clamp in bytes (`TCP_MAXSEG`,
                /// 88..=32767) inherited by static neighbors in this group;
                /// omit to leave it unset. Groups referenced by dynamic
                /// neighbor ranges cannot set this field. Restart-required.
                #[schemars(range(min = 88, max = 32767))]
            }
        }
    }
    bfd: Option<BfdConfig> {
        neighbor {
            /// BFD (RFC 5880/5881/5883) attachment, referencing a
            /// `[[bfd_profiles]]` entry. Presence enables BFD for this neighbor.
            /// Attachments and unused profile edits apply on SIGHUP.
        }
        peer_group {
            /// BFD attachment inherited by neighbors in this group (unless
            /// the neighbor sets its own `bfd`). References a `[[bfd_profiles]]` entry.
            /// Attachments and unused profile edits apply on SIGHUP.
        }
    }
    ttl_security: Option<bool> {
        neighbor {
            /// GTSM TTL security (RFC 5082): require TTL 255 from a directly
            /// connected peer.
        }
        peer_group {
            /// GTSM TTL security (RFC 5082) inherited by neighbors in this group.
        }
    }
    after_security {
        ttl_security_hops: Option<NonZeroU8> {
            neighbor {
                /// Maximum GTSM peer distance in IP hops. Requires effective
                /// `ttl_security = true`; omitted preserves one-hop/exact-255
                /// enforcement.
            }
            peer_group {
                /// Maximum GTSM peer distance inherited by group members.
                /// Requires `ttl_security = true` on this peer group.
            }
        }
        families: Vec<String> {
            neighbor {
                /// Address families to negotiate (e.g., `["ipv4_unicast", "ipv6_unicast"]`).
                /// Default: `["ipv4_unicast"]`. If the neighbor address is IPv6, `"ipv6_unicast"`
                /// is also included by default.
                #[serde(default)]
                #[schemars(with = "Vec<ConfiguredFamilyLabel>")]
            }
            peer_group {
                /// Address families to negotiate (e.g., `["ipv4_unicast", "ipv6_unicast"]`).
                #[serde(default)]
                #[schemars(with = "Vec<ConfiguredFamilyLabel>")]
            }
        }
        required_families: Vec<String> {
            neighbor {
                /// Families that must be negotiated before the session may establish.
                /// Empty inherits a non-empty peer-group value; when both are empty,
                /// partial family intersection remains allowed.
                #[serde(default)]
                #[schemars(with = "Vec<ConfiguredFamilyLabel>")]
            }
            peer_group {
                /// Families every inheriting session must negotiate. Must be a subset
                /// of each member's effective configured family set.
                #[serde(default)]
                #[schemars(with = "Vec<ConfiguredFamilyLabel>")]
            }
        }
        graceful_restart: Option<bool> {
            neighbor {
                /// Enable Graceful Restart (RFC 4724). Default: true.
            }
            peer_group {
                /// Enable Graceful Restart (RFC 4724). See the neighbor-level
                /// `graceful_restart`.
            }
        }
        gr_restart_time: Option<u16> {
            neighbor {
                /// Restart time advertised in GR capability (seconds, max 4095). Default: 120.
                #[schemars(range(max = 4095))]
            }
            peer_group {
                /// GR restart time (seconds). See the neighbor-level `gr_restart_time`.
                #[schemars(range(max = 4095))]
            }
        }
        gr_peer_restart_time_max: Option<u16> {
            neighbor {
                /// Local upper bound on the peer-advertised GR Restart Time used while
                /// retaining stale routes after a disconnect (seconds, 1..=4095).
                /// Ignored when `graceful_restart` is off. Default: 4095 (the full RFC
                /// 4724 wire range).
                #[schemars(range(min = 1, max = 4095))]
            }
            peer_group {
                /// Maximum peer-advertised GR Restart Time used for disconnected stale
                /// retention. See the neighbor-level `gr_peer_restart_time_max`.
                #[schemars(range(min = 1, max = 4095))]
            }
        }
        gr_stale_routes_time: Option<u64> {
            neighbor {
                /// Time to retain stale routes after peer restart (seconds).
                /// Ignored when `graceful_restart` is off. Default: 360.
                #[schemars(range(min = 1, max = 3600))]
            }
            peer_group {
                /// GR stale-routes time (seconds). See the neighbor-level
                /// `gr_stale_routes_time`.
                #[schemars(range(min = 1, max = 3600))]
            }
        }
        gr_eor_grace_time: Option<u16> {
            neighbor {
                /// Planned-restart End-of-RIB grace window (seconds). Default: 0
                /// (off). After a marker-backed restart, End-of-RIB toward this
                /// static neighbor is held until this many seconds after daemon
                /// start, so injection controllers can replay first; routes and
                /// withdrawals keep flowing. Applies only when the neighbor's
                /// session advertises Graceful Restart (a helper) without
                /// Restart State. Must not exceed the effective
                /// `gr_restart_time`, and a positive value needs `graceful_restart`
                /// on; keep it well below the upstream's own stale-route limit, which
                /// is not advertised.
                #[schemars(range(max = 4095))]
            }
            peer_group {
                /// Planned-restart End-of-RIB grace window (seconds) inherited by
                /// static neighbors in this group. See the neighbor-level
                /// `gr_eor_grace_time`.
                #[schemars(range(max = 4095))]
            }
        }
        llgr_stale_time: Option<u32> {
            neighbor {
                /// Long-lived stale routes time (RFC 9494, seconds). Default: 0 (disabled).
                /// Ignored when `graceful_restart` is off. When > 0, LLGR capability is advertised
                /// and routes enter a long-lived stale phase instead of being purged when
                /// the GR timer expires. Max: `16_777_215` (24-bit, ≈ 194 days).
                #[schemars(range(max = 16_777_215))]
            }
            peer_group {
                /// LLGR stale time (RFC 9494, seconds). See the neighbor-level
                /// `llgr_stale_time`.
                #[schemars(range(max = 16_777_215))]
            }
        }
        local_address: Option<String> {
            neighbor {
                /// Optional local source and inbound destination IP address for
                /// this neighbor. Overrides any `local_address` inherited from
                /// `peer_group`. Must be a usable unicast IPv4 or IPv6 address
                /// matching the neighbor's address family (not unspecified,
                /// multicast, broadcast, IPv4-mapped IPv6, or IPv6 link-local).
                /// Outgoing connections bind this address without `IP_FREEBIND`;
                /// incoming connections from this neighbor are accepted only
                /// when they arrive on this address. Not supported for IPv6
                /// link-local or unnumbered (interface-only) neighbors.
            }
            peer_group {
                /// Optional local source and inbound destination IP address
                /// inherited by neighbors (and dynamic neighbors) in this group.
                /// See the neighbor-level `local_address`.
            }
        }
        local_asn: Option<u32> {
            neighbor {
                /// Optional per-neighbor local ASN override (eBGP-only).
                /// Overrides any `local_asn` inherited from `peer_group`. Must
                /// be non-zero and differ from `[global].asn` and `remote_asn`.
                /// See `local_asn_mode` for `AS_PATH` handling.
                #[schemars(range(min = 1))]
            }
            peer_group {
                /// Optional local ASN override inherited by eBGP neighbors (and
                /// dynamic neighbors) in this group. See neighbor `local_asn`.
                #[schemars(range(min = 1))]
            }
        }
        local_asn_mode: Option<String> {
            neighbor {
                /// How `local_asn` modifies `AS_PATH` on send and receive:
                /// `"replace"` (default: send `[local_asn]`, store as received),
                /// `"keep-global"` (send `[local_asn, global_asn]`, store as
                /// received), or `"prepend-both"` (send `[local_asn, global_asn]`,
                /// prepend `local_asn` to stored/policy `AS_PATH` while keeping
                /// the wire path for first-AS, loop, RPKI, and ASPA checks).
                /// Only valid together with `local_asn`; route-server clients
                /// allow only `"replace"`.
            }
            peer_group {
                /// Optional `local_asn_mode` (`"replace"`, `"keep-global"`, or
                /// `"prepend-both"`) inherited by neighbors (and dynamic
                /// neighbors) in this group. Only valid together with
                /// `local_asn`; route-server clients allow only `"replace"`.
            }
        }
        allow_own_as: Option<u8> {
            neighbor {
                /// Accept a received route whose `AS_PATH` holds our own AS, up
                /// to this many times (0..=10). Overrides any value inherited
                /// from `peer_group`. Default 0: refuse such a route as a loop.
                #[schemars(range(max = 10))]
            }
            peer_group {
                /// How often our own AS may appear in a received `AS_PATH`,
                /// inherited by neighbors (and dynamic neighbors) in this
                /// group. See neighbor `allow_own_as`.
                #[schemars(range(max = 10))]
            }
        }
        as_override: Option<bool> {
            neighbor {
                /// Put our AS in place of the neighbor's in the `AS_PATH` of
                /// exported routes, so that a site accepts the routes of
                /// another site in the same AS. eBGP only, and not with
                /// `route_server_client`. Overrides any value inherited from
                /// `peer_group`. Default false.
            }
            peer_group {
                /// Put our AS in place of the neighbor's in the `AS_PATH` of
                /// exported routes, inherited by neighbors (and dynamic
                /// neighbors) in this group. See neighbor `as_override`.
            }
        }
        remote_port: Option<u16> {
            neighbor {
                /// TCP port to dial the neighbor on. It does not limit
                /// connections that the neighbor opens, and our own port is
                /// `[global].listen_port`. Overrides any value inherited from
                /// `peer_group`. Default 179.
                #[schemars(range(min = 1))]
            }
            peer_group {
                /// TCP port to dial neighbors in this group on. See neighbor
                /// `remote_port`.
                #[schemars(range(min = 1))]
            }
        }
        passive: Option<bool> {
            neighbor {
                /// Never dial the neighbor and only accept the connection that
                /// it opens. Overrides any value inherited from `peer_group`.
                /// Default false: dial, and accept as well.
            }
            peer_group {
                /// Never dial neighbors in this group and only accept the
                /// connections that they open. See neighbor `passive`.
            }
        }
        connect_retry_time: Option<u16> {
            neighbor {
                /// Seconds to wait before another attempt to connect.
                /// Repeated failures double the wait up to 300 seconds.
                /// Overrides any value inherited from `peer_group`. Default 5.
                #[schemars(range(min = 1, max = 300))]
            }
            peer_group {
                /// Seconds to wait before another attempt to connect to
                /// neighbors in this group. See neighbor `connect_retry_time`.
                #[schemars(range(min = 1, max = 300))]
            }
        }
        local_ipv6_nexthop: Option<String> {
            neighbor {
                /// Explicit IPv6 next-hop for eBGP advertisements when the TCP session
                /// is IPv4. If not set, the local IPv6 socket address is used (if
                /// available); otherwise IPv6 routes are suppressed for this peer.
            }
            peer_group {
                /// Explicit IPv6 next-hop. See the neighbor-level `local_ipv6_nexthop`.
            }
        }
        route_reflector_client: Option<bool> {
            neighbor {
                /// Mark this neighbor as a route reflector client (RFC 4456).
                /// Only valid for iBGP neighbors (`remote_asn` == `global.asn`).
            }
            peer_group {
                /// Mark neighbors in this group as route reflector clients (RFC 4456).
            }
        }
        orr_vantage: Option<String> {
            neighbor {
                /// Optimal Route Reflection vantage point (RFC 9107): either an IP
                /// address identifying this client's IGP location as a BGP-LS topology
                /// node (a link interface/neighbor address, or an address covered by a
                /// Prefix NLRI), or the literal `"peer_address"` to use this peer's own
                /// peering address — which gives every peer accepted from a
                /// `[[dynamic_neighbors]]` range its own vantage. Requires
                /// `route_reflector_client = true` (iBGP).
            }
            peer_group {
                /// Optimal Route Reflection vantage point (RFC 9107) inherited by
                /// neighbors in this group. See the neighbor-level `orr_vantage`;
                /// `"peer_address"` is the value that makes a dynamic range give each
                /// accepted peer its own vantage.
            }
        }
        route_server_client: Option<bool> {
            neighbor {
                /// Mark this eBGP neighbor as a transparent route-server client.
                ///
                /// When enabled, outbound unicast advertisements preserve the original
                /// next hop and suppress automatic local-AS prepend. Explicit export
                /// policy next-hop rewrites still apply.
            }
            peer_group {
                /// Mark neighbors in this group as transparent route-server clients.
                /// See the neighbor-level `route_server_client`.
            }
        }
        send_non_transitive_extended_communities: Option<bool> {
            neighbor {
                /// Permit non-transitive Extended Communities to cross this plain
                /// eBGP boundary. Default: `false`. iBGP and transparent
                /// `route_server_client` sessions always preserve them.
            }
            peer_group {
                /// Plain-eBGP non-transitive Extended Community export opt-in
                /// inherited by neighbors in this group. See the neighbor-level
                /// `send_non_transitive_extended_communities`.
            }
        }
        per_client_best: Option<bool> {
            neighbor {
                /// RFC 7947 §2.3.2 per-client best-path for this route-server
                /// client. Advertise the highest-ranked candidate allowed by
                /// export policy and the local role’s OTC egress rule.
                /// Requires `route_server_client = true`. Families with
                /// negotiated Add-Path send use Add-Path.
            }
            peer_group {
                /// RFC 7947 §2.3.2 per-client best-path inherited by neighbors in
                /// this group. See the neighbor-level `per_client_best`.
            }
        }
        next_hop_ownership: Option<NextHopOwnershipConfig> {
            neighbor {
                /// Pre-policy `NEXT_HOP` ownership enforcement for this route-server
                /// client (ADR-0107, RFC 7948 §4.8). `"strict_peer"` accepts a
                /// unicast announcement only when its decoded wire next hop is the
                /// advertising session's own address, and drops a link-local
                /// companion of a global next hop; non-conforming announcements are
                /// rejected before import policy runs, fail-closed and
                /// treat-as-withdraw for previously accepted identities. Requires `route_server_client = true`.
                /// Unset = no ownership enforcement (RFC 7947 transparency only).
            }
            peer_group {
                /// ADR-0107 `NEXT_HOP` ownership enforcement inherited by neighbors in
                /// this group. See the neighbor-level `next_hop_ownership`.
            }
        }
        interpret_rfc1997: Option<bool> {
            neighbor {
                /// Honor RFC 1997 `NO_EXPORT`/`NO_EXPORT_SUBCONFED` at egress: routes
                /// received with either community are not advertised to this neighbor
                /// when it is eBGP. Default: `true` unless `route_server_client` is
                /// set (route servers pass communities through transparently and let
                /// clients enforce them). Set explicitly to override either default.
                /// `false` on a route-server client also passes on a `NO_ADVERTISE`
                /// that another client sent; every other neighbor never receives a
                /// route with `NO_ADVERTISE`.
            }
            peer_group {
                /// RFC 1997 `NO_EXPORT` egress enforcement inherited by neighbors in
                /// this group. See the neighbor-level `interpret_rfc1997`.
            }
        }
        accept_origin_validation_state: Option<bool> {
            neighbor {
                /// Accept RFC 8097 origin-validation-state extended communities
                /// (`0x43/0x00`) from an external BGP peer. Default: `false`; on
                /// ordinary eBGP sessions every `OV_VALID`, `OV_NOT_FOUND` and
                /// `OV_INVALID` extended community is removed before import policy.
                /// Route-server clients always preserve them (RFC 7947 §2.2.4).
            }
            peer_group {
                /// RFC 8097 origin-validation-state acceptance inherited by neighbors
                /// in this group. See the neighbor-level
                /// `accept_origin_validation_state`.
            }
        }
        retain_pre_policy: Option<bool> {
            neighbor {
                /// Keep the IPv4 and IPv6 unicast routes this neighbor sends as
                /// import policy receives them, accepted or rejected. Import policy
                /// changes then run over the kept routes instead of asking the
                /// neighbor for a route refresh, `rbgp rib received PEER
                /// --pre-policy` lists them, and an import policy can be compared
                /// before it is applied. Costs about 208 bytes per route besides
                /// its attributes. Reload does not reset the session. Default:
                /// `false`.
            }
            peer_group {
                /// Pre-policy route retention inherited by neighbors in this group.
                /// See the neighbor-level `retain_pre_policy`.
            }
        }
        rs_control_communities: Option<bool> {
            neighbor {
                /// Obey RFC 7947 §2.3.2 route-server control communities on routes
                /// sent to this neighbor, where `PEER` is this neighbor's ASN:
                /// announce suppression (`0:PEER`, `RS:0:PEER`), announce-only
                /// (`RS:PEER` / `RS:1:PEER` overriding `0:RS` / `RS:0:0`), and
                /// prepend (`RS:101|102|103:PEER`, RFC 8195 large-community forms).
                /// Matched control communities are scrubbed from this session's outbound
                /// announcements. Default: `true` when `route_server_client` is set,
                /// `false` otherwise. Enabled sessions stay in shared update-groups:
                /// only routes actually carrying a control-form community pay
                /// per-target divergence at emit; untagged routes (the overwhelming
                /// majority) share staging and encoding fleet-wide.
            }
            peer_group {
                /// RFC 7947 route-server control-community interpretation inherited
                /// by neighbors in this group. See the neighbor-level
                /// `rs_control_communities`.
            }
        }
        role: Option<BgpRoleConfig> {
            neighbor {
                /// Local BGP Role for RFC 9234 route-leak prevention. eBGP only.
            }
            peer_group {
                /// Local BGP Role (RFC 9234) inherited by neighbors in this group.
            }
        }
        strict_role: Option<bool> {
            neighbor {
                /// Require the peer to advertise a compatible BGP Role capability.
            }
            peer_group {
                /// Require a compatible BGP Role capability from peers in this group.
            }
        }
        prefix_orf_receive: Option<bool> {
            neighbor {
                /// Advertise willingness to receive Address-Prefix ORF entries from this
                /// peer (RFC 5291/5292) and apply them to its outbound advertisements.
            }
            peer_group {
                /// Advertise willingness to receive Address-Prefix ORF entries (RFC
                /// 5291/5292) from peers in this group.
            }
        }
        disable_ipv4_unicast: Option<bool> {
            neighbor {
                /// Never treat IPv4 unicast as available on this session (true
                /// IPv6-only peering). When `true`, IPv4 unicast is excluded from our
                /// advertised `MultiProtocol` capability and the RFC 4760 §8
                /// implicit-IPv4 fallback is suppressed; a session whose family
                /// intersection ends up empty is rejected with OPEN error /
                /// Unsupported Capability. Default: `false` (RFC-default implicit
                /// IPv4). Rejected at config load when the neighbor's effective
                /// `families` resolve to IPv4 unicast only.
            }
            peer_group {
                /// Never treat IPv4 unicast as available for peers in this group
                /// (true IPv6-only peering). See the neighbor-level
                /// `disable_ipv4_unicast` for semantics.
            }
        }
        link_local_next_hop: Option<bool> {
            neighbor {
                /// Advertise the experimental Link-Local Next Hop capability (code 77,
                /// draft-ietf-idr-linklocal-capability-06). When both speakers advertise
                /// it, IPv4/IPv6 unicast may carry a 16-byte link-local-only next hop.
                /// Only valid for interface-bound IPv6 link-local neighbors. Default:
                /// `false`.
            }
            peer_group {
                /// Link-Local Next Hop capability opt-in inherited by neighbors in this
                /// group. Every inheriting neighbor must be an interface-bound IPv6
                /// link-local peer. See the neighbor-level `link_local_next_hop`.
            }
        }
        remove_private_as: Option<String> {
            neighbor {
                /// Remove private ASNs from `AS_PATH` before eBGP advertisement.
                ///
                /// - `"remove"` — only if the entire path consists of private ASNs
                /// - `"all"` — unconditionally remove all private ASNs
                /// - `"replace"` — replace each private ASN with the local ASN
                ///
                /// Only valid for eBGP neighbors.
                #[schemars(extend("enum" = ["remove", "all", "replace", null]))]
            }
            peer_group {
                /// Remove private ASNs before eBGP advertisement (`"remove"`,
                /// `"all"`, or `"replace"`). See the neighbor-level `remove_private_as`.
                #[schemars(extend("enum" = ["remove", "all", "replace", null]))]
            }
        }
        discard_path_attributes: Option<BTreeSet<u8>> {
            neighbor {
                /// Path-attribute type codes to discard from accepted inbound routes
                /// after route-safety validation and before import policy. Route-server
                /// clients only; an explicit empty list clears an inherited group list.
                #[schemars(with = "Option<Vec<DiscardPathAttributeCode>>")]
            }
            peer_group {
                /// Inbound path-attribute type codes discarded by route-server clients.
                /// See the neighbor-level `discard_path_attributes`.
                #[schemars(with = "Option<Vec<DiscardPathAttributeCode>>")]
            }
        }
        add_path: Option<AddPathConfig> {
            neighbor {
                /// Add-Path (RFC 7911) configuration for this neighbor.
            }
            peer_group {
                /// Add-Path (RFC 7911) configuration inherited by neighbors in this
                /// group.
            }
        }
        log_level: Option<String> {
            neighbor {
                /// Override log level for this peer: `"error"`, `"warn"`, `"info"`,
                /// `"debug"`, or `"trace"`.
                #[schemars(extend("enum" = ["error", "warn", "info", "debug", "trace", null]))]
            }
            peer_group {
                /// Override log level for peers in this group.
                #[schemars(extend("enum" = ["error", "warn", "info", "debug", "trace", null]))]
            }
        }
        import_policy: Vec<PolicyStatementConfig> {
            neighbor {
                /// Inline import policy statements for this neighbor.
                #[serde(default)]
            }
            peer_group {
                /// Inline import policy statements for peers in this group.
                #[serde(default)]
            }
        }
        export_policy: Vec<PolicyStatementConfig> {
            neighbor {
                /// Inline export policy statements for this neighbor.
                #[serde(default)]
            }
            peer_group {
                /// Inline export policy statements for peers in this group.
                #[serde(default)]
            }
        }
        import_policy_chain: Vec<String> {
            neighbor {
                /// Named policy chain for import (mutually exclusive with `import_policy`).
                #[serde(default)]
            }
            peer_group {
                /// Named policy chain for import (mutually exclusive with `import_policy`).
                #[serde(default)]
            }
        }
        export_policy_chain: Vec<String> {
            neighbor {
                /// Named policy chain for export (mutually exclusive with `export_policy`).
                #[serde(default)]
            }
            peer_group {
                /// Named policy chain for export (mutually exclusive with `export_policy`).
                #[serde(default)]
            }
        }
        route_flap_dampening: Option<bool> {
            neighbor {
                /// Alpha route flap dampening enablement override. Runtime hooks
                /// are not implemented; effective enablement is rejected.
                #[serde(default, skip_serializing_if = "Option::is_none")]
            }
            peer_group {
                /// Alpha dampening override inherited by eBGP neighbors. File-only;
                /// effective enablement is rejected until runtime hooks exist.
                #[serde(default, skip_serializing_if = "Option::is_none")]
            }
        }
        conditional_advertisements: Vec<String> {
            neighbor {
                /// Names of `[policy.conditional_advertisements]` definitions
                /// attached to this neighbor (ADR-0137). A non-empty list
                /// replaces the peer group's list; an empty one inherits it.
                /// Static neighbors only; dynamic neighbors do not carry
                /// attachments.
                #[serde(default, skip_serializing_if = "Vec::is_empty")]
                #[schemars(extend("default" = []))]
            }
            peer_group {
                /// Conditional advertisements inherited by static neighbors in
                /// this group that set none of their own (ADR-0137). Dynamic
                /// neighbors using the group do not inherit them.
                #[serde(default, skip_serializing_if = "Vec::is_empty")]
                #[schemars(extend("default" = []))]
            }
        }
    }
}

// Manual Debug: never render `md5_password` (mirrors `TcpAoConfig`; the
// `tcp_ao` field redacts through `TcpAoConfig`'s own Debug).
impl fmt::Debug for Neighbor {
    #[expect(
        clippy::too_many_lines,
        reason = "one field call per configuration key; the manual impl exists only to redact md5_password"
    )]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Neighbor")
            .field("address", &self.address)
            .field("interface", &self.interface)
            .field("vrf", &self.vrf)
            .field("remote_asn", &self.remote_asn)
            .field("description", &self.description)
            .field("peer_group", &self.peer_group)
            .field("admin_down", &self.admin_down)
            .field("admin_down_reason", &self.admin_down_reason)
            .field("hold_time", &self.hold_time)
            .field("min_hold_time", &self.min_hold_time)
            .field("send_hold_time", &self.send_hold_time)
            .field("slow_peer_threshold_pct", &self.slow_peer_threshold_pct)
            .field("slow_peer_duration", &self.slow_peer_duration)
            .field("slow_peer_isolation", &self.slow_peer_isolation)
            .field("fast_external_failover", &self.fast_external_failover)
            .field("max_prefixes", &self.max_prefixes)
            .field("max_prefixes_ipv4_unicast", &self.max_prefixes_ipv4_unicast)
            .field("max_prefixes_ipv6_unicast", &self.max_prefixes_ipv6_unicast)
            .field(
                "max_prefixes_received_ipv4_unicast",
                &self.max_prefixes_received_ipv4_unicast,
            )
            .field(
                "max_prefixes_received_ipv6_unicast",
                &self.max_prefixes_received_ipv6_unicast,
            )
            .field(
                "max_prefixes_l3vpn_ipv4_unicast",
                &self.max_prefixes_l3vpn_ipv4_unicast,
            )
            .field(
                "max_prefixes_l3vpn_ipv6_unicast",
                &self.max_prefixes_l3vpn_ipv6_unicast,
            )
            .field(
                "max_prefixes_ipv4_labeled_unicast",
                &self.max_prefixes_ipv4_labeled_unicast,
            )
            .field(
                "max_prefixes_ipv6_labeled_unicast",
                &self.max_prefixes_ipv6_labeled_unicast,
            )
            .field("max_prefixes_l2vpn_evpn", &self.max_prefixes_l2vpn_evpn)
            .field(
                "max_prefixes_ipv4_flowspec",
                &self.max_prefixes_ipv4_flowspec,
            )
            .field(
                "max_prefixes_ipv6_flowspec",
                &self.max_prefixes_ipv6_flowspec,
            )
            .field("max_prefixes_rtc", &self.max_prefixes_rtc)
            .field("max_prefixes_linkstate", &self.max_prefixes_linkstate)
            .field(
                "max_prefixes_linkstate_vpn",
                &self.max_prefixes_linkstate_vpn,
            )
            .field("max_prefix_action", &self.max_prefix_action)
            .field(
                "max_prefix_warning_percent",
                &self.max_prefix_warning_percent,
            )
            .field(
                "max_prefixes_out_ipv4_unicast",
                &self.max_prefixes_out_ipv4_unicast,
            )
            .field(
                "max_prefixes_out_ipv6_unicast",
                &self.max_prefixes_out_ipv6_unicast,
            )
            .field(
                "max_prefix_restart_seconds",
                &self.max_prefix_restart_seconds,
            )
            .field(
                "md5_password",
                &self.md5_password.as_ref().map(|_| "<redacted>"),
            )
            .field("tcp_mss", &self.tcp_mss)
            .field("tcp_ao", &self.tcp_ao)
            .field("bfd", &self.bfd)
            .field("ttl_security", &self.ttl_security)
            .field("ttl_security_hops", &self.ttl_security_hops)
            .field("families", &self.families)
            .field("required_families", &self.required_families)
            .field("graceful_restart", &self.graceful_restart)
            .field("gr_restart_time", &self.gr_restart_time)
            .field("gr_peer_restart_time_max", &self.gr_peer_restart_time_max)
            .field("gr_stale_routes_time", &self.gr_stale_routes_time)
            .field("gr_eor_grace_time", &self.gr_eor_grace_time)
            .field("llgr_stale_time", &self.llgr_stale_time)
            .field("local_address", &self.local_address)
            .field("local_asn", &self.local_asn)
            .field("local_asn_mode", &self.local_asn_mode)
            .field("allow_own_as", &self.allow_own_as)
            .field("as_override", &self.as_override)
            .field("remote_port", &self.remote_port)
            .field("passive", &self.passive)
            .field("connect_retry_time", &self.connect_retry_time)
            .field("local_ipv6_nexthop", &self.local_ipv6_nexthop)
            .field("route_reflector_client", &self.route_reflector_client)
            .field("orr_vantage", &self.orr_vantage)
            .field("route_server_client", &self.route_server_client)
            .field(
                "send_non_transitive_extended_communities",
                &self.send_non_transitive_extended_communities,
            )
            .field("per_client_best", &self.per_client_best)
            .field("next_hop_ownership", &self.next_hop_ownership)
            .field("interpret_rfc1997", &self.interpret_rfc1997)
            .field(
                "accept_origin_validation_state",
                &self.accept_origin_validation_state,
            )
            .field("retain_pre_policy", &self.retain_pre_policy)
            .field("rs_control_communities", &self.rs_control_communities)
            .field("role", &self.role)
            .field("strict_role", &self.strict_role)
            .field("prefix_orf_receive", &self.prefix_orf_receive)
            .field("disable_ipv4_unicast", &self.disable_ipv4_unicast)
            .field("link_local_next_hop", &self.link_local_next_hop)
            .field("remove_private_as", &self.remove_private_as)
            .field("discard_path_attributes", &self.discard_path_attributes)
            .field("add_path", &self.add_path)
            .field("log_level", &self.log_level)
            .field("import_policy", &self.import_policy)
            .field("export_policy", &self.export_policy)
            .field("import_policy_chain", &self.import_policy_chain)
            .field("route_flap_dampening", &self.route_flap_dampening)
            .field("export_policy_chain", &self.export_policy_chain)
            .field(
                "conditional_advertisements",
                &self.conditional_advertisements,
            )
            .finish()
    }
}

#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields, expecting = "a TCP-AO key table")]
pub struct TcpAoConfig {
    /// TCP-AO Master Key Tuple secret. 1..=80 bytes.
    pub key: String,
    /// Sender `KeyID` (`sndid` in Linux's TCP-AO UAPI).
    pub send_id: u8,
    /// Receiver `KeyID` (`rcvid` in Linux's TCP-AO UAPI).
    pub recv_id: u8,
    /// Linux TCP-AO MAC/KDF algorithm name, e.g. `"hmac(sha256)"`.
    #[schemars(extend("enum" = ["hmac(sha1)", "hmac(sha256)", "cmac(aes128)"]))]
    pub algorithm: String,
    /// Mark this key as the preferred current send key for socket installation.
    /// For BGP neighbors, SIGHUP may select an installed successor without
    /// changing Linux Current. Add and select in separate generations.
    /// RTR cache key changes require a restart.
    #[serde(default)]
    pub preferred: bool,
    /// Mark this key as deprecated for local startup selection and health
    /// metadata. Deprecated keys are still installed and may remain usable
    /// when peer-selected, but rustbgpd never selects one as its startup
    /// fallback. For BGP neighbors, SIGHUP can deprecate a key only after
    /// all affected sessions show peer use of the successor in this generation.
    /// RTR cache key changes require a restart.
    #[serde(default)]
    pub deprecated: bool,
}

impl fmt::Debug for TcpAoConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpAoConfig")
            .field("key", &"<redacted>")
            .field("send_id", &self.send_id)
            .field("recv_id", &self.recv_id)
            .field("algorithm", &self.algorithm)
            .field("preferred", &self.preferred)
            .field("deprecated", &self.deprecated)
            .finish()
    }
}

/// Ordered TCP-AO keyring. A singleton retains the legacy table wire shape;
/// two or more entries use an ordered array of tables. Live reload supports
/// appending a nonpreferred successor and, in a later immutable generation,
/// selecting that installed successor with observation-gated deprecation.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TcpAoKeyringConfig(pub Vec<TcpAoConfig>);

impl TcpAoKeyringConfig {
    pub fn iter(&self) -> std::slice::Iter<'_, TcpAoConfig> {
        self.0.iter()
    }

    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

impl<'a> IntoIterator for &'a TcpAoKeyringConfig {
    type Item = &'a TcpAoConfig;
    type IntoIter = std::slice::Iter<'a, TcpAoConfig>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl fmt::Debug for TcpAoKeyringConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TcpAoKeyringConfig").field(&self.0).finish()
    }
}

impl From<TcpAoConfig> for TcpAoKeyringConfig {
    fn from(key: TcpAoConfig) -> Self {
        Self(vec![key])
    }
}

#[derive(JsonSchema)]
#[serde(untagged)]
#[expect(
    dead_code,
    reason = "schema-only mirror of the single-table and ordered-array TCP-AO keyring shapes"
)]
enum TcpAoKeyringWire {
    Singleton(TcpAoConfig),
    Ordered(#[schemars(length(min = 1, max = 256))] Vec<TcpAoConfig>),
}

impl JsonSchema for TcpAoKeyringConfig {
    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("TcpAoKeyringConfig")
    }

    fn json_schema(generator: &mut SchemaGenerator) -> Schema {
        TcpAoKeyringWire::json_schema(generator)
    }
}

impl<'de> Deserialize<'de> for TcpAoKeyringConfig {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct KeyringVisitor;

        impl<'de> serde::de::Visitor<'de> for KeyringVisitor {
            type Value = TcpAoKeyringConfig;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(
                    "a TCP-AO key table with key, send_id, recv_id, and algorithm, \
                     or an array of such tables",
                )
            }

            fn visit_map<A>(self, map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let key =
                    TcpAoConfig::deserialize(serde::de::value::MapAccessDeserializer::new(map))?;
                Ok(TcpAoKeyringConfig(vec![key]))
            }

            fn visit_seq<A>(self, seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let keys = Vec::<TcpAoConfig>::deserialize(
                    serde::de::value::SeqAccessDeserializer::new(seq),
                )?;
                Ok(TcpAoKeyringConfig(keys))
            }
        }

        deserializer.deserialize_any(KeyringVisitor)
    }
}

impl Serialize for TcpAoKeyringConfig {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self.0.as_slice() {
            [key] => key.serialize(serializer),
            keys => keys.serialize(serializer),
        }
    }
}

// Manual Debug: never render `md5_password` (mirrors `TcpAoConfig`).
impl fmt::Debug for PeerGroupConfig {
    #[expect(
        clippy::too_many_lines,
        reason = "one field call per configuration key; the manual impl exists only to redact md5_password"
    )]
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerGroupConfig")
            .field("admin_down", &self.admin_down)
            .field("admin_down_reason", &self.admin_down_reason)
            .field("hold_time", &self.hold_time)
            .field("min_hold_time", &self.min_hold_time)
            .field("send_hold_time", &self.send_hold_time)
            .field("slow_peer_threshold_pct", &self.slow_peer_threshold_pct)
            .field("slow_peer_duration", &self.slow_peer_duration)
            .field("slow_peer_isolation", &self.slow_peer_isolation)
            .field("fast_external_failover", &self.fast_external_failover)
            .field("max_prefixes", &self.max_prefixes)
            .field("max_prefixes_ipv4_unicast", &self.max_prefixes_ipv4_unicast)
            .field("max_prefixes_ipv6_unicast", &self.max_prefixes_ipv6_unicast)
            .field(
                "max_prefixes_received_ipv4_unicast",
                &self.max_prefixes_received_ipv4_unicast,
            )
            .field(
                "max_prefixes_received_ipv6_unicast",
                &self.max_prefixes_received_ipv6_unicast,
            )
            .field(
                "max_prefixes_l3vpn_ipv4_unicast",
                &self.max_prefixes_l3vpn_ipv4_unicast,
            )
            .field(
                "max_prefixes_l3vpn_ipv6_unicast",
                &self.max_prefixes_l3vpn_ipv6_unicast,
            )
            .field(
                "max_prefixes_ipv4_labeled_unicast",
                &self.max_prefixes_ipv4_labeled_unicast,
            )
            .field(
                "max_prefixes_ipv6_labeled_unicast",
                &self.max_prefixes_ipv6_labeled_unicast,
            )
            .field("max_prefixes_l2vpn_evpn", &self.max_prefixes_l2vpn_evpn)
            .field(
                "max_prefixes_ipv4_flowspec",
                &self.max_prefixes_ipv4_flowspec,
            )
            .field(
                "max_prefixes_ipv6_flowspec",
                &self.max_prefixes_ipv6_flowspec,
            )
            .field("max_prefixes_rtc", &self.max_prefixes_rtc)
            .field("max_prefixes_linkstate", &self.max_prefixes_linkstate)
            .field(
                "max_prefixes_linkstate_vpn",
                &self.max_prefixes_linkstate_vpn,
            )
            .field("max_prefix_action", &self.max_prefix_action)
            .field(
                "max_prefix_warning_percent",
                &self.max_prefix_warning_percent,
            )
            .field(
                "max_prefixes_out_ipv4_unicast",
                &self.max_prefixes_out_ipv4_unicast,
            )
            .field(
                "max_prefixes_out_ipv6_unicast",
                &self.max_prefixes_out_ipv6_unicast,
            )
            .field(
                "max_prefix_restart_seconds",
                &self.max_prefix_restart_seconds,
            )
            .field(
                "md5_password",
                &self.md5_password.as_ref().map(|_| "<redacted>"),
            )
            .field("tcp_mss", &self.tcp_mss)
            .field("ttl_security", &self.ttl_security)
            .field("ttl_security_hops", &self.ttl_security_hops)
            .field("bfd", &self.bfd)
            .field("families", &self.families)
            .field("required_families", &self.required_families)
            .field("graceful_restart", &self.graceful_restart)
            .field("gr_restart_time", &self.gr_restart_time)
            .field("gr_peer_restart_time_max", &self.gr_peer_restart_time_max)
            .field("gr_stale_routes_time", &self.gr_stale_routes_time)
            .field("gr_eor_grace_time", &self.gr_eor_grace_time)
            .field("llgr_stale_time", &self.llgr_stale_time)
            .field("local_address", &self.local_address)
            .field("local_asn", &self.local_asn)
            .field("local_asn_mode", &self.local_asn_mode)
            .field("allow_own_as", &self.allow_own_as)
            .field("as_override", &self.as_override)
            .field("remote_port", &self.remote_port)
            .field("passive", &self.passive)
            .field("connect_retry_time", &self.connect_retry_time)
            .field("local_ipv6_nexthop", &self.local_ipv6_nexthop)
            .field("route_reflector_client", &self.route_reflector_client)
            .field("orr_vantage", &self.orr_vantage)
            .field("route_server_client", &self.route_server_client)
            .field(
                "send_non_transitive_extended_communities",
                &self.send_non_transitive_extended_communities,
            )
            .field("per_client_best", &self.per_client_best)
            .field("next_hop_ownership", &self.next_hop_ownership)
            .field("interpret_rfc1997", &self.interpret_rfc1997)
            .field(
                "accept_origin_validation_state",
                &self.accept_origin_validation_state,
            )
            .field("retain_pre_policy", &self.retain_pre_policy)
            .field("rs_control_communities", &self.rs_control_communities)
            .field("role", &self.role)
            .field("strict_role", &self.strict_role)
            .field("prefix_orf_receive", &self.prefix_orf_receive)
            .field("disable_ipv4_unicast", &self.disable_ipv4_unicast)
            .field("link_local_next_hop", &self.link_local_next_hop)
            .field("remove_private_as", &self.remove_private_as)
            .field("discard_path_attributes", &self.discard_path_attributes)
            .field("add_path", &self.add_path)
            .field("log_level", &self.log_level)
            .field("import_policy", &self.import_policy)
            .field("export_policy", &self.export_policy)
            .field("import_policy_chain", &self.import_policy_chain)
            .field("route_flap_dampening", &self.route_flap_dampening)
            .field("export_policy_chain", &self.export_policy_chain)
            .field(
                "conditional_advertisements",
                &self.conditional_advertisements,
            )
            .finish()
    }
}

/// ADR-0107 route-server `NEXT_HOP` ownership enforcement modes
/// (RFC 7948 §4.8).
///
/// Only the strict pilot ships today. The broader `same_as` and
/// `explicit_authorized` relationships RFC 7948 permits are deferred
/// until a generation-consistent authoritative fleet inventory exists
/// (ADR-0107 §1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum NextHopOwnershipConfig {
    /// Accept a unicast announcement only when its wire next hop is the
    /// advertising session's own address.
    StrictPeer,
}

/// Effective RFC 9107 ORR vantage selector, parsed from the `orr_vantage`
/// config string. The config surface is a `String` (the `remove_private_as`
/// pattern) so the unresolved value survives the `PeerGroupConfig` ⇄
/// `PeerGroupDefinition` round-trip without adding a serde dependency to
/// `crates/api`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum OrrVantage {
    /// `"peer_address"`: resolve per peer to that peer's own peering
    /// address. Every peer accepted from a dynamic range therefore gets a
    /// distinct vantage.
    PeerAddress,
    /// A literal IGP location address shared by every neighbor that names it.
    Address(IpAddr),
}

/// Parse an `orr_vantage` config value. `Err` carries a reason fragment;
/// callers prepend the offending subject.
pub(crate) fn parse_orr_vantage(raw: &str) -> Result<OrrVantage, String> {
    match raw {
        "peer_address" | "peer-address" => Ok(OrrVantage::PeerAddress),
        other => other
            .parse::<IpAddr>()
            .map(OrrVantage::Address)
            .map_err(|e| {
                format!(
                    "invalid orr_vantage {other:?}: {e}; expected an IP address \
                     or \"peer_address\""
                )
            }),
    }
}

/// Validate a resolved RFC 9107 ORR vantage address.
///
/// Both literal addresses and the per-peer selector pass through this helper
/// so they cannot diverge on degenerate topology locations.
pub(crate) fn validate_orr_vantage_address(
    vantage: IpAddr,
    local_router_id: &str,
    subject: &str,
) -> Result<(), String> {
    if local_router_id.parse::<IpAddr>().ok() == Some(vantage) {
        return Err(format!(
            "orr_vantage {vantage} on neighbor {subject} must not equal the \
             reflector's local router_id {local_router_id}"
        ));
    }
    if vantage.is_unspecified() || vantage.is_loopback() {
        return Err(format!(
            "orr_vantage {vantage} on neighbor {subject} must be a real topology \
             address, not an unspecified or loopback address"
        ));
    }
    Ok(())
}

/// RFC 9234 BGP Role. The `snake_case` names are canonical (the daemon writes
/// them back); `rs` and `rs-client` are accepted short aliases of
/// `route_server` and `route_server_client`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
#[schemars(transform = add_short_role_aliases)]
pub enum BgpRoleConfig {
    Provider,
    #[serde(alias = "rs")]
    RouteServer,
    #[serde(alias = "rs-client")]
    RouteServerClient,
    Customer,
    Peer,
}

/// Publish the serde role aliases in the schema enum. schemars omits serde
/// aliases, so schema validation would otherwise reject spellings the daemon
/// accepts.
fn add_short_role_aliases(schema: &mut Schema) {
    schema
        .get_mut("enum")
        .and_then(serde_json::Value::as_array_mut)
        .expect("BgpRoleConfig schema is a string enum")
        .extend(["rs", "rs-client"].map(serde_json::Value::from));
}

impl BgpRoleConfig {
    pub(crate) const fn to_wire(self) -> BgpRole {
        match self {
            Self::Provider => BgpRole::Provider,
            Self::RouteServer => BgpRole::RouteServer,
            Self::RouteServerClient => BgpRole::RouteServerClient,
            Self::Customer => BgpRole::Customer,
            Self::Peer => BgpRole::Peer,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AddPathConfig {
    /// Accept multiple paths per prefix from this peer (RFC 7911).
    #[serde(default)]
    pub receive: bool,
    /// Advertise multiple paths per prefix to this peer (RFC 7911).
    #[serde(default)]
    pub send: bool,
    /// Maximum number of paths to advertise per prefix (0 or absent = unlimited).
    pub send_max: Option<u32>,
    /// Experimental Paths-Limit preference per received Add-Path family,
    /// also enforced locally per prefix for unicast, VPN and labeled unicast.
    /// Zero or absent disables Paths-Limit advertisement and applies the
    /// default local cap of 1024 paths per prefix, withholding the excess.
    pub receive_max: Option<u16>,
}

/// Per-neighbor / per-peer-group BFD attachment (RFC 5880/5881/5883, ADR-0067).
///
/// The presence of this block enables asynchronous BFD for the neighbor —
/// single-hop (RFC 5881) by default, multihop (RFC 5883) with `multihop = true`;
/// it references a `[[bfd_profiles]]` entry for the timers. A
/// `[[dynamic_neighbors]]` range takes the same block, single-hop and
/// non-strict only. Attachments apply on SIGHUP. Changing a profile in use requires a restart.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BfdConfig {
    /// Name of the `[[bfd_profiles]]` entry providing the timers.
    pub profile: String,
    /// Whether BFD is enabled. Defaults to `true`; the field exists so a
    /// neighbor can override an inherited peer-group `bfd` block to *disable*
    /// BFD (`bfd = { profile = "...", enabled = false }`). A disabled block runs
    /// no session. Enable and disable edits apply on SIGHUP, including the first
    /// attachment to a profile defined at startup.
    #[serde(default = "default_bfd_enabled")]
    pub enabled: bool,
    /// RFC 5882 strict mode: when true, new BGP connections and unfinished
    /// handshakes are held until the BFD session is Up or the peer reports
    /// `AdminDown`. Default false — BGP may establish first, and a later BFD-down
    /// tears it down faster than the hold timer. Enabling strict mode on reload
    /// can stop BGP until BFD is Up or the peer reports `AdminDown`.
    #[serde(default)]
    pub strict: bool,
    /// RFC 5883 multihop mode. The session runs over UDP/4784 instead of
    /// UDP/3784 and received control packets are not required to carry
    /// TTL / Hop Limit 255 (the peer is not adjacent). Requires a global peer
    /// address: an IPv6 link-local neighbor is rejected at config time.
    /// Default false (single-hop).
    #[serde(default)]
    pub multihop: bool,
}

fn default_bfd_enabled() -> bool {
    true
}

/// A named BFD timing profile referenced by `[neighbors.bfd]` /
/// `[peer_groups.<name>.bfd]`. Intervals are in **milliseconds**.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct BfdProfileConfig {
    /// Unique profile name (referenced by `bfd.profile`).
    pub name: String,
    /// Desired minimum transmit interval (ms). Default 300; validated ≥ 100.
    #[serde(default = "default_bfd_interval_ms")]
    #[schemars(range(min = 100, max = 4_294_967))]
    pub min_tx_interval: u32,
    /// Required minimum receive interval (ms). Default 300; validated ≥ 100.
    #[serde(default = "default_bfd_interval_ms")]
    #[schemars(range(min = 100, max = 4_294_967))]
    pub min_rx_interval: u32,
    /// Detection multiplier — detection time is `multiplier × negotiated
    /// interval`. Default 3; validated ≥ 2.
    #[serde(default = "default_bfd_multiplier")]
    #[schemars(range(min = 2, max = 255))]
    pub multiplier: u32,
}

fn default_bfd_interval_ms() -> u32 {
    300
}

fn default_bfd_multiplier() -> u32 {
    3
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    /// Named policy definitions, reusable across neighbors and directions.
    #[serde(default, serialize_with = "serialize_sorted_hash_map")]
    pub definitions: HashMap<String, NamedPolicyConfig>,
    /// Named neighbor-set definitions for policy matching.
    #[serde(default, serialize_with = "serialize_sorted_hash_map")]
    pub neighbor_sets: HashMap<String, NeighborSetConfig>,
    /// Global import policy chain (references named definitions).
    #[serde(default)]
    pub import_chain: Vec<String>,
    /// Global export policy chain (references named definitions).
    #[serde(default)]
    pub export_chain: Vec<String>,
    /// Named conditional-advertisement definitions (ADR-0137), attached
    /// to static neighbors by name through
    /// `[[neighbors]] conditional_advertisements` or the neighbor's
    /// `[peer_groups.<name>] conditional_advertisements`.
    #[serde(
        default,
        skip_serializing_if = "HashMap::is_empty",
        serialize_with = "serialize_sorted_hash_map"
    )]
    #[schemars(extend("default" = {}))]
    pub conditional_advertisements: HashMap<String, ConditionalAdvertisementConfig>,
    /// Alpha dampening parameter schema. Effective enablement is rejected:
    /// the pure penalty engine is not yet connected to received routes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub route_flap_dampening: Option<RouteFlapDampeningConfig>,
    /// Import-decision explain cache tuning (ADR-0073). **Opt-in** —
    /// omitting this section leaves import explain disabled. Diagnostic
    /// retention only — does not affect which routes are accepted.
    #[serde(default)]
    pub explain: PolicyExplainConfig,
    /// Rejected-route retention tuning for the looking-glass
    /// filtered-route surface. Diagnostic retention only —
    /// does not affect which routes are accepted.
    #[serde(default)]
    pub reject_retention: PolicyRejectRetentionConfig,
    /// `.rpol` policy-language files (ADR-0096) compiled at config
    /// load. Relative paths resolve against the config file's
    /// directory and are rewritten to absolute paths after load (so
    /// runtime config snapshots and transaction candidates stay
    /// loadable regardless of the daemon's working directory).
    /// Compile diagnostics are config load errors. The policies they
    /// define share one namespace with `[policy.definitions]`; chains
    /// reference them by name, parameterized policies by call-form
    /// (`"customer-in(200)"`).
    #[serde(default)]
    pub rpol_files: Vec<String>,
    /// Additional policy roots for `.rpol` `import` resolution.
    /// Imports resolve against the importing file's
    /// directory first, then these directories in order, and the
    /// resolved file must stay inside the main file's directory or one
    /// of these roots. Relative entries resolve against the config
    /// file's directory and are rewritten absolute at load, like
    /// `rpol_files`.
    #[serde(default)]
    pub rpol_roots: Vec<String>,
    /// Total source-byte budget for each `.rpol` compilation unit's
    /// resolved module graph — one `rpol_files` entry plus everything
    /// its `import` graph pulls in. The budget plays two roles: it is
    /// the anti-runaway guard that keeps an unbounded or recursively
    /// generated module graph from being read into memory at load
    /// time, and it must comfortably fit the product's canonical
    /// IRR-scale route-server workload — a realistic 320-member
    /// exchange with log-uniform 1k–40k-entry IRR prefix lists renders
    /// to roughly 65 MB of `.rpol` source, so the 256 MiB default
    /// clears that with headroom for larger exchanges. Accepted range
    /// 1 MiB..=4 GiB; values outside it are config load errors. Read
    /// from the incoming config on every load, so a SIGHUP reload
    /// compiles under the reloaded file's own value.
    #[serde(default = "default_rpol_max_graph_bytes")]
    #[schemars(range(min = 1_048_576u64, max = 4_294_967_296u64))]
    pub rpol_max_graph_bytes: usize,
    /// Run every loaded `.rpol` unit's in-language `test` blocks at
    /// config load and refuse the load when any test fails. Default
    /// off. When set, startup refuses to boot and a SIGHUP reload is
    /// rejected without runtime effect, naming the file, the test and
    /// the expected and actual outcome. Read from the incoming config on
    /// every load, like `rpol_max_graph_bytes`. `rustbgpd --check` runs
    /// the tests whether or not this is set.
    #[serde(default)]
    pub require_passing_tests: bool,
    /// Compiled `.rpol` policy registry (populated at load, not
    /// serialized). `PartialEq` is resolved-content-based across each
    /// unit's whole module graph, so config diffs see an edit to any
    /// imported `.rpol` module as a policy change and an unchanged
    /// reload as a no-op.
    #[serde(skip)]
    pub rpol: rustbgpd_policy::rpol::RpolPolicySet,
    /// External dataset file bindings: `[policy.datasets.<name>]`
    /// maps each collected `dataset` to its snapshot file. Each `rpol_files`
    /// entry and its imports form one unit. If it defines any policy, all
    /// its declarations count, including those in dataset-only imports.
    /// Every collected declaration needs an entry and every entry needs
    /// a declaration — both directions are load errors. Relative paths
    /// resolve against the config file's directory and are rewritten
    /// absolute at load, like `rpol_files`.
    #[serde(default, serialize_with = "serialize_sorted_hash_map")]
    pub datasets: HashMap<String, DatasetFileConfig>,
    /// Live dataset handles (name → shared handle), populated at load,
    /// not serialized. `PartialEq` is handle identity: a SIGHUP reload
    /// reuses the running handles (content swaps happen *inside* them
    /// and are invisible here), so unchanged configs diff as no-ops
    /// while a rebind (new dataset, kind change) diffs as a policy
    /// change.
    #[serde(skip)]
    pub dataset_bindings: rustbgpd_policy::datasets::DatasetBindings,
    /// What the dataset load step observed (populated at load, not
    /// serialized, excluded from equality): which datasets swapped
    /// content vs. the prior bindings, and which failed to refresh
    /// (prior snapshot retained). The reload path turns `swapped` into
    /// the dependency-scoped peer refresh and `failed` into metrics.
    #[serde(skip)]
    pub dataset_events: DatasetLoadEvents,
    /// Domain-separated digest of the external policy sources this load
    /// actually read (`.rpol` module graphs and dataset files, in the
    /// ADR-0121 v2 manifest framing). Populated only by capturing
    /// candidate loads on the config-transaction path; every other load
    /// leaves it empty, which the transaction planner treats as
    /// unverified. Not serialized and excluded from equality like
    /// `dataset_events`: it records what one load observed, not
    /// configuration identity.
    #[serde(skip)]
    pub external_sources_digest: ExternalSourcesDigest,
}

fn default_rpol_max_graph_bytes() -> usize {
    rustbgpd_policy::rpol::DEFAULT_MAX_GRAPH_BYTES
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            definitions: HashMap::new(),
            neighbor_sets: HashMap::new(),
            import_chain: Vec::new(),
            export_chain: Vec::new(),
            conditional_advertisements: HashMap::new(),
            route_flap_dampening: None,
            explain: PolicyExplainConfig::default(),
            reject_retention: PolicyRejectRetentionConfig::default(),
            rpol_files: Vec::new(),
            rpol_roots: Vec::new(),
            rpol_max_graph_bytes: default_rpol_max_graph_bytes(),
            require_passing_tests: false,
            rpol: rustbgpd_policy::rpol::RpolPolicySet::default(),
            datasets: HashMap::new(),
            dataset_bindings: rustbgpd_policy::datasets::DatasetBindings::default(),
            dataset_events: DatasetLoadEvents::default(),
            external_sources_digest: ExternalSourcesDigest::default(),
        }
    }
}

impl PolicyConfig {
    pub(crate) fn rpol_snapshot(&self) -> rustbgpd_api::peer_types::RpolSnapshot {
        rustbgpd_api::peer_types::RpolSnapshot {
            rpol_files: self.rpol_files.clone(),
            rpol_roots: self.rpol_roots.clone(),
            rpol_max_graph_bytes: self.rpol_max_graph_bytes,
            require_passing_tests: self.require_passing_tests,
            rpol: self.rpol.clone(),
            dataset_bindings: self.dataset_bindings.clone(),
        }
    }

    pub(crate) fn adopt_rpol(&mut self, snapshot: rustbgpd_api::peer_types::RpolSnapshot) {
        self.rpol_files = snapshot.rpol_files;
        self.rpol_roots = snapshot.rpol_roots;
        self.rpol_max_graph_bytes = snapshot.rpol_max_graph_bytes;
        self.require_passing_tests = snapshot.require_passing_tests;
        self.rpol = snapshot.rpol;
        self.dataset_bindings = snapshot.dataset_bindings;
    }

    /// Run the in-language `test` blocks of every loaded `.rpol` unit
    /// (each unit once, in path order) and fail on the first unit with a
    /// failing test, naming the file, each failed test, and its expected
    /// and actual outcome. Tests read only their own fixtures and dataset
    /// overrides, never live data.
    pub(crate) fn verify_rpol_tests(&self) -> Result<(), ConfigError> {
        use std::fmt::Write as _;

        let mut units: Vec<_> = self.rpol.policies.values().collect();
        units.sort_by(|a, b| a.path.cmp(&b.path));
        units.dedup_by(|a, b| std::sync::Arc::ptr_eq(&a.file, &b.file));
        for unit in units {
            let report = unit.file.run_tests();
            if report.all_passed() {
                continue;
            }
            let mut reason = format!(
                "{} of {} in-language tests failed",
                report.failures.len(),
                report.total
            );
            for failure in &report.failures {
                let _ = write!(
                    reason,
                    "\n  test {:?} ... FAILED: {:?}",
                    failure.name, failure.message
                );
            }
            return Err(ConfigError::InvalidRpolFile {
                path: unit.path.clone(),
                reason,
            });
        }
        Ok(())
    }
}

/// `[policy.route_flap_dampening]` parameters, reserved for an alpha runtime
/// implementation. Loading validates them but refuses effective enablement.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(default, deny_unknown_fields)]
pub struct RouteFlapDampeningConfig {
    /// Default enablement for eligible eBGP peers; effective enablement is unavailable.
    pub apply_to_ebgp: bool,
    /// Seconds for a penalty to halve (60..=2700).
    #[schemars(range(min = 60, max = 2700))]
    pub half_life: u32,
    /// Reuse strictly below this penalty (1..=49999).
    #[schemars(range(min = 1, max = 49999))]
    pub reuse: u32,
    /// Suppress at this penalty; must exceed reuse and not exceed the ceiling.
    #[schemars(range(min = 2, max = 50000))]
    pub suppress: u32,
    /// Maximum hold seconds after flapping stops (`half_life`..=14400).
    #[schemars(range(min = 60, max = 14400))]
    pub max_suppress_time: u32,
    /// Future runtime behavior; neither mode is activated in this slice.
    pub mode: DampeningMode,
}

impl Default for RouteFlapDampeningConfig {
    fn default() -> Self {
        Self {
            apply_to_ebgp: false,
            half_life: 900,
            reuse: 750,
            suppress: 6000,
            max_suppress_time: 3600,
            mode: DampeningMode::Suppress,
        }
    }
}

/// Future dampening runtime mode (RFC 7196 test mode is observe).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum DampeningMode {
    /// Suppress unstable received paths.
    Suppress,
    /// Calculate penalties without changing route eligibility.
    Observe,
}

/// One `[policy.datasets.<name>]` binding.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct DatasetFileConfig {
    /// Path of the dataset snapshot file: one entry per line, `#`
    /// comments, entries in `.rpol` set-literal syntax for the
    /// declared kind. Producers should write-temp-then-rename so the
    /// daemon never reads a torn file.
    pub path: String,
}

/// Load-time dataset observations. Deliberately **excluded
/// from config equality**: these are events about one load, not
/// configuration identity — two configs differing only here are the
/// same config.
#[derive(Debug, Clone, Default)]
pub struct DatasetLoadEvents {
    /// Datasets whose content swapped vs. the prior bindings
    /// (generation bumped). Drives the dependency-scoped peer refresh.
    pub swapped: Vec<String>,
    /// `(name, reason)` for datasets whose file failed to load/parse;
    /// the prior snapshot was retained.
    pub failed: Vec<(String, String)>,
}

impl PartialEq for DatasetLoadEvents {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for DatasetLoadEvents {}

/// Captured external-source byte identity of one config load: the
/// domain-separated SHA-256 over the load's `.rpol` module fingerprints
/// and dataset file fingerprints in ADR-0121 v2 manifest framing (the
/// document hash excluded). `None` when the load did not capture.
/// Excluded from config equality like [`DatasetLoadEvents`] — it is a
/// load observation, not configuration identity.
#[derive(Debug, Clone, Default)]
pub struct ExternalSourcesDigest(pub Option<[u8; 32]>);

impl PartialEq for ExternalSourcesDigest {
    fn eq(&self, _other: &Self) -> bool {
        true
    }
}

impl Eq for ExternalSourcesDigest {}

/// Tuning for the per-session import-decision cache that backs
/// `rbgp policy explain` / `PolicyService.ExplainImportPolicy`
/// (ADR-0073). **Opt-in** — the cache is off unless `enabled = true`.
///
/// This is **diagnostic retention**, not policy evaluation behaviour:
/// shrinking or disabling the cache changes only what the explain
/// surface can answer, never which routes the import chain admits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyExplainConfig {
    /// Whether the per-session import-decision cache is populated.
    /// **Default `false` — import explainability is opt-in.** When
    /// `false` the inbound UPDATE path skips building and storing any
    /// decision snapshot (a single boolean check, no per-NLRI attribute
    /// / modification clone) and the session allocates no cache at all;
    /// explain queries answer `cache_disabled`.
    ///
    /// The setting is **global** — it applies to every session, and
    /// there is no per-peer or per-group override. Turning it on buys
    /// diagnostic retention at a cost that multiplies by session count:
    /// see `cache_size` for the budget.
    #[serde(default = "default_explain_enabled")]
    pub enabled: bool,
    /// Cache capacity **per session** (entries). Each entry is one
    /// `(AFI, SAFI, prefix, path_id)` import decision. Default 4096 —
    /// a fabric / partial-table starter size (hundreds–low-thousands
    /// of prefixes fully observable). It is **not** sized for internet
    /// full-table retention: a 100k-prefix peer keeps the cache
    /// saturated, so explain becomes a coin-flip versus an evicted
    /// answer. Operators who want reliable full-table explain raise
    /// this toward their expected retained-prefix count for the peer
    /// and own the memory cost.
    ///
    /// This limits decisions, not bytes. One UPDATE shares a community
    /// and AS-path snapshot and consecutive identical policy edits. At
    /// 4,096 entries with one prefix per UPDATE, four ASNs, four communities
    /// and no edits measured about 370 B per entry including the index.
    /// Community values alone can reach about 16.5 MB per session with
    /// 4,096-byte messages or 268 MB with Extended Messages. Budget separately
    /// for policy edits and evicted keys. Values above 2,097,152 are rejected;
    /// zero is clamped to one by the session cache.
    #[serde(default = "default_explain_cache_size")]
    #[schemars(range(min = 0, max = 2_097_152))]
    pub cache_size: usize,
}

fn default_explain_enabled() -> bool {
    false
}

fn default_explain_cache_size() -> usize {
    4096
}

impl Default for PolicyExplainConfig {
    fn default() -> Self {
        Self {
            enabled: default_explain_enabled(),
            cache_size: default_explain_cache_size(),
        }
    }
}

/// Tuning for the per-session rejected-route retention store that backs
/// `rbgp rib received <peer> --rejected` /
/// `PolicyService.ListRejectedRoutes` — the looking-glass
/// filtered-route surface.
///
/// Like `[policy.explain]`, this is **diagnostic retention**, not
/// policy evaluation behaviour: shrinking or disabling the store
/// changes only what the reject surface can answer, never which routes
/// the import path admits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyRejectRetentionConfig {
    /// Whether rejected inbound routes are retained with their reject
    /// reason. Default `true`. When `false` the inbound UPDATE path
    /// skips retention entirely — a single boolean check per gate, no
    /// entry construction.
    #[serde(default = "default_reject_retention_enabled")]
    pub enabled: bool,
    /// Per-peer retention capacity (entries). Each entry is one
    /// rejected `(AFI, SAFI, prefix, path_id)` identity with its reason
    /// and a compact attribute summary (≤ ~512 bytes realistic worst
    /// case, dominated by the AS-path string and community sets).
    /// Default 1024 ⇒ ~0.5 MiB bound per peer under a full reject
    /// storm; the store is LRU on rejection recency, so a storm
    /// converges on the most recent rejections. Raise it toward the
    /// expected member announcement count for reliable full coverage on
    /// route-server fleets and own the memory. Values above 2,097,152
    /// are rejected; zero is clamped to one by the session store.
    #[serde(default = "default_reject_retention_capacity")]
    #[schemars(range(min = 0, max = 2_097_152))]
    pub capacity: usize,
}

fn default_reject_retention_enabled() -> bool {
    true
}

fn default_reject_retention_capacity() -> usize {
    1024
}

impl Default for PolicyRejectRetentionConfig {
    fn default() -> Self {
        Self {
            enabled: default_reject_retention_enabled(),
            capacity: default_reject_retention_capacity(),
        }
    }
}

pub(crate) const MAX_POLICY_CACHE_ENTRIES: usize = 1 << 21;

/// Upper bound for [`ConditionalAdvertisementConfig::settle_time`], in seconds.
pub(crate) const MAX_CONDITIONAL_ADVERTISEMENT_SETTLE_TIME: u32 = 600;

/// Condition state in which a conditional advertisement's controlled
/// routes may be advertised (ADR-0137).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ConditionalAdvertiseIf {
    /// Advertise while a condition route is present.
    Present,
    /// Advertise while no condition route is present.
    Absent,
}

/// One `[policy.conditional_advertisements.<name>]` definition (ADR-0137).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConditionalAdvertisementConfig {
    /// Named policy (TOML or `.rpol`, call form allowed) used as a
    /// predicate: the routes it permits are controlled by this definition.
    /// Its modifications are not applied.
    pub advertise_policy: String,
    /// Condition state in which the controlled routes may be advertised.
    pub advertise_if: ConditionalAdvertiseIf,
    /// IPv4 or IPv6 unicast condition entries whose candidates decide the
    /// condition: an exact prefix string, or a prefix range table with
    /// `ge`/`le`. Nonempty.
    #[serde(
        serialize_with = "serialize_condition_prefixes",
        deserialize_with = "deserialize_condition_prefixes"
    )]
    #[schemars(with = "Vec<ConditionPrefixWire>")]
    pub condition_prefixes: Vec<ConditionPrefixConfig>,
    /// Optional named policy used as a predicate over each condition
    /// candidate; omitted means any candidate counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub condition_policy: Option<String>,
    /// Seconds a changed condition must stay stable before it applies.
    /// Default 5, range 0..=600.
    #[serde(default = "default_conditional_advertisement_settle_time")]
    #[schemars(range(max = 600))]
    pub settle_time: u32,
}

const fn default_conditional_advertisement_settle_time() -> u32 {
    5
}

/// One `condition_prefixes` entry (ADR-0137): an exact prefix written as a
/// CIDR string, or a range table `{ prefix = "10.0.0.0/8", le = 24 }` with
/// prefix-list `ge`/`le` semantics. A table without bounds is the exact form
/// and serializes back to the plain string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ConditionPrefixConfig {
    /// Base prefix in CIDR form, with no host bits set.
    pub prefix: String,
    /// Minimum candidate prefix length (inclusive); omitted with `le` means
    /// the base length.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ge: Option<u8>,
    /// Maximum candidate prefix length (inclusive); omitted with `ge` means
    /// the family's maximum.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub le: Option<u8>,
}

impl ConditionPrefixConfig {
    /// The exact-prefix form.
    #[must_use]
    pub fn exact(prefix: impl Into<String>) -> Self {
        Self {
            prefix: prefix.into(),
            ge: None,
            le: None,
        }
    }
}

#[derive(Serialize, JsonSchema)]
#[serde(untagged)]
enum ConditionPrefixWire {
    /// Exact prefix in CIDR form.
    Exact(String),
    /// Prefix range.
    Range(ConditionPrefixConfig),
}

/// The wire form: exact entries stay plain strings in persisted TOML.
fn serialize_condition_prefixes<S>(
    entries: &[ConditionPrefixConfig],
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    serializer.collect_seq(entries.iter().map(|entry| {
        if entry.ge.is_none() && entry.le.is_none() {
            ConditionPrefixWire::Exact(entry.prefix.clone())
        } else {
            ConditionPrefixWire::Range(entry.clone())
        }
    }))
}

/// Accept a string or a table per entry. Not an untagged derive, so a
/// misspelled range field reports the field instead of "no variant matched".
fn deserialize_condition_prefixes<'de, D>(
    deserializer: D,
) -> Result<Vec<ConditionPrefixConfig>, D::Error>
where
    D: Deserializer<'de>,
{
    struct Entry(ConditionPrefixConfig);

    impl<'de> Deserialize<'de> for Entry {
        fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
            struct Visitor;
            impl<'de> serde::de::Visitor<'de> for Visitor {
                type Value = ConditionPrefixConfig;

                fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                    f.write_str("a CIDR prefix string or a { prefix, ge, le } table")
                }

                fn visit_str<E: serde::de::Error>(self, value: &str) -> Result<Self::Value, E> {
                    Ok(ConditionPrefixConfig::exact(value))
                }

                fn visit_map<A: serde::de::MapAccess<'de>>(
                    self,
                    map: A,
                ) -> Result<Self::Value, A::Error> {
                    ConditionPrefixConfig::deserialize(
                        serde::de::value::MapAccessDeserializer::new(map),
                    )
                }
            }
            deserializer.deserialize_any(Visitor).map(Entry)
        }
    }

    Ok(Vec::<Entry>::deserialize(deserializer)?
        .into_iter()
        .map(|entry| entry.0)
        .collect())
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NeighborSetConfig {
    /// Neighbor IP addresses in this set.
    #[serde(default)]
    pub addresses: Vec<String>,
    /// Remote ASNs in this set.
    #[serde(default)]
    pub remote_asns: Vec<u32>,
    /// Peer-group names in this set.
    #[serde(default)]
    pub peer_groups: Vec<String>,
}

/// A named policy definition with configurable default action.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NamedPolicyConfig {
    /// Default action when no statement matches: `"permit"` (default) or `"deny"`.
    #[serde(default = "default_policy_action_str")]
    #[schemars(extend("enum" = ["permit", "deny"]))]
    pub default_action: String,
    /// Policy statements evaluated in order; first match wins.
    #[serde(default)]
    pub statements: Vec<PolicyStatementConfig>,
}

fn default_policy_action_str() -> String {
    "permit".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct PolicyStatementConfig {
    /// Action when the statement matches: `"permit"` or `"deny"`.
    #[schemars(extend("enum" = ["permit", "deny"]))]
    pub action: String,
    /// CIDR prefix to match. Optional when any other match criterion is set.
    pub prefix: Option<String>,
    /// Minimum prefix length (inclusive) for the `prefix` match.
    pub ge: Option<u8>,
    /// Maximum prefix length (inclusive) for the `prefix` match.
    pub le: Option<u8>,
    /// Community match criteria, e.g. `["65001:100"]`, `["RT:65001:100"]`,
    /// or `["NO_EXPORT"]`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(extend("default" = []))]
    pub match_community: Vec<String>,
    /// `AS_PATH` regex pattern (Cisco/Quagga style: `_` = boundary anchor).
    pub match_as_path: Option<String>,
    /// Named neighbor-set to match against the evaluation peer.
    pub match_neighbor_set: Option<String>,
    /// Route source type to match: `"local"`, `"internal"`, or `"external"`.
    #[schemars(extend("enum" = ["local", "internal", "external", null]))]
    pub match_route_type: Option<String>,
    /// EVPN route type to match (RFC 7432 §7 / RFC 9136). Numeric: 1
    /// (EAD per-ES/per-EVI), 2 (MAC/IP), 3 (IMET), 4 (Ethernet Segment),
    /// 5 (IP Prefix), 6 (Selective Multicast Ethernet Tag). `None` means no
    /// constraint; non-EVPN routes never match a set value.
    #[schemars(range(min = 1, max = 6))]
    pub match_evpn_route_type: Option<u8>,
    /// Minimum `AS_PATH` length (inclusive) to match.
    pub match_as_path_length_ge: Option<u32>,
    /// Maximum `AS_PATH` length (inclusive) to match.
    pub match_as_path_length_le: Option<u32>,
    /// Minimum `LOCAL_PREF` (inclusive) to match.
    pub match_local_pref_ge: Option<u32>,
    /// Maximum `LOCAL_PREF` (inclusive) to match.
    pub match_local_pref_le: Option<u32>,
    /// Minimum MED (inclusive) to match.
    pub match_med_ge: Option<u32>,
    /// Maximum MED (inclusive) to match.
    pub match_med_le: Option<u32>,
    /// Exact next-hop address to match.
    pub match_next_hop: Option<String>,
    /// RPKI validation state to match: `"valid"`, `"invalid"`, or `"not_found"`.
    #[schemars(extend("enum" = ["valid", "invalid", "not_found", null]))]
    pub match_rpki_validation: Option<String>,
    /// ASPA validation state to match: `"valid"`, `"invalid"`, or `"unknown"`.
    #[schemars(extend("enum" = ["valid", "invalid", "unknown", null]))]
    pub match_aspa_validation: Option<String>,
    /// Set `LOCAL_PREF` on matching routes.
    pub set_local_pref: Option<u32>,
    /// Set MED on matching routes.
    pub set_med: Option<u32>,
    /// Rewrite next-hop: `"self"` or an IP address.
    pub set_next_hop: Option<String>,
    /// Add communities to matching routes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(extend("default" = []))]
    pub set_community_add: Vec<String>,
    /// Remove communities from matching routes.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(extend("default" = []))]
    pub set_community_remove: Vec<String>,
    /// Prepend `AS_PATH` on matching routes.
    pub set_as_path_prepend: Option<AsPathPrependConfig>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct AsPathPrependConfig {
    /// ASN to prepend.
    #[schemars(range(min = 1))]
    pub asn: u32,
    /// Number of times to prepend it.
    #[schemars(range(min = 1, max = 10))]
    pub count: u8,
}

/// One local EVPN instance entry in TOML.
///
/// This is the *operator-facing* shape; resolution into the runtime
/// [`rustbgpd_evpn::EvpnInstance`] domain type happens in
/// [`Config::resolve_evpn_instances`].
///
/// Field semantics:
///
/// - `vni` — 24-bit VXLAN VNI (RFC 8365 §5). Required, must be 1..=`16_777_215`.
/// - `rd` — Route Distinguisher (RFC 4364 §4.2). Required, parsed via
///   the wire crate's [`rustbgpd_wire::RouteDistinguisher`] textual
///   forms (`asn:val`, `ipv4:val`, 4-octet AS).
/// - `route_targets` — bidirectional Route Target list (RFC 4360 / RFC 5668).
///   Required and non-empty unless `auto_derive_route_target = true`; each
///   entry parses through [`rustbgpd_evpn::RouteTarget`].
/// - `auto_derive_route_target` — derive the RFC 8365 §5.1.2.1 VXLAN RT from
///   `[global].asn` and `vni`. Off by default; requires a 2-octet AS.
/// - `local_vtep_ip` — VXLAN tunnel source IP for this EVI. Required,
///   must be a unicast address (rejects unspecified / multicast /
///   loopback).
/// - `bridge` — optional Linux bridge name this EVI is bound to.
///   Kernel reconciliation reports `NotReady` until the named bridge exists.
/// - `bridge_vlan` — optional local Linux bridge VLAN selector
///   (`1..=4094`). Valid only with `bridge`; this is never the EVPN
///   Ethernet Tag, which is `ethernet_tag`.
/// - `service_interface` — `vlan_based` (default) or `vlan_aware_bundle`
///   (ADR-0092).
/// - `ethernet_tag` — explicit `1..=16_777_215` Ethernet Tag of a
///   `vlan_aware_bundle` member; rejected on `vlan_based` rows.
/// - `advertise_svi_mac` — toggle for Type 2 origination of the SVI's
///   own MAC address (RFC 9135 §6.1). Off by default. Origination is
///   gated on dataplane readiness for the instance.
/// - `sticky_macs` — list of MAC addresses (`aa:bb:cc:dd:ee:ff` form)
///   that, when learned by the local kernel, are originated with the
///   RFC 7432 §15.2 "sticky" bit set in the MAC Mobility extended
///   community. **Not** a static FDB: rustbgpd does not synthesize
///   Type 2s for these MACs; the flag only marks them on origination.
///   Empty by default. See ADR-0056.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvpnInstanceConfig {
    /// Local VNI for this instance (`1..=16_777_215`).
    #[schemars(range(min = 1, max = 16_777_215))]
    pub vni: u32,
    /// Route Distinguisher (RFC 4364 §4.2). Textual form: `asn:val` or `ipv4:val`.
    pub rd: String,
    /// Bidirectional Route Targets — each entry applies to both import and export.
    #[serde(default)]
    pub route_targets: Vec<String>,
    /// Derive the RFC 8365 §5.1.2.1 VXLAN Route Target from `[global].asn` and `vni`.
    #[serde(default)]
    pub auto_derive_route_target: bool,
    /// VXLAN tunnel source IP for this EVI.
    pub local_vtep_ip: String,
    /// Optional Linux bridge name this EVI is bound to for kernel
    /// dataplane probing, readiness reporting, and local origination
    /// that depends on observed bridge state.
    #[serde(default)]
    pub bridge: Option<String>,
    /// Optional local Linux bridge VLAN selector for ADR-0089
    /// VLAN-aware bridge attribution. This is not an EVPN Ethernet Tag.
    #[serde(default)]
    #[schemars(range(min = 1, max = 4094))]
    pub bridge_vlan: Option<u32>,
    /// EVPN service interface (RFC 7432 §6, ADR-0092). `vlan_based`, the
    /// default, uses Ethernet Tag ID `0`. A `vlan_aware_bundle` row
    /// originates and imports L2 routes under its `ethernet_tag`.
    #[serde(
        default,
        skip_serializing_if = "EvpnServiceInterfaceConfig::is_vlan_based"
    )]
    #[schemars(extend("default" = "vlan_based"))]
    pub service_interface: EvpnServiceInterfaceConfig,
    /// EVPN Ethernet Tag of a `vlan_aware_bundle` member (`1..=16_777_215`).
    /// Required for, and only valid with, `service_interface =
    /// "vlan_aware_bundle"`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1, max = 16_777_215))]
    pub ethernet_tag: Option<u32>,
    /// Originate Type 2 routes for the SVI's own MAC address (RFC 9135 §6.1).
    /// Off by default.
    #[serde(default)]
    pub advertise_svi_mac: bool,
    /// MACs to be originated with the RFC 7432 §15.2 sticky bit when
    /// the local kernel learns them. Textual form: `aa:bb:cc:dd:ee:ff`
    /// (six two-digit hex octets, either case). Empty by default. See ADR-0056.
    #[serde(default)]
    pub sticky_macs: Vec<String>,
    /// Optional name of an `[[evpn_ip_vrfs]]` entry that binds this
    /// L2VNI into Gate 9 symmetric Interface-less IRB. When set, the
    /// daemon validates the referenced IP-VRF, originates local Type 5
    /// routes from that VRF's kernel table, and imports remote Type 5
    /// routes into the corresponding L3 FIB. Omit it to keep this L2VNI
    /// bridging-only; an empty string is rejected. See ADR-0058.
    #[serde(default)]
    pub ip_vrf: Option<String>,
    /// Program ADR-0059 FDB nexthop groups for multi-homed Type 2 routes
    /// (aliasing-ECMP via `NDA_NH_ID` + `NHA_FDB`). Default `true`.
    /// Operators flip to `false` to roll a single L2VNI back to the
    /// single-dst FDB path (primary VTEP only, no kernel-side ECMP).
    /// Single-homed entries are unaffected — they always take the
    /// single-dst path regardless of this flag.
    ///
    /// A change applies through the EVPN runtime coordinator on SIGHUP or
    /// `EvpnService.ApplyEvpnRuntime`, as an L2VNI redefine. When toggled
    /// across a daemon restart instead, stale tagged FDB rows from a prior run
    /// stay in place until a later periodic drift pass (about once a minute).
    #[serde(default = "default_enabled")]
    pub apply_aliasing_ecmp: bool,
    /// RFC 7432 §15.1 duplicate-MAC detection and optional local
    /// quarantine policy. Default is detect-only with the RFC M/N
    /// window (5 moves in 180s). `action = "suppress_local"` is
    /// opt-in and withdraws/suppresses locally-originated Type 2 routes
    /// for the offending `(VNI, MAC)` until `recovery_seconds` elapses.
    #[serde(default)]
    pub duplicate_mac_detection: EvpnDuplicateMacDetectionConfig,
    /// Optional duplicate-IP diagnostics; never suppresses routes. Disabled by default.
    #[serde(default)]
    pub duplicate_ip_detection: EvpnDuplicateIpDetectionConfig,
}

/// One IP-VRF / L3VNI tenant served by this VTEP (Gate 9 symmetric
/// Interface-less IRB, RFC 9136 §4.4.1).
///
/// Each entry binds:
///
/// - A configured **L3VNI** for the VXLAN encapsulation.
/// - A Linux **VRF device** (`vrf_device`) whose route table the
///   daemon watches for local-route → Type 5 origination.
/// - A Linux **L3 VXLAN device** (`l3vxlan_device`) the daemon
///   programs FIB entries through.
/// - A **Router MAC** advertised on interface-less outbound Type 5
///   routes via the RFC 9135 §4.2 / RFC 9136 Router MAC extended
///   community. The value is operator-supplied (not auto-derived) — see ADR-0058
///   §4 for why.
///
/// **Operator prerequisite**: the VRF device and L3 VXLAN device must
/// exist and satisfy the readiness predicates in ADR-0058 §3 before
/// rustbgpd originates or installs anything. By default those links are
/// operator-provisioned; deployments that want rustbgpd to own their
/// lifecycle can opt in with matching ADR-0091 `[[managed_netdevs.vrfs]]`
/// and `[[managed_netdevs.l3vxlans]]` rows.
///
/// ## Fields
///
/// - `name` — operator-facing handle, used by
///   `[[evpn_instances]].ip_vrf` to bind L2VNIs to this IP-VRF.
///   `^[a-zA-Z][a-zA-Z0-9_-]*$`, unique across `[[evpn_ip_vrfs]]`.
/// - `vni` — L3VNI in `1..=16_777_215`. Unique across both
///   `[[evpn_instances]]` and `[[evpn_ip_vrfs]]` — an L2VNI and an
///   L3VNI cannot share a number.
/// - `rd` — Route Distinguisher (`asn:value` or `ipv4:value`).
/// - `route_targets` — bidirectional RTs applied to both import
///   and export. Tenant identity on the wire. Required and non-empty unless
///   `auto_derive_route_target = true`.
/// - `auto_derive_route_target` — derive the L3VNI / IP-VRF RT as plain
///   `AS:VNI` from `[global].asn` and the L3VNI (matching FRR's default
///   tenant-VRF auto-RT — the RFC 8365 opaque form is MAC-VRF-only and
///   would not import against FRR for L3VNIs). Off by default; requires a
///   2-octet AS.
/// - `local_vtep_ip` — VXLAN source IP for outbound Type 5
///   `NEXT_HOP`. Typically equals the per-`[[evpn_instances]]`
///   `local_vtep_ip`; explicitly carried so an operator with split
///   VTEP IPs per VRF can express that.
/// - `router_mac` — Router MAC value advertised on interface-less
///   outbound Type 5 routes and asserted against the kernel-side L3 VXLAN device's
///   MAC. `aa:bb:cc:dd:ee:ff` form.
/// - `vrf_device` — Linux VRF device name.
/// - `l3vxlan_device` — Linux L3 VXLAN device name.
/// - `table_id` — VRF route table id. Cross-checked against
///   `vrf_device`'s `IFLA_VRF_TABLE` by the Linux readiness probe.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvpnIpVrfConfig {
    /// Operator-facing tenant handle.
    pub name: String,
    /// L3VNI (`1..=16_777_215`).
    #[schemars(range(min = 1, max = 16_777_215))]
    pub vni: u32,
    /// Route Distinguisher (`asn:value` or `ipv4:value`).
    pub rd: String,
    /// Bidirectional Route Targets — applied to both import and export.
    #[serde(default)]
    pub route_targets: Vec<String>,
    /// Derive the L3VNI / IP-VRF Route Target as `AS:VNI` from `[global].asn`
    /// and L3VNI (FRR-compatible tenant-VRF auto-RT, not the RFC 8365 form).
    #[serde(default)]
    pub auto_derive_route_target: bool,
    /// VXLAN tunnel source IP for outbound Type 5 `NEXT_HOP`.
    pub local_vtep_ip: String,
    /// Router MAC value (RFC 9135 §4.2 / RFC 9136 Router MAC ext-community).
    /// `aa:bb:cc:dd:ee:ff` form, hex (case-insensitive).
    pub router_mac: String,
    /// Linux VRF device name: provisioned by the operator, or declared in
    /// `[[managed_netdevs.vrfs]]`.
    pub vrf_device: String,
    /// Linux L3 VXLAN device name: provisioned by the operator, or declared
    /// in `[[managed_netdevs.l3vxlans]]`.
    pub l3vxlan_device: String,
    /// VRF route table id, cross-checked against `vrf_device`'s
    /// `IFLA_VRF_TABLE`.
    #[schemars(range(min = 1))]
    pub table_id: u32,
    /// Outbound Type 5 overlay-index mode (ADR-0087). `"interface_less"`
    /// (default) keeps the RFC 9136 §4.4.1 shape — Gateway Address zero,
    /// Router's MAC extended community. `"gateway_ip"` opts into RFC 9136
    /// §4.1/§4.2 GW-IP overlay index: a kernel route whose via lands on a
    /// connected subnet of this VRF originates with that via in the
    /// Gateway Address and no Router's MAC extcomm; routes without an
    /// eligible via fall back to the interface-less shape. `"esi"` opts
    /// into RFC 9136 §4.3 ESI overlay index and requires
    /// `overlay_index_esi` + `overlay_index_mac`. `"gateway_ip"` and
    /// `"esi"` both require at least one `[[evpn_instances]].ip_vrf`-linked L2VNI
    /// (the receive side needs it to scope recursive resolution).
    #[serde(default)]
    pub overlay_index_mode: OverlayIndexModeConfig,
    /// Non-zero ESI used when `overlay_index_mode = "esi"`.
    #[serde(default)]
    pub overlay_index_esi: Option<String>,
    /// Router's MAC extended community used when
    /// `overlay_index_mode = "esi"`. This names the virtual appliance /
    /// transit-switch MAC, not the PE/NVE router MAC.
    #[serde(default)]
    pub overlay_index_mac: Option<String>,
    /// Optional L2VNI disambiguator for ESI mode when this IP-VRF links
    /// more than one L2VNI.
    #[serde(default)]
    #[schemars(range(min = 1, max = 16_777_215))]
    pub overlay_index_l2vni: Option<u32>,
}

/// ADR-0091 opt-in block for rustbgpd-managed EVPN Linux netdevs.
///
/// v1 accepts `[[managed_netdevs.bridges]]`, fixed-VNI
/// `[[managed_netdevs.vxlans]]`, collect-metadata
/// `[[managed_netdevs.svd_vxlans]]`, `[[managed_netdevs.vrfs]]`,
/// `[[managed_netdevs.l3vxlans]]`, and `[[managed_netdevs.vlan_uppers]]` rows.
/// The `owner_token` is required when at least one row is configured and is
/// used only to derive durable `IFLA_ALT_IFNAME` ownership stamps:
/// `rustbgpd:<class>:<owner_token>:<link_name>`.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManagedNetdevsConfig {
    /// Stable deployment-local owner token. Empty only when no rows are
    /// configured.
    #[serde(default)]
    pub owner_token: String,
    /// Managed bridge rows.
    #[serde(default)]
    pub bridges: Vec<ManagedBridgeNetdevConfig>,
    /// Managed fixed-VNI VXLAN rows.
    #[serde(default)]
    pub vxlans: Vec<ManagedVxlanNetdevConfig>,
    /// Managed collect-metadata / Single VXLAN Device rows. Each row is shared
    /// by the configured `[[evpn_instances]]` on its bridge that carry
    /// `bridge_vlan`; rustbgpd derives the bridge VLAN -> VNI mappings from
    /// those instances.
    #[serde(default)]
    pub svd_vxlans: Vec<ManagedSvdVxlanNetdevConfig>,
    /// Managed VRF rows.
    #[serde(default)]
    pub vrfs: Vec<ManagedVrfNetdevConfig>,
    /// Managed L3 VXLAN rows.
    #[serde(default)]
    pub l3vxlans: Vec<ManagedL3VxlanNetdevConfig>,
    /// Managed VLAN upper rows. These are helper links for the existing
    /// VLAN-upper `AF_INET` / `AF_INET6` MAC+IP attribution path and must match
    /// a configured `[[evpn_instances]]` `bridge` + `bridge_vlan` binding.
    #[serde(default)]
    pub vlan_uppers: Vec<ManagedVlanUpperNetdevConfig>,
}

/// One managed Linux bridge row (ADR-0091 bridge-first tranche).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManagedBridgeNetdevConfig {
    /// Linux bridge interface name.
    pub name: String,
    /// Desired protected bridge `vlan_filtering` value.
    pub vlan_filtering: bool,
}

/// One managed fixed-VNI VXLAN row (ADR-0091 VXLAN tranche).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManagedVxlanNetdevConfig {
    /// Linux VXLAN interface name.
    pub name: String,
    /// Fixed VXLAN VNI (`1..=16_777_215`).
    #[schemars(range(min = 1, max = 16_777_215))]
    pub vni: u32,
    /// Local source IP for VXLAN encapsulation.
    pub local: std::net::IpAddr,
    /// UDP destination port. Defaults to the IANA VXLAN port.
    #[serde(default = "default_vxlan_dstport")]
    #[schemars(range(min = 1, max = 65535))]
    pub dstport: u16,
    /// Bridge this VXLAN device must be enslaved to before it can satisfy
    /// EVPN readiness.
    pub bridge: String,
    /// Linux VXLAN learning mode. ADR-0091 fixed-VNI lifecycle requires
    /// `false` (`nolearning`); the field exists so typos or intentional
    /// deviations fail validation explicitly instead of silently using the
    /// default.
    #[serde(default)]
    pub learning: bool,
}

/// One managed collect-metadata / Single VXLAN Device row.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManagedSvdVxlanNetdevConfig {
    /// Linux VXLAN interface name.
    pub name: String,
    /// Optional local source IP for VXLAN encapsulation. If omitted, rustbgpd
    /// creates the common SVD shape without a pinned local address.
    #[serde(default)]
    pub local: Option<std::net::IpAddr>,
    /// UDP destination port. Defaults to the IANA VXLAN port.
    #[serde(default = "default_vxlan_dstport")]
    #[schemars(range(min = 1, max = 65535))]
    pub dstport: u16,
    /// VLAN-aware bridge this SVD VXLAN device must be enslaved to. Matching
    /// `[[evpn_instances]]` rows on this bridge with `bridge_vlan` provide the
    /// managed VLAN -> VNI mappings.
    pub bridge: String,
    /// Linux VXLAN learning mode. ADR-0091 SVD lifecycle requires `false`
    /// (`nolearning`); the field exists so typos or intentional deviations fail
    /// validation explicitly instead of silently using the default.
    #[serde(default)]
    pub learning: bool,
}

/// One managed Linux VRF row (ADR-0091 VRF/L3VXLAN substrate tranche).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManagedVrfNetdevConfig {
    /// Linux VRF interface name.
    pub name: String,
    /// Desired VRF table id (`IFLA_VRF_TABLE`).
    #[schemars(range(min = 1))]
    pub table_id: u32,
}

/// One managed L3 VXLAN row (ADR-0091 VRF/L3VXLAN substrate tranche).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManagedL3VxlanNetdevConfig {
    /// Linux L3 VXLAN interface name.
    pub name: String,
    /// Fixed VXLAN VNI (`1..=16_777_215`).
    #[schemars(range(min = 1, max = 16_777_215))]
    pub vni: u32,
    /// Local source IP for VXLAN encapsulation.
    pub local: std::net::IpAddr,
    /// UDP destination port. Defaults to the IANA VXLAN port.
    #[serde(default = "default_vxlan_dstport")]
    #[schemars(range(min = 1, max = 65535))]
    pub dstport: u16,
    /// VRF device this L3 VXLAN must be enslaved to.
    pub vrf: String,
    /// Router MAC this L3 VXLAN must carry.
    pub router_mac: String,
    /// Linux VXLAN learning mode. ADR-0091 L3VXLAN lifecycle requires
    /// `false` (`nolearning`); the field exists so typos or intentional
    /// deviations fail validation explicitly instead of silently using the
    /// default.
    #[serde(default)]
    pub learning: bool,
}

/// One managed Linux VLAN upper row (ADR-0091 VLAN-upper tranche).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ManagedVlanUpperNetdevConfig {
    /// Linux VLAN upper interface name.
    pub name: String,
    /// Parent Linux bridge name.
    pub bridge: String,
    /// Linux VLAN id (`1..=4094`).
    #[schemars(range(min = 1, max = 4094))]
    pub vlan: u16,
}

const fn default_vxlan_dstport() -> u16 {
    4789
}

/// Serde form of [`rustbgpd_evpn::OverlayIndexMode`] (ADR-0087).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema, Default)]
#[serde(rename_all = "snake_case")]
pub enum OverlayIndexModeConfig {
    /// RFC 9136 §4.4.1 Interface-less — the default, byte-for-byte the
    /// pre-ADR-0087 behavior.
    #[default]
    InterfaceLess,
    /// RFC 9136 §4.1/§4.2 GW-IP overlay index.
    GatewayIp,
    /// RFC 9136 §4.3 ESI overlay index.
    Esi,
}

/// Linux `RTPROT_BGP`, used when a general FIB table omits its protocol.
pub const DEFAULT_FIB_PROTOCOL: u8 = 186;

fn default_fib_protocol() -> u8 {
    DEFAULT_FIB_PROTOCOL
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde skip_serializing_if passes the field by reference"
)]
fn is_default_fib_protocol(protocol: &u8) -> bool {
    *protocol == DEFAULT_FIB_PROTOCOL
}

/// Explicit opt-in for ordinary unicast kernel FIB export.
///
/// ADR-0061 keeps the general FIB path separate from EVPN L3VNI and
/// RFC 7999 BLACKHOLE discard. The operator must name every Linux
/// route table rustbgpd may write to; the daemon writes to `main` only when
/// a block names table 254.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct FibTableConfig {
    /// Operator-facing handle for status output and CLI/API filters.
    /// Unique across `[[fib_tables]]`.
    pub name: String,
    /// Linux route table id. 254 is the main table of the host and has extra
    /// requirements: `max_routes`, `allowed_neighbors` or
    /// `allowed_peer_groups`, and no `install_blackhole_discard`. The other
    /// reserved ids (0, 252, 253, 255) are rejected.
    /// Required without `vrf`.
    #[serde(default, skip_serializing_if = "is_zero_table")]
    #[schemars(range(min = 1))]
    pub table_id: u32,
    /// Install the best routes of this VRF's neighbors into the VRF's table
    /// (alpha), instead of naming a `table_id`: the name of a `[[vrfs]]`
    /// entry without `SRv6` settings.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vrf: Option<String>,
    /// Kernel route metric for daemon-owned rows. Linux treats zero as unset.
    // Validation refuses an omitted metric together with everything else that
    // is missing.
    #[serde(default)]
    #[schemars(!default, range(min = 1))]
    pub metric: u32,
    /// Kernel route protocol number written on daemon-owned rows and used to
    /// recognize drift. Default 186 (`RTPROT_BGP`, or `proto bgp`).
    /// 0 to 4 are kernel, boot, or static protocols; 197 is reserved for `SRv6`
    /// edge. Both are rejected; 5 to 255 otherwise are accepted.
    #[serde(
        default = "default_fib_protocol",
        skip_serializing_if = "is_default_fib_protocol"
    )]
    #[schemars(
        range(min = 5, max = 255),
        extend("default" = DEFAULT_FIB_PROTOCOL),
        extend("not" = {"enum": [197]})
    )]
    pub protocol: u8,
    /// Optional Linux routing table used to resolve a next hop that is not
    /// directly connected. Unset disables recursive resolution (the default).
    /// `1` through `254` and `256` through `4294967295` are accepted; `255`
    /// (`local`) is rejected. May equal `table_id`. The lookup never uses a
    /// default route.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(min = 1), extend("not" = {"enum": [255]}))]
    pub resolve_via_table: Option<u32>,
    /// Address families eligible for install. Defaults to both IPv4
    /// and IPv6 unicast when the `[[fib_tables]]` block itself is
    /// present.
    #[serde(default = "default_fib_families")]
    #[schemars(with = "Vec<FibTableFamilyLabel>")]
    pub families: Vec<String>,
    /// Optional peer-group allow-list. When this list or `allowed_neighbors`
    /// is non-empty, only routes from peers that match at least one of the two
    /// lists are installed.
    #[serde(default)]
    pub allowed_peer_groups: Vec<String>,
    /// Optional neighbor address allow-list. When this list or
    /// `allowed_peer_groups` is non-empty, only routes from peers that match at
    /// least one of the two lists are installed.
    #[serde(default)]
    pub allowed_neighbors: Vec<String>,
    /// Optional hard cap for the table. If the eligible route count exceeds
    /// this value, rustbgpd freezes table growth and replacement while still
    /// allowing already-owned rows to be repaired or withdrawn.
    #[schemars(range(min = 1))]
    pub max_routes: Option<u32>,
    /// Optional maximum number of equal-cost next-hops to install per prefix
    /// (unicast multipath / ECMP, ADR-0066). Unset or `1` programs a single
    /// next-hop — exactly today's behavior. Higher values install up to this
    /// many equal-cost paths as a kernel `RTA_MULTIPATH` route. Applies to any
    /// homogeneous eBGP or iBGP equal-cost group that does not have a per-class
    /// override below. Distinct from `max_routes`, which caps the number of
    /// prefixes (rows), not the next-hops per row. Validated `>= 1`, capped at
    /// 256.
    #[serde(default)]
    #[schemars(range(min = 1, max = 256))]
    pub maximum_paths: Option<u32>,
    /// Per-class ECMP cap for **eBGP** equal-cost groups (FRR's
    /// `maximum-paths`). Overrides `maximum_paths` for eBGP best routes; when
    /// unset, eBGP groups fall back to `maximum_paths` (then `1`). Validated
    /// `>= 1`, capped at 256.
    #[serde(default)]
    #[schemars(range(min = 1, max = 256))]
    pub maximum_paths_ebgp: Option<u32>,
    /// Per-class ECMP cap for **iBGP** equal-cost groups (FRR's
    /// `maximum-paths ibgp`). Overrides `maximum_paths` for iBGP best routes;
    /// when unset, iBGP groups fall back to `maximum_paths` (then `1`).
    /// Validated `>= 1`, capped at 256.
    #[serde(default)]
    #[schemars(range(min = 1, max = 256))]
    pub maximum_paths_ibgp: Option<u32>,
    /// Optional name of a decision-only `.rpol` policy bound to this table.
    /// The policy is evaluated on the selected best route after family,
    /// source, and next-hop eligibility filters: a permit installs the
    /// prefix, a deny leaves it out. Only a bare, parameterless named
    /// `.rpol` policy from `[policy] rpol_files` is accepted; TOML
    /// definitions, call-form references, and policies that change route
    /// attributes are rejected at config validation. Unset installs every
    /// eligible route. Alpha, like the rest of `[[fib_tables]]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<String>,
    /// Only for the Linux main table (`table_id = 254`), where a default route
    /// (`0.0.0.0/0`, `::/0`, and the `/1` halves) from BGP stays out unless
    /// this is true. Other tables install it without the setting, so setting
    /// it there is rejected.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub allow_default_route: bool,
    /// Preferred source address of installed routes (`src` in `ip route`), at
    /// most one IPv4 and one IPv6 address. Linux uses it as the source of
    /// connections that this host opens over these routes. While the address
    /// is not on the host, no route of that address family is installed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub preferred_sources: Vec<IpAddr>,
}

/// Linux `RT_TABLE_MAIN`: the table of the host's own routes.
pub(crate) const MAIN_TABLE: u32 = 254;

impl FibTableConfig {
    /// Whether rows go to the table that holds the host's own routes.
    pub(crate) fn is_main(&self) -> bool {
        self.table_id == MAIN_TABLE
    }

    /// The preferred source address for one address family.
    pub(crate) fn preferred_source(&self, ipv4: bool) -> Option<IpAddr> {
        (self.preferred_sources.iter().copied()).find(|addr| addr.is_ipv4() == ipv4)
    }
}

#[expect(
    clippy::trivially_copy_pass_by_ref,
    reason = "serde passes the field by reference"
)]
const fn is_zero_table(table_id: &u32) -> bool {
    *table_id == 0
}

pub(crate) fn default_fib_families() -> Vec<String> {
    vec!["ipv4_unicast".to_string(), "ipv6_unicast".to_string()]
}

/// One alpha `SRv6` VPN-edge VRF binding.
///
/// The configured Linux VRF device must already exist; rustbgpd never
/// creates it. The table id is unique across `[[vrfs]]`, `[[fib_tables]]`
/// and `[[evpn_ip_vrfs]]`. A locator assigns this VRF a function number
/// derived from `table_id`, so the SID is stable when other VRFs change.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct VrfConfig {
    /// Operator-facing VRF name, unique across `[[vrfs]]`.
    pub name: String,
    /// Existing Linux VRF device name.
    pub device: String,
    /// Linux route table id, unique across VRF, FIB and EVPN IP-VRF rows.
    #[schemars(range(min = 1, max = 65535), extend("not" = {"enum": [252,253,254,255]}))]
    pub table_id: u32,
    /// Route Distinguisher (`asn:value` or `ipv4:value`).
    #[serde(default)]
    pub rd: Option<String>,
    /// Import remote VPN routes matching any of these Route Targets.
    #[serde(default)]
    pub import_route_targets: Vec<String>,
    /// Route Targets attached to routes exported from this VRF.
    #[serde(default)]
    pub export_route_targets: Vec<String>,
    /// Name of a declared `[[srv6_locators]]` entry assigning this VRF a SID.
    #[serde(default)]
    pub locator: Option<String>,
    /// SID granularity: `"dt46"` (one End.DT46 SID, default) or
    /// `"per_family"` (separate End.DT4 and End.DT6 SIDs).
    #[serde(default)]
    pub sid_behavior: VrfSidBehaviorConfig,
}

/// Per-VRF `SRv6` SID behavior selector.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum VrfSidBehaviorConfig {
    /// One End.DT46 SID serves IPv4 and IPv6.
    #[default]
    Dt46,
    /// Separate End.DT4 and End.DT6 SIDs.
    PerFamily,
}

/// Alpha global `SRv6` settings.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Srv6Config {
    /// IPv6 next hop for local VPN routes and outer source for imported routes.
    pub source_address: String,
    /// Existing Linux underlay device carrying outer `SRv6` packets.
    pub underlay_device: String,
    /// Outer encapsulation: `reduced` (default) or `full` with a segment routing header.
    #[serde(default)]
    pub encapsulation: Srv6EncapsulationConfig,
}

/// Outer `SRv6` encapsulation flavor.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "lowercase")]
pub enum Srv6EncapsulationConfig {
    /// H.Encaps.Red (RFC 8986 section 5.2), no SRH for one segment.
    #[default]
    Reduced,
    /// H.Encaps (RFC 8986 section 5.1), always carries an SRH.
    Full,
}

/// One alpha `SRv6` locator prefix.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Srv6LocatorConfig {
    /// Operator-facing locator name, unique across `[[srv6_locators]]`.
    pub name: String,
    /// IPv6 locator prefix (`address/len`).
    pub prefix: String,
    /// Block length in bits. Defaults to 32, or prefix length minus 16 for `usid`.
    #[serde(default)]
    #[schemars(range(min = 1, max = 112))]
    pub block_len: Option<u8>,
    /// Use a 16-bit node after a 32- or 48-bit block. The terminal SID is a plain DT endpoint.
    #[serde(default)]
    pub usid: bool,
}

/// Prefixes this daemon originates with the same attributes. ORIGIN is IGP and
/// the AS path starts empty. The kernel route table is not consulted, and
/// export policy applies as for every other route.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// IPv4 and IPv6 prefixes (`address/len`, no host bits). Each prefix may be
    /// listed once; all entries together may list 4096.
    #[schemars(length(min = 1, max = 4096))]
    pub prefixes: Vec<String>,
    /// Communities to attach, spelled as in a policy action: `65000:100`,
    /// `NO_EXPORT`, `LC:65000:1:2`, `RT:65000:1`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub communities: Vec<String>,
    /// `LOCAL_PREF` for iBGP peers and for best-path selection here.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_pref: Option<u32>,
    /// MED. Absent sends none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub med: Option<u32>,
    /// Next hop to announce. Absent means this daemon's own address on each
    /// session. An IPv4 address is valid only when every prefix is IPv4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub next_hop: Option<String>,
}

/// One Ethernet Segment this PE participates in (Gate 8).
///
/// Each entry produces:
///
/// - One Type 4 ES route announcing this PE as a candidate for the
///   ESI's per-`(ESI, VNI)` DF election.
/// - One or more Type 1 EAD-per-ES routes covering all member route
///   targets, each carrying the ESI Label extended community.
/// - One Type 1 EAD-per-EVI route per `member_vni` carrying its VNI.
///
/// **Operator prerequisite**: every member VNI must already be
/// declared in `[[evpn_instances]]`. Members referencing unknown
/// VNIs are rejected at config-load time.
///
/// ## Fields
///
/// - `esi` — 10-byte Ethernet Segment Identifier in canonical
///   `XX:XX:XX:XX:XX:XX:XX:XX:XX:XX` form. Must be exactly 10
///   colon-separated hex bytes. Type 0 (all zero) is rejected
///   because Type 0 means "single-homed" and thus shouldn't appear
///   in a multihoming config. The value `"auto-lacp"` instead derives
///   the RFC 7432 §5 type 1 ESI from the LACP partner (CE system MAC
///   and port key) of the 802.3ad bond named by `interface`. The bond
///   is read at runtime, never at validation: the segment is not ready
///   and originates nothing until the bond has an LACP partner, and is
///   re-originated under a new ESI when the partner changes.
/// - `member_vnis` — non-empty set of VNIs that participate in
///   this ES. Each member contributes a slot to the per-(ESI, VNI)
///   DF election.
/// - `df_preference` — RFC 9785 Designated Forwarder preference
///   value (`0..=65535`, default 32767). Used only by
///   `"highest-preference"` / `"lowest-preference"`; default-modulo
///   and HRW ignore preference and accept only the default or the
///   former default 32768.
/// - `df_algorithm` — DF election algorithm string. Gate 8 accepts
///   `"default-modulo"` (RFC 7432 §8.5) and
///   `"highest-random-weight"` (RFC 8584 §3.2), plus RFC 9785
///   `"highest-preference"` / `"lowest-preference"` (revertive;
///   Don't-Preempt recovery when `df_dont_preempt` is enabled).
///   Default `"default-modulo"`.
/// - `redundancy_mode` — `"all-active"` (default) or
///   `"single-active"`; single-active sets the ESI Label extcomm flag
///   and prevents receiver-side all-active aliasing ECMP for remote
///   single-active ES reachability.
/// - `originator_ip` — IP this PE uses as the Type 4 ES route's
///   originator address. Typically equals `evpn_instances[].local_vtep_ip`.
/// - `interface` — optional attachment-circuit link binding
///   (ADR-0085 decision 1). When set, the ES's drain state follows
///   that link's carrier (`IFF_LOWER_UP`): carrier loss drains the
///   ES immediately; a link absent from the kernel counts as down
///   (fail-closed). Unbound segments behave as before — drain only
///   via the ADR-0084 RPC.
/// - `recovery_delay_seconds` — hold-off after carrier returns before
///   the link drain is released (ADR-0085 decision 3). Default 30,
///   range `0..=3600`; the timer re-arms on every up edge, so a
///   flapping circuit stays drained until it holds carrier for the
///   full window. Only meaningful — and only accepted — together
///   with `interface`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EthernetSegmentConfig {
    /// 10-byte ESI in colon-separated hex (`XX:XX:XX:XX:XX:XX:XX:XX:XX:XX`),
    /// or `"auto-lacp"` to derive the RFC 7432 type 1 ESI from the LACP
    /// partner of the 802.3ad bond named by `interface`.
    pub esi: String,
    /// VNIs participating in this ES. Each must already be declared
    /// in `[[evpn_instances]]`.
    #[schemars(schema_with = "member_vnis_schema")]
    pub member_vnis: Vec<u32>,
    /// RFC 9785 DF preference. Default 32767.
    #[serde(default = "default_df_preference")]
    #[schemars(range(max = 65535))]
    pub df_preference: u32,
    /// DF algorithm string. Default `"default-modulo"`.
    #[serde(default = "default_df_algorithm")]
    #[schemars(extend("enum" = ["default-modulo", "highest-random-weight", "highest-preference", "lowest-preference"]))]
    pub df_algorithm: String,
    /// RFC 9785 Don't-Preempt (non-revertive DF). Default `false`. Only
    /// valid with `highest-preference` / `lowest-preference`.
    #[serde(default)]
    pub df_dont_preempt: bool,
    /// Redundancy mode string. Default `"all-active"`.
    #[serde(default = "default_redundancy_mode")]
    #[schemars(extend("enum" = ["all-active", "single-active"]))]
    pub redundancy_mode: String,
    /// Originator IP carried on the Type 4 ES route.
    pub originator_ip: String,
    /// ADR-0085 decision 1: name of the local attachment-circuit
    /// link whose carrier drives this ES's link drain. Optional —
    /// unbound segments are drained only via the ADR-0084 RPC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub interface: Option<String>,
    /// ADR-0085 decision 3: seconds to hold the link drain after
    /// carrier returns (default 30, range `0..=3600`). Rejected
    /// without `interface` — it has no meaning unbound.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[schemars(range(max = 3600))]
    pub recovery_delay_seconds: Option<u64>,
}

/// `[evpn_core_isolation]` (ADR-0140): hold the CE-facing links of
/// bound Ethernet Segments administratively down while this PE is
/// core-isolated, and at startup until EVPN has synced.
///
/// Opt-in. Enabling it gives rustbgpd ownership of the admin state of
/// every member of each bound bond (or the bound link itself). Accepted
/// only with at least one `[[ethernet_segments]]` entry that has an
/// `interface`, on Linux.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct EvpnCoreIsolationConfig {
    /// Take control of bound-segment link admin state. Default `false`.
    #[serde(default)]
    pub enabled: bool,
    /// Underlay uplink names. When set and every one lacks carrier, the
    /// PE is core-isolated even with EVPN sessions up. Optional.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    #[schemars(extend("default" = []))]
    pub uplinks: Vec<String>,
    /// Seconds EVPN must stay synced before a hold releases. Default 10,
    /// range `0..=3600`.
    #[serde(default = "default_core_isolation_hold_after_sync")]
    #[schemars(range(max = 3600))]
    pub hold_after_sync_seconds: u64,
    /// Seconds after daemon start (startup hold) or after the core
    /// returns (isolation hold) at which a hold releases even without
    /// EVPN sync, with a warning. Default 180, range `1..=3600`, and at
    /// least `hold_after_sync_seconds`.
    #[serde(default = "default_core_isolation_backstop")]
    #[schemars(range(min = 1, max = 3600))]
    pub backstop_seconds: u64,
}

/// ADR-0140 decision 3 default for `hold_after_sync_seconds`.
pub const DEFAULT_CORE_ISOLATION_HOLD_AFTER_SYNC_SECS: u64 = 10;
/// ADR-0140 decision 3 default for `backstop_seconds` (FRR's
/// `startup-delay` default).
pub const DEFAULT_CORE_ISOLATION_BACKSTOP_SECS: u64 = 180;

fn default_core_isolation_hold_after_sync() -> u64 {
    DEFAULT_CORE_ISOLATION_HOLD_AFTER_SYNC_SECS
}

fn default_core_isolation_backstop() -> u64 {
    DEFAULT_CORE_ISOLATION_BACKSTOP_SECS
}

/// RFC 9785 §3: the DF Election preference default MUST be 32767.
pub const DEFAULT_DF_PREFERENCE: u32 = 32_767;

fn default_df_preference() -> u32 {
    DEFAULT_DF_PREFERENCE
}

fn default_df_algorithm() -> String {
    "default-modulo".to_string()
}

fn default_redundancy_mode() -> String {
    "all-active".to_string()
}

/// Schema-only label for the configured address families accepted by
/// `families` and `required_families` on neighbors and peer groups.
struct ConfiguredFamilyLabel;

impl JsonSchema for ConfiguredFamilyLabel {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("ConfiguredFamilyLabel")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        let labels: Vec<&str> = rustbgpd_wire::CONFIGURED_FAMILIES
            .iter()
            .map(|&(label, _, _)| label)
            .collect();
        schemars::json_schema!({
            "type": "string",
            "enum": labels
        })
    }
}

/// Schema-only label for the two unicast families accepted by
/// `[[fib_tables]].families`.
struct FibTableFamilyLabel;

impl JsonSchema for FibTableFamilyLabel {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> Cow<'static, str> {
        Cow::Borrowed("FibTableFamilyLabel")
    }

    fn json_schema(_generator: &mut SchemaGenerator) -> Schema {
        schemars::json_schema!({
            "type": "string",
            "enum": ["ipv4_unicast", "ipv6_unicast"]
        })
    }
}

struct DiscardPathAttributeCode;

impl JsonSchema for DiscardPathAttributeCode {
    fn inline_schema() -> bool {
        true
    }

    fn schema_name() -> std::borrow::Cow<'static, str> {
        std::borrow::Cow::Borrowed("DiscardPathAttributeCode")
    }

    fn json_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
        // Codes 0 (reserved) and 1..=3 (protected) are contiguous below 4, so
        // the lowest accepted code is 4 (MED) and the remaining protected
        // codes stay in `not.enum`.
        let excluded: Vec<u8> = super::validation::PROTECTED_DISCARD_PATH_ATTRIBUTES
            .into_iter()
            .filter(|&code| code >= 4)
            .collect();
        schemars::json_schema!({
            "type": "integer",
            "format": "uint8",
            "minimum": 4,
            "maximum": 255,
            "not": {
                "enum": excluded
            }
        })
    }
}

fn member_vnis_schema(_generator: &mut schemars::SchemaGenerator) -> schemars::Schema {
    schemars::json_schema!({
        "type": "array",
        "minItems": 1,
        "items": {
            "type": "integer",
            "format": "uint32",
            "minimum": 1,
            "maximum": 16_777_215
        }
    })
}

/// JSON Schema for the TOML config file, pretty-printed with a trailing
/// newline. Emitted by `rustbgpd --dump-config-schema` and committed at
/// `docs/reference/rustbgpd.schema.json` (freshness-checked in `config::tests`).
pub fn config_json_schema() -> String {
    let schema = schemars::schema_for!(Config);
    let mut json = serde_json::to_string_pretty(&schema)
        .expect("config JSON Schema serialization cannot fail");
    json.push('\n');
    json
}

#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("failed to read config file: {0}")]
    Io(#[from] std::io::Error),
    #[error("failed to parse TOML: {0}")]
    Parse(#[from] toml::de::Error),
    #[error("invalid local ASN {value}: AS 0 is reserved (RFC 7607 section 2)")]
    InvalidLocalAsn { value: u32 },
    #[error("invalid router_id {value:?}: {reason}")]
    InvalidRouterId { value: String, reason: String },
    #[error("invalid global.unnumbered: {reason}")]
    InvalidUnnumbered { reason: String },
    #[error("invalid global.next_hop_tracking: {reason}")]
    InvalidNextHopTracking { reason: String },
    #[error("invalid global.listen_addresses: {reason}")]
    InvalidListenAddresses { reason: String },
    #[error("invalid neighbor address {value:?}: {reason}")]
    InvalidNeighborAddress { value: String, reason: String },
    #[error("invalid neighbor config for {}: {field}: {reason}", .address.escape_debug())]
    InvalidNeighborConfig {
        address: String,
        field: String,
        reason: String,
    },
    #[error("invalid global.telemetry.prometheus_addr {value:?}: {reason}")]
    InvalidPrometheusAddr { value: String, reason: String },
    #[error("invalid gRPC config: {reason}")]
    InvalidGrpcConfig { reason: String },
    #[error("invalid hold_time {value}: must be 0 or >= 3")]
    InvalidHoldTime { value: u16 },
    #[error("invalid min_hold_time {value}: must be between 3 and 65535")]
    InvalidMinHoldTime { value: u16 },
    #[error(
        "invalid min_hold_time {minimum}: effective hold_time {hold_time} must be non-zero and at least min_hold_time"
    )]
    InvalidMinHoldTimeForHoldTime { minimum: u16, hold_time: u16 },
    #[error(
        "invalid send_hold_time {value}: must be 0 (disabled) or greater than hold_time \
         {hold_time} (RFC 9687 §4.4)"
    )]
    InvalidSendHoldTime { value: u32, hold_time: u16 },
    #[error(
        "invalid slow_peer_threshold_pct {value}: must be between 1 and 100 \
         (percent of the outbound writer buffer)"
    )]
    InvalidSlowPeerThreshold { value: u8 },
    #[error("invalid policy entry: {reason}")]
    InvalidPolicyEntry { reason: String },
    /// Structural chain overflow is distinct from unresolved references so
    /// registry reloads cannot mistake it for a tolerated orphaned dynamic peer.
    #[error("policy chain too large: {reason}")]
    PolicyChainTooLarge { reason: String },
    #[error("invalid local_address {value:?}: {reason}")]
    InvalidLocalAddress { value: String, reason: String },
    #[error("invalid local_ipv6_nexthop {value:?}: {reason}")]
    InvalidLocalIpv6Nexthop { value: String, reason: String },
    #[error("invalid graceful restart config: {reason}")]
    InvalidGrConfig { reason: String },
    #[error("invalid route reflector config: {reason}")]
    InvalidRrConfig { reason: String },
    #[error("invalid route server config: {reason}")]
    InvalidRouteServerConfig { reason: String },
    #[error("invalid global.runtime_state_dir {value:?}: {reason}")]
    InvalidRuntimeStateDir { value: String, reason: String },
    #[error("invalid BLACKHOLE discard limits: {reason}")]
    InvalidBlackholeDiscardLimits { reason: String },
    #[error("invalid inbound_admission config: {reason}")]
    InvalidInboundAdmissionConfig { reason: String },
    #[error("invalid RPKI config: {reason}")]
    InvalidRpkiConfig { reason: String },
    #[error("undefined policy {name:?} referenced in {context}")]
    UndefinedPolicy { name: String, context: String },
    #[error("{}", match context {
        Some(context) => format!("{context}: undefined peer_group {name:?}"),
        None => format!("undefined peer_group {name:?}"),
    })]
    UndefinedPeerGroup {
        name: String,
        context: Option<String>,
    },
    /// `context` names the policy statement and ends with `: `.
    #[error("{context}undefined neighbor set {name:?}")]
    UndefinedNeighborSet { name: String, context: String },
    #[error("invalid neighbor set: {reason}")]
    InvalidNeighborSet { reason: String },
    #[error("invalid BMP collector config: {reason}")]
    InvalidBmpCollector { reason: String },
    #[error("invalid gNMI dial-out config: {reason}")]
    InvalidGnmiDialout { reason: String },
    #[error("invalid MRT config: {reason}")]
    InvalidMrtConfig { reason: String },
    #[error("invalid remove_private_as config: {reason}")]
    InvalidRemovePrivateAs { reason: String },
    #[error("invalid orr_vantage config: {reason}")]
    InvalidOrrVantage { reason: String },
    #[error("invalid log_level {value:?}: expected error, warn, info, debug, or trace")]
    InvalidLogLevel { value: String },
    #[error("invalid dynamic neighbor config: {reason}")]
    InvalidDynamicNeighbor { reason: String },
    #[error("invalid EVPN instance config: {reason}")]
    InvalidEvpnInstance { reason: String },
    #[error("invalid Ethernet Segment config: {reason}")]
    InvalidEthernetSegment { reason: String },
    #[error("invalid [evpn_core_isolation] config: {reason}")]
    InvalidEvpnCoreIsolation { reason: String },
    #[error("invalid EVPN IP-VRF config: {reason}")]
    InvalidEvpnIpVrf { reason: String },
    #[error("invalid managed netdev config: {reason}")]
    InvalidManagedNetdev { reason: String },
    #[error("invalid FIB table config: {reason}")]
    InvalidFibTable { reason: String },
    #[error("invalid VRF config: {reason}")]
    InvalidVrf { reason: String },
    #[error("invalid SRv6 config: {reason}")]
    InvalidSrv6 { reason: String },
    #[error("invalid networks: {reason}")]
    InvalidNetworks { reason: String },
    #[error("invalid BFD config: {reason}")]
    InvalidBfd { reason: String },
    #[error("rpol policy file {path:?}: {reason}")]
    InvalidRpolFile { path: String, reason: String },
}
