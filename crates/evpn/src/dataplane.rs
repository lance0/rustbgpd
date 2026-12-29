//! Dataplane intent and report types — Gate 7b boundary.
//!
//! The daemon publishes [`DataplaneIntent`] snapshots to the Linux
//! dataplane crate (`crates/evpn-linux`) over a
//! `tokio::sync::watch::Sender<Arc<DataplaneIntent>>`. The dataplane
//! actor reconciles its kernel state toward each received snapshot and
//! returns [`DataplaneReport`] values describing what was applied or
//! failed against the corresponding `intent_generation`.
//!
//! These types live in `crates/evpn` rather than `crates/evpn-linux`
//! deliberately — see ADR-0054 §1 / §2 — so that:
//!
//! - Kernel-independent code can construct and test intents without compiling
//!   netlink; this portability does not imply non-Linux daemon support.
//! - A future RR-only feature flag can drop `rustbgpd-evpn-linux`
//!   entirely while leaving the intent surface untouched.
//! - The diff and projection unit tests run with no Linux dependencies.
//!
//! ## Reference
//!
//! - ADR-0054 §2 (snapshot/watch input)
//! - ADR-0054 §8 (failures surface as status, not domain mutation)

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::sync::Arc;

use crate::ip_vrf::{IpVrfId, IpVrfStatus, IpVrfTable};
use crate::mac::{MacAddress, RemoteMacTable};
use crate::{DfRole, EvpnInstanceId, EvpnInstanceTable, ManagedNetdevStatus, ManagedNetdevTable};
use rustbgpd_wire::{EthernetSegmentIdentifier, EthernetTagId};

/// Complete desired-state snapshot fed to the Linux dataplane.
///
/// The `generation` counter is the daemon's monotonic publish counter.
/// The dataplane echoes it back on [`DataplaneReport::intent_generation`]
/// so the daemon can correlate "I sent gen N" with "Linux applied/failed
/// gen N" without timestamp guesswork.
///
/// `instances`, `remote_macs`, `bum_enforcement`, `ip_vrfs`, and
/// `remote_ip_prefixes` and `managed_netdevs` are `Arc` so the daemon can re-publish a
/// near-identical snapshot (e.g., only the [`RemoteMacTable`]
/// changed) without cloning the full instance / VRF tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataplaneIntent {
    /// Daemon-side monotonic counter. Strictly increases.
    pub generation: u64,
    /// Desired EVPN instance set on this VTEP.
    pub instances: Arc<EvpnInstanceTable>,
    /// Desired remote-MAC programming for the kernel FDB.
    pub remote_macs: Arc<RemoteMacTable>,
    /// Desired BUM forwarding role per `(ESI, VNI)`. Gate 8b's first
    /// dataplane slice consumes this as an observable enforcement
    /// intent only: the Linux actor resolves bridge / VXLAN / CE-port
    /// identity and reports the plan, but does not mutate kernel
    /// filters until the concrete primitive is selected.
    pub bum_enforcement: Arc<BumEnforcementTable>,
    /// Desired IP-VRF set on this VTEP (Gate 9, ADR-0058). Empty for
    /// any deployment without `[[evpn_ip_vrfs]]` config blocks; the
    /// Linux dataplane short-circuits its `probe_ip_vrfs` netlink dump
    /// when this is empty, so RR-only and L2-only deployments incur
    /// zero added cost.
    pub ip_vrfs: Arc<IpVrfTable>,
    /// Desired remote IP-prefix installs per `(IpVrfId, prefix)`
    /// (Gate 9 slice 6c). The supervisor projects received Type 5
    /// routes through `crate::ip_vrf::project_ip_prefix_routes` once
    /// per pass and re-publishes the resulting
    /// [`crate::ip_vrf::RemoteIpPrefixTable`] here. The Linux
    /// reconciler turns each `RemoteIpPrefixEntry` into a kernel
    /// route + L3VXLAN neighbor + L3VXLAN FDB triple, with
    /// refcounting on `(IpVrfId, vtep_ip, router_mac)` so the
    /// shared L2 resolution objects survive while any installed
    /// prefix still needs them. Empty when no `[[evpn_ip_vrfs]]`
    /// are configured.
    pub remote_ip_prefixes: Arc<crate::ip_vrf::RemoteIpPrefixTable>,
    /// Desired ADR-0091 managed netdev state. Empty by default;
    /// bridge lifecycle remains opt-in and restart-required.
    pub managed_netdevs: Arc<ManagedNetdevTable>,
}

impl DataplaneIntent {
    /// Construct an empty intent at generation 0. Suitable as the
    /// initial value of a `watch` channel before the first real
    /// publish lands.
    #[must_use]
    pub fn empty() -> Self {
        Self {
            generation: 0,
            instances: Arc::new(EvpnInstanceTable::new()),
            remote_macs: Arc::new(RemoteMacTable::new()),
            bum_enforcement: Arc::new(BumEnforcementTable::new()),
            ip_vrfs: Arc::new(IpVrfTable::new()),
            remote_ip_prefixes: Arc::new(crate::ip_vrf::RemoteIpPrefixTable::new()),
            managed_netdevs: Arc::new(ManagedNetdevTable::new()),
        }
    }
}

/// Desired forwarding action derived from the local DF role.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum BumForwardingAction {
    /// Local PE is DF for the segment/VNI and may forward BUM toward
    /// the CE-facing side.
    Allow,
    /// Local PE is Non-DF for the segment/VNI and must suppress BUM
    /// toward the CE-facing side once Gate 8b kernel enforcement lands.
    Suppress,
}

impl BumForwardingAction {
    /// Derive the dataplane action from the DF role.
    #[must_use]
    pub const fn from_df_role(role: DfRole) -> Self {
        match role {
            DfRole::Df => Self::Allow,
            DfRole::NonDf => Self::Suppress,
        }
    }

    /// Lowercase string for logs / future CLI output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Allow => "allow",
            Self::Suppress => "suppress",
        }
    }
}

/// Stable key for one BUM-enforcement row.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BumEnforcementKey {
    /// Ethernet Segment the role applies to.
    pub esi: EthernetSegmentIdentifier,
    /// Member VNI the role applies to.
    pub vni: EvpnInstanceId,
}

/// One desired BUM-enforcement row from the daemon to the dataplane.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BumEnforcementEntry {
    /// Ethernet Segment the role applies to.
    pub esi: EthernetSegmentIdentifier,
    /// Member VNI the role applies to.
    pub vni: EvpnInstanceId,
    /// Local PE's DF role for `(esi, vni)`.
    pub role: DfRole,
    /// Desired forwarding action derived from [`Self::role`].
    pub action: BumForwardingAction,
    /// Operator-configured bridge name for the VNI. The Linux
    /// dataplane resolves this into VXLAN + CE-facing port identity
    /// at reconcile time.
    pub bridge: String,
    /// The segment's `interface`, by kernel link name. The row covers that
    /// port alone if it is a port of [`Self::bridge`], and otherwise every
    /// CE-facing port of the bridge.
    pub port: Option<String>,
    /// The segment is drained. Its row gives way on a port where another
    /// segment forwards.
    pub drained: bool,
}

/// Desired whole-port attachment-circuit gate for one single-active
/// Ethernet Segment (the "single-active non-DF full AC blocking"
/// ROADMAP item; ADR-0085 follow-on).
///
/// RFC 7432 §14.1.1: in single-active redundancy mode the non-DF PE
/// must block **all** traffic on the segment attachment circuit —
/// known unicast included — not just the BUM classes the
/// [`BumForwardingAction`] flood flags cover. The kernel primitive is
/// the bridge-port STP state (`IFLA_BRPORT_STATE`):
/// `BR_STATE_DISABLED` blocks every frame through the port,
/// `BR_STATE_FORWARDING` restores it. The state is **per port**, not
/// per VLAN, which is why the daemon only requests `Blocked` when
/// this PE is non-DF for *every* member VNI of the ES (see
/// [`AcGateState::MixedRoles`]).
///
/// Rows exist only for single-active segments **with** an
/// ADR-0085 `interface` binding — the binding is what gives the
/// daemon the AC port handle. All-active segments never get a row
/// (every member PE forwards known unicast by design), and unbound
/// single-active segments cannot be gated (no port handle; the BUM
/// flood flags remain the only enforcement).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AcGateState {
    /// Non-DF for every member VNI of the ES (or the ES is drained):
    /// block the whole AC port (`BR_STATE_DISABLED`).
    Blocked,
    /// DF for every member VNI: the AC port forwards
    /// (`BR_STATE_FORWARDING`).
    Forwarding,
    /// RFC 8584 service carving split the DF roles across the ES's
    /// member VNIs (DF for some, non-DF for others). A port-level
    /// block would break the VNIs this PE *is* DF for, so the port
    /// is left forwarding. Linux BUM flags are also port-wide, so a
    /// shared trunk can flood on a non-DF VLAN. This is visible via the
    /// `evpn_es_ac_gate` gauge and a structured warning.
    MixedRoles,
}

impl AcGateState {
    /// `true` when the desired kernel port state is
    /// `BR_STATE_DISABLED`. `MixedRoles` resolves to forwarding —
    /// the partial-enforcement fallback.
    #[must_use]
    pub const fn is_blocked(self) -> bool {
        matches!(self, Self::Blocked)
    }

    /// Gauge / log label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Blocked => "blocked",
            Self::Forwarding => "forwarding",
            Self::MixedRoles => "mixed-roles",
        }
    }
}

/// One desired AC-gate row: the bound attachment-circuit link of a
/// single-active ES plus the role-derived gate state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcGateEntry {
    /// Ethernet Segment the gate belongs to.
    pub esi: EthernetSegmentIdentifier,
    /// ADR-0085 `interface` binding — the AC port, by kernel link
    /// name. The Linux dataplane resolves it to an ifindex at
    /// reconcile time (names are the operator contract; ifindexes
    /// can be reused).
    pub interface: String,
    /// Desired gate state derived from redundancy mode × per-VNI DF
    /// roles × drain state.
    pub state: AcGateState,
}

/// Complete desired BUM-enforcement table, plus the single-active
/// AC-gate rows that ride the same segment-actor → dataplane flow
/// (both derive from the same per-ES DF-role state, so one snapshot
/// publishes both).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BumEnforcementTable {
    entries: BTreeMap<BumEnforcementKey, BumEnforcementEntry>,
    ac_gates: BTreeMap<EthernetSegmentIdentifier, AcGateEntry>,
}

impl BumEnforcementTable {
    /// Empty table.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or replace one `(ESI, VNI)` row, without a port and not drained.
    /// The caller can set both on the returned row.
    pub fn insert(
        &mut self,
        esi: EthernetSegmentIdentifier,
        vni: EvpnInstanceId,
        role: DfRole,
        bridge: String,
    ) -> &mut BumEnforcementEntry {
        let entry = BumEnforcementEntry {
            esi,
            vni,
            role,
            action: BumForwardingAction::from_df_role(role),
            bridge,
            port: None,
            drained: false,
        };
        self.entries
            .entry(BumEnforcementKey { esi, vni })
            .insert_entry(entry)
            .into_mut()
    }

    /// Number of rows.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// `true` when there are no rows.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Look up one row.
    #[must_use]
    pub fn get(
        &self,
        esi: EthernetSegmentIdentifier,
        vni: EvpnInstanceId,
    ) -> Option<&BumEnforcementEntry> {
        self.entries.get(&BumEnforcementKey { esi, vni })
    }

    /// Iterate rows in deterministic `(ESI, VNI)` order.
    pub fn iter(&self) -> impl Iterator<Item = &BumEnforcementEntry> {
        self.entries.values()
    }

    /// Insert or replace the AC-gate row for one ES.
    pub fn set_ac_gate(
        &mut self,
        esi: EthernetSegmentIdentifier,
        interface: String,
        state: AcGateState,
    ) {
        self.ac_gates.insert(
            esi,
            AcGateEntry {
                esi,
                interface,
                state,
            },
        );
    }

    /// Look up the AC-gate row for one ES.
    #[must_use]
    pub fn ac_gate(&self, esi: EthernetSegmentIdentifier) -> Option<&AcGateEntry> {
        self.ac_gates.get(&esi)
    }

    /// Iterate AC-gate rows in deterministic ESI order.
    pub fn ac_gates(&self) -> impl Iterator<Item = &AcGateEntry> {
        self.ac_gates.values()
    }

    /// Number of AC-gate rows.
    #[must_use]
    pub fn ac_gates_len(&self) -> usize {
        self.ac_gates.len()
    }
}

/// ADR-0085 decision 5: per-`(ESI, VNI)` same-ESI local-bias
/// eligibility snapshot.
///
/// Published by the daemon's segment actor — the one owner of both
/// the redundancy mode and the per-`(ESI, VNI)` DF role — composed
/// with attachment-circuit health (interface binding + drain state).
/// A pair is present exactly when a remote MAC/MAC-IP route for that
/// `(ESI, VNI)` must NOT program a remote FDB row on this PE: the
/// local attachment circuit is healthy and this PE is entitled to
/// forward on it, so the local AC is the correct egress (RFC 7432
/// §15.1 — same-ES reachability is not mobility).
///
/// Consumed by the dataplane supervisor's remote-MAC projection as a
/// pure input: a bias-eligible route simply does not exist in the
/// desired remote-FDB state, so the table feeds the projection
/// rather than riding [`DataplaneIntent`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SameEsiBiasTable {
    eligible: std::collections::BTreeSet<(EthernetSegmentIdentifier, EvpnInstanceId)>,
    interfaces: std::collections::BTreeMap<EthernetSegmentIdentifier, String>,
}

impl SameEsiBiasTable {
    /// Empty table: no segment is bias-eligible, today's projection
    /// behavior applies everywhere.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Mark one `(ESI, VNI)` pair bias-eligible.
    pub fn insert(&mut self, esi: EthernetSegmentIdentifier, vni: EvpnInstanceId) {
        self.eligible.insert((esi, vni));
    }

    /// Bind the local attachment used for peer-synchronized forwarding.
    /// Eligibility remains controlled independently by health and DF role.
    pub fn bind_interface(&mut self, esi: EthernetSegmentIdentifier, interface: String) {
        self.interfaces.insert(esi, interface);
    }

    /// Local attachment for an eligible pair, absent while drained or unbound.
    #[must_use]
    pub fn bound_interface(
        &self,
        esi: EthernetSegmentIdentifier,
        vni: EvpnInstanceId,
    ) -> Option<&str> {
        self.is_eligible(esi, vni)
            .then(|| self.interfaces.get(&esi).map(String::as_str))
            .flatten()
    }

    /// Whether remote MAC/MAC-IP routes for `(esi, vni)` are biased
    /// to the local attachment circuit (suppressed from remote-FDB
    /// intent).
    #[must_use]
    pub fn is_eligible(&self, esi: EthernetSegmentIdentifier, vni: EvpnInstanceId) -> bool {
        self.eligible.contains(&(esi, vni))
    }

    /// Number of bias-eligible `(ESI, VNI)` pairs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.eligible.len()
    }

    /// `true` when no pair is bias-eligible.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.eligible.is_empty()
    }

    /// Iterate eligible pairs in deterministic `(ESI, VNI)` order.
    pub fn iter(&self) -> impl Iterator<Item = &(EthernetSegmentIdentifier, EvpnInstanceId)> {
        self.eligible.iter()
    }
}

/// Readiness of one BUM-enforcement row after the Linux dataplane
/// resolves it against current link inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BumEnforcementReadiness {
    /// Bridge, VXLAN port, and CE-facing port identity are known.
    Ready,
    /// The row cannot be enforced yet; reason is operator-facing.
    NotReady {
        /// Human-readable reason.
        reason: String,
    },
}

/// Observable BUM-enforcement plan/status row emitted in
/// [`DataplaneReport`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BumEnforcementStatus {
    /// Ethernet Segment the row applies to.
    pub esi: EthernetSegmentIdentifier,
    /// Member VNI the row applies to.
    pub vni: EvpnInstanceId,
    /// Local PE's DF role.
    pub role: DfRole,
    /// Desired forwarding action.
    pub action: BumForwardingAction,
    /// Operator-configured bridge name.
    pub bridge: String,
    /// VXLAN port resolved for this VNI, even if a CE port cannot
    /// enforce the requested action.
    pub vxlan_ifindex: Option<u32>,
    /// CE-facing ports where the row applies. A trunk that must flood for
    /// another VLAN is left out of a row that suppresses.
    pub ce_port_ifindexes: Vec<u32>,
    /// Whether the row can be enforced on all its intended ports.
    pub readiness: BumEnforcementReadiness,
}

/// Result of a single reconcile pass.
///
/// A report is emitted after every reconcile, including no-op passes
/// where `applied` and `failed` are empty — that's the heartbeat the
/// daemon uses to verify the actor is healthy. `instance_status` and
/// the matching `instance_definitions` are re-emitted on every report so
/// subscribers don't need to track transitions themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataplaneReport {
    /// Echoes [`DataplaneIntent::generation`] of the snapshot this
    /// pass acted on.
    pub intent_generation: u64,
    /// Dataplane actor's own monotonic reconcile-pass counter, useful
    /// for metrics and debugging when many reports map to the same
    /// `intent_generation` (e.g., periodic-dump-driven re-reconciles).
    pub reconcile_generation: u64,
    /// One status row per instance in the desired snapshot.
    pub instance_status: Vec<InstanceDataplaneStatus>,
    /// The configured L2 EVPN instance definitions for this pass.
    ///
    /// Mirrors [`Self::ip_vrf_definitions`]: `instance_status` rows were
    /// built from this table, so consumers must compare it with their
    /// current model before joining a row by VNI or attributing an apply
    /// failure to a live definition.
    pub instance_definitions: Arc<EvpnInstanceTable>,
    /// Successfully-applied operations from this pass.
    pub applied: Vec<AppliedOp>,
    /// Operations that failed and are queued for retry.
    pub failed: Vec<FailedOp>,
    /// Still-current L2 apply failures, including operations suppressed or
    /// deferred on this pass, and L3 writes that the kernel refuses (kind
    /// `l3`, under the L3VNI). None identifies host-wide operations.
    pub current_apply_failures:
        std::collections::BTreeMap<(Option<EvpnInstanceId>, &'static str, &'static str), u64>,
    /// Host-wide L2 failures (BUM, AC, managed netdev), independent of EVI rows.
    pub unscoped_apply_failures: CurrentApplyFailureSummary,
    /// Observable Gate 8b BUM-enforcement plan. The first Gate 8b
    /// slice reports what would be enforced, but intentionally does
    /// not mutate kernel filters.
    pub bum_enforcement: Vec<BumEnforcementStatus>,
    /// One status row per configured IP-VRF in the desired snapshot
    /// (Gate 9, ADR-0058). Empty when no `[[evpn_ip_vrfs]]` are
    /// configured. Re-emitted on every report so the gRPC / CLI
    /// surfaces don't need to track transitions themselves.
    pub ip_vrf_status: Vec<IpVrfDataplaneStatus>,
    /// The configured IP-VRF definitions for this pass. Unlike
    /// `ip_vrf_status`, this includes a VRF whose readiness verdict could not
    /// be read or was invalidated by an edit; consumers that need names and
    /// the set of live VRFs read this table.
    pub ip_vrf_definitions: std::sync::Arc<crate::ip_vrf::IpVrfTable>,
    /// Per-IP-VRF kernel-route observation snapshot for this pass
    /// (Gate 9 slice 6a). `Some(empty)` when no `[[evpn_ip_vrfs]]`
    /// are configured (success, zero observations); `None` when the
    /// underlying kernel dump failed transiently and the daemon
    /// should preserve its last-known observation snapshot rather
    /// than treat the field as authoritative.
    ///
    /// ADR-0054 §6 motivates the distinction: the level-triggered
    /// reconciler must not advance state on a netlink failure —
    /// otherwise the L3 originator would interpret a transient dump
    /// failure as "kernel has no routes" and withdraw every
    /// currently-originated Type 5.
    pub ip_vrf_routes: Option<crate::ip_vrf::IpVrfRouteDump>,
    /// Currently-installed remote Type 5 route count per IP-VRF
    /// (Gate 9 slice 6c). Updated on every reconcile pass from the
    /// L3 reconciler's `l3_owned.routes` map. Empty when no
    /// `[[evpn_ip_vrfs]]` are configured. The daemon mirrors this
    /// onto a `tokio::sync::watch` channel so the gRPC
    /// `IpVrfState.installed_routes_count` field reads it
    /// lock-free.
    pub ip_vrf_installed_routes: std::collections::HashMap<IpVrfId, u32>,
    /// Current Linux-writer remote Type 5 install-policy drops by
    /// bounded `(vrf, reason)` labels. These are post-projection
    /// suppressions: the Type 5 resolved to a desired IP-VRF prefix,
    /// but the L3 writer refused the kernel install shape (for
    /// example, an all-active target set with fewer than two
    /// candidates). The daemon mirrors this into Prometheus alongside
    /// projection drops.
    pub ip_vrf_install_drop_counts: std::collections::BTreeMap<(String, String), u64>,
    /// Latest owned ADR-0059 FDB nexthop-group state. Empty / zeroed
    /// when no FDB-NHG rows are installed or when the Linux dataplane
    /// actor is not running (RR-only deployments).
    pub fdb_nexthops: FdbNexthopDataplaneStatus,
    /// Per-report deltas for ADR-0059 FDB-NHG drift-recovery /
    /// cleanup events. The daemon consumes these deltas into
    /// Prometheus counters; each report carries only events since the
    /// prior report.
    pub fdb_nhg_drift_counters: FdbNhgDriftCounters,
    /// Per-report deltas for the ADR-0079 L3 adoption sweep —
    /// crash-leftover VRF routes / L3 neighbors / L3VXLAN FDB rows
    /// adopted at startup and reaped after the deferral. Same
    /// drain-into-Prometheus contract as `fdb_nhg_drift_counters`.
    pub l3_adoption_counters: L3AdoptionCounters,
    /// Per-report deltas for the ADR-0083 single-active backup-path
    /// failover events (group swaps + ordered teardowns). Same
    /// drain-into-Prometheus contract as `fdb_nhg_drift_counters`.
    pub single_active_counters: SingleActiveCounters,
    /// Per-report deltas for foreign-state ownership protection:
    /// replaces blocked because a foreign row holds the exact key,
    /// deletes skipped because the live row is no longer ours, and
    /// owned keys relinquished after a foreign writer took them over.
    /// Same drain-into-Prometheus contract as
    /// `fdb_nhg_drift_counters`.
    pub foreign_state_counters: ForeignStateCounters,
    /// ADR-0091 managed-netdev desired/observed status rows. Rows are
    /// produced only when `[managed_netdevs]` is configured (a desired
    /// bridge row, or an owner token under which observed rustbgpd
    /// ownership stamps can be reported as orphaned/unsafe). Always
    /// empty when `[managed_netdevs]` is absent — observed ownership
    /// stamps alone never populate this field.
    pub managed_netdevs: Vec<ManagedNetdevStatus>,
}

/// Still-current host-wide apply failures from the reconcile actor.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CurrentApplyFailureSummary {
    pub count: u64,
    pub latest_permanent_error: Option<String>,
}

/// Per-report deltas for FDB-NHG drift recovery and stale-NHID
/// cleanup (ADR-0059), plus the ADR-0079 single-dst FDB
/// crash-restart adoption sweep.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct FdbNhgDriftCounters {
    /// Per-VTEP member nexthops repaired by drift recovery.
    pub members_repaired: u64,
    /// FDB nexthop groups re-created or replaced by drift recovery.
    pub groups_replaced: u64,
    /// Adopted / unreferenced rustbgpd-tagged nexthops cleaned up.
    pub orphans_cleaned: u64,
    /// Permanent drift-dump failures that latched drift recovery off.
    pub drift_disabled: u64,
    /// Single-dst `extern_learn` FDB rows adopted at startup from a
    /// previous daemon lifetime (ADR-0079).
    pub single_dst_adopted: u64,
    /// Adopted single-dst FDB rows reaped after the deferral because
    /// no EVPN route re-claimed them (ADR-0079).
    pub single_dst_reaped: u64,
    /// Nexthop reference checks that failed or timed out; cleanup was
    /// put off until a complete check succeeds.
    pub census_deferred: u64,
    /// L3VXLAN Router-MAC FDB rows (group-backed or single-destination)
    /// repaired after kernel drift.
    pub l3_fdb_repaired: u64,
}

/// Per-report deltas for the ADR-0079 EVPN L3 crash-restart adoption
/// sweep: kernel VRF routes, L3 neighbors, and L3VXLAN FDB rows that
/// carry our ownership markers but whose in-memory owned state died
/// with a previous process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct L3AdoptionCounters {
    /// `proto bgp` + onlink routes in configured IP-VRF tables adopted
    /// from a previous daemon lifetime.
    pub routes_adopted: u64,
    /// Adopted VRF routes reaped after the deferral because no Type 5
    /// re-claimed them.
    pub routes_reaped: u64,
    /// `NUD_PERMANENT` + `extern_learn` L3 neighbors on managed
    /// L3VXLAN devices adopted from a previous daemon lifetime.
    pub neighbors_adopted: u64,
    /// Adopted L3 neighbors reaped after the deferral.
    pub neighbors_reaped: u64,
    /// `extern_learn` L3VXLAN FDB rows adopted from a previous daemon
    /// lifetime.
    pub l3vxlan_fdb_adopted: u64,
    /// Adopted L3VXLAN FDB rows reaped after the deferral.
    pub l3vxlan_fdb_reaped: u64,
}

/// Per-report deltas for foreign-state ownership protection on the
/// L2 FDB and Gate 9 L3 write paths (routes / neighbors / L3VXLAN
/// FDB): the reconciler must never `replace` over — or delete — a
/// same-key kernel row it does not own, and must stop claiming a key
/// another writer took over.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ForeignStateCounters {
    /// Install / replace operations withheld because an exact-key
    /// foreign kernel row exists (fail closed; retried level-triggered
    /// once the foreign row goes away).
    pub replaces_blocked: u64,
    /// Delete operations skipped during withdrawal / `NotReady` drain /
    /// shutdown because the live kernel row under the key is no
    /// longer ours (a foreign row must survive our teardown).
    pub deletes_skipped: u64,
    /// Owned keys dropped from the in-memory owned state because a
    /// live snapshot showed a foreign row had replaced ours.
    pub owned_relinquished: u64,
    /// LAN-290: kernel nexthop objects found inside a
    /// rustbgpd-reserved NHID range whose shape does not match
    /// anything rustbgpd writes — a co-resident netlink writer
    /// violated the reserved-range contract. Each conflicting ID is
    /// counted once (on first sight) and quarantined: reserved in the
    /// allocator, excluded from adoption and from every reap/delete
    /// path.
    pub nhid_range_conflicts: u64,
}

/// Per-report deltas for ADR-0083 single-active backup-path failover
/// events.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SingleActiveCounters {
    /// Single-active FDB nexthop groups whose one-member membership
    /// was atomically swapped to a different PE (the EAD-per-ES
    /// mass-withdraw reinterpreted as a local repair — one
    /// `NLM_F_REPLACE` retargeting every MAC behind the group).
    pub backup_swaps: u64,
    /// Single-active groups torn down with their MAC rows (rows
    /// removed first, group deleted after — never-through-empty).
    /// Covers both the eligible-set-emptied mass-withdraw flush and
    /// the degrade-to-single-dst row-shape conversion; both end the
    /// group's indirection.
    pub teardowns: u64,
}

/// Operator-facing summary of owned ADR-0059 FDB nexthop-group state.
///
/// This is intentionally a compact report shape, not a full kernel
/// dump. The Linux reconciler owns the allocator, group refcounts, and
/// stale-adoption bookkeeping; the daemon and gRPC layers only need a
/// stable snapshot that helps operators answer "what does rustbgpd
/// think it owns?" without shelling out to `ip nexthop show`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FdbNexthopDataplaneStatus {
    /// One row per owned FDB nexthop group.
    pub groups: Vec<FdbNexthopGroupStatus>,
    /// Count of rustbgpd-tagged L2 FDB-NHG kernel nexthops discovered
    /// during startup adoption / drift recovery but not yet associated
    /// with a live owned group. These are retained or cleaned by the
    /// reconciler depending on current kernel FDB references.
    pub orphan_nexthops_count: u32,
    /// Count of L2 FDB-NHG tagged nexthop IDs queued for cleanup (held by
    /// a kernel reference, awaiting retry after a failed delete, or newly
    /// retired).
    pub pending_delete_count: u32,
    /// Subset of `pending_delete_count` confirmed held by a live kernel
    /// reference and checked again every 60 seconds.
    pub pending_delete_held_count: u32,
    /// Subset of `pending_delete_count` whose kernel delete failed
    /// transiently and retries on each reconcile pass.
    pub pending_delete_failed_count: u32,
    /// L3 (all-active Type 5) counterpart of `orphan_nexthops_count`.
    pub l3_orphan_nexthops_count: u32,
    /// L3 (all-active Type 5) counterpart of `pending_delete_count`.
    pub l3_pending_delete_count: u32,
    /// L3 counterpart of `pending_delete_held_count`.
    pub l3_pending_delete_held_count: u32,
    /// L3 counterpart of `pending_delete_failed_count`.
    pub l3_pending_delete_failed_count: u32,
    /// `true` when steady-state `RTM_GETNEXTHOP` drift recovery was
    /// disabled for this daemon instance after a permanent dump
    /// failure. Normal FDB-NHG apply paths can still work.
    pub drift_recovery_disabled: bool,
}

/// One owned FDB nexthop group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdbNexthopGroupStatus {
    /// VNI that scoped the Linux-owned alias group.
    pub vni: EvpnInstanceId,
    /// Ethernet Segment Identifier for this alias group.
    pub esi: EthernetSegmentIdentifier,
    /// Ethernet Tag carried by the aliasing control-plane key.
    pub ethernet_tag: EthernetTagId,
    /// Kernel nexthop group ID (`NHG_TAG | bitmap_id`).
    pub group_id: u32,
    /// Canonical member set, rendered with the per-VTEP kernel NHID.
    pub members: Vec<FdbNexthopMemberStatus>,
    /// MACs whose FDB rows currently reference `group_id`.
    pub ref_macs: Vec<MacAddress>,
}

/// One per-VTEP member of an FDB nexthop group.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FdbNexthopMemberStatus {
    /// Remote VTEP gateway address.
    pub gateway: IpAddr,
    /// Kernel per-VTEP nexthop ID (`VTEP_NH_TAG | bitmap_id`).
    pub nexthop_id: u32,
}

/// Per-instance status emitted alongside every report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstanceDataplaneStatus {
    /// VNI this row describes.
    pub vni: EvpnInstanceId,
    /// Coarse-grained state.
    pub state: InstanceState,
    /// Optional human-readable explanation. Populated for `NotReady`
    /// states; empty for `Ready` and `Unbound`.
    pub message: Option<String>,
    /// Linux bridge MAC address if known. `Some` only when the
    /// bridge and VXLAN binding passed its probe, also if the row is
    /// `NotReady` for a BUM enforcement failure alone. `None` if the
    /// binding is not ready, for `Unbound` rows, or when the
    /// bridge has no link-layer address attached. Surfaced through
    /// the report (rather than reaching into the dataplane's
    /// `LinkCache`) so the SVI-MAC origination path stays on the
    /// ADR-0054 §1 boundary — Linux observes, daemon decides.
    pub bridge_mac: Option<MacAddress>,
    /// Number of still-current L2 apply failures attributed to this VNI.
    pub current_apply_failure_count: u64,
    /// Latest still-current permanent apply error, bounded for display.
    pub latest_permanent_apply_error: Option<String>,
}

/// Point-in-time L2 instance readiness rows and the definitions they describe.
///
/// The daemon mirrors `DataplaneReport.instance_status` and
/// `DataplaneReport.instance_definitions` together on one watch channel so
/// readers cannot pair rows with a different model revision.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct InstanceStatusSnapshot {
    /// Latest per-instance status rows.
    pub statuses: Vec<InstanceDataplaneStatus>,
    /// Configured instance definitions the rows were produced for.
    pub definitions: Arc<EvpnInstanceTable>,
}

/// Coarse-grained per-instance dataplane state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstanceState {
    /// All probe checks passed; remote MACs for this instance are
    /// being reconciled into the kernel FDB.
    Ready,
    /// The configured bridge or VXLAN binding is not ready. A completed
    /// probe that finds a mismatch stops new installs and triggers cleanup
    /// of this instance's owned rows. A failed inventory does not trigger
    /// cleanup. See [`InstanceDataplaneStatus::message`] for the mismatch
    /// or `not yet probed` if the current binding has no observed verdict.
    /// A VLAN BUM enforcement failure also reports `NotReady`, but does not
    /// invalidate the FDB binding or withhold the SVI MAC.
    NotReady,
    /// Instance has `bridge = None` — never enters the dataplane
    /// reconcile loop. Visible via `ListEvpnInstances` but inert.
    Unbound,
}

/// Per-IP-VRF status row emitted on every report (Gate 9).
///
/// Mirrors the shape of [`InstanceDataplaneStatus`] for the L3 side:
/// one row per configured `[[evpn_ip_vrfs]]` entry, carrying the
/// operator-facing handle plus the live [`IpVrfStatus`] verdict from
/// the reconcile actor's last `probe_ip_vrfs` pass. Empty in
/// `DataplaneReport.ip_vrf_status` when no IP-VRFs are configured.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IpVrfDataplaneStatus {
    /// Stable identifier (the L3VNI of the IP-VRF).
    pub vrf_id: IpVrfId,
    /// Operator-facing handle (from the `name` field on
    /// `[[evpn_ip_vrfs]]`).
    pub vrf_name: String,
    /// Live readiness verdict from the most recent reconcile pass.
    pub status: IpVrfStatus,
}

/// A single dataplane operation that was successfully applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppliedOp {
    /// VNI the operation acted on.
    pub vni: EvpnInstanceId,
    /// What the operation did.
    pub kind: DataplaneOpKind,
}

/// A single dataplane operation that failed and is queued for retry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FailedOp {
    /// VNI the operation tried to act on.
    pub vni: EvpnInstanceId,
    /// What the operation tried to do.
    pub kind: DataplaneOpKind,
    /// Human-readable error string from the dataplane crate. Stable
    /// enough for log correlation; not parsed.
    pub error: String,
    /// Backoff before this op is retried, in milliseconds.
    pub retry_in_ms: u32,
}

/// Discriminator for [`AppliedOp`] / [`FailedOp`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DataplaneOpKind {
    /// Install an owned peer-synchronized MAC on the local ES attachment.
    AddPeerSyncFdb {
        /// MAC the entry programs.
        mac: MacAddress,
        /// Local attachment interface index.
        ifindex: u32,
    },
    /// Remove an owned peer-synchronized MAC from the local attachment.
    RemovePeerSyncFdb {
        /// MAC the entry programmed.
        mac: MacAddress,
        /// Local attachment interface index.
        ifindex: u32,
    },
    /// Add a remote-MAC FDB entry pointing at `dst` (the remote VTEP IP).
    AddRemoteFdb {
        /// MAC the entry programs.
        mac: MacAddress,
        /// Remote VTEP destination IP.
        dst: IpAddr,
    },
    /// Update an existing remote-MAC entry to point at a new VTEP IP
    /// (e.g., MAC mobility — same MAC, different remote).
    UpdateRemoteFdb {
        /// MAC the entry programs.
        mac: MacAddress,
        /// New remote VTEP destination IP.
        dst: IpAddr,
    },
    /// Withdraw a previously-programmed remote-MAC entry.
    RemoveRemoteFdb {
        /// MAC the entry programmed.
        mac: MacAddress,
    },
    /// Append a remote VTEP to the instance's ingress-replication
    /// flood list (all-zero-MAC FDB row).
    AddFloodFdb {
        /// Remote VTEP destination IP.
        dst: IpAddr,
    },
    /// Remove a remote VTEP from the instance's flood list.
    RemoveFloodFdb {
        /// Remote VTEP destination IP.
        dst: IpAddr,
    },
    /// Apply the BUM-suppression flag triplet to a CE-facing bridge
    /// port (Gate 8b kernel primitive). The MAC / VNI fields used by
    /// FDB ops aren't meaningful here — the affected kernel object
    /// is a bridge port identified by its ifindex.
    SetBumPortFlags {
        /// CE-facing bridge port ifindex.
        ifindex: u32,
    },
    /// Apply the single-active AC gate to a bound attachment-circuit
    /// bridge port (`IFLA_BRPORT_STATE` — `BR_STATE_DISABLED` when
    /// `blocked`, `BR_STATE_FORWARDING` otherwise). Like
    /// [`Self::SetBumPortFlags`] the affected kernel object is a
    /// bridge port identified by ifindex, not a `(VNI, MAC)` row.
    SetAcPortState {
        /// Bound AC bridge-port ifindex.
        ifindex: u32,
        /// `true` → `BR_STATE_DISABLED`; `false` →
        /// `BR_STATE_FORWARDING`.
        blocked: bool,
    },
    /// Create and stamp an ADR-0091 managed bridge.
    CreateManagedBridge {
        /// Linux bridge name.
        name: String,
    },
    /// Remove a rustbgpd-owned ADR-0091 managed bridge.
    RemoveManagedBridge {
        /// Linux bridge name.
        name: String,
    },
    /// Create and stamp an ADR-0091 managed fixed-VNI VXLAN.
    CreateManagedVxlan {
        /// Linux VXLAN link name.
        name: String,
    },
    /// Remove a rustbgpd-owned ADR-0091 managed fixed-VNI VXLAN.
    RemoveManagedVxlan {
        /// Linux VXLAN link name.
        name: String,
    },
    /// Create and stamp an ADR-0091 managed collect-metadata / SVD VXLAN.
    CreateManagedSvdVxlan {
        /// Linux VXLAN link name.
        name: String,
    },
    /// Remove a rustbgpd-owned ADR-0091 managed collect-metadata / SVD VXLAN.
    RemoveManagedSvdVxlan {
        /// Linux VXLAN link name.
        name: String,
    },
    /// Create and stamp an ADR-0091 managed VRF.
    CreateManagedVrf {
        /// Linux VRF link name.
        name: String,
    },
    /// Remove a rustbgpd-owned ADR-0091 managed VRF.
    RemoveManagedVrf {
        /// Linux VRF link name.
        name: String,
    },
    /// Create and stamp an ADR-0091 managed L3 VXLAN.
    CreateManagedL3Vxlan {
        /// Linux L3 VXLAN link name.
        name: String,
    },
    /// Remove a rustbgpd-owned ADR-0091 managed L3 VXLAN.
    RemoveManagedL3Vxlan {
        /// Linux L3 VXLAN link name.
        name: String,
    },
    /// Create and stamp an ADR-0091 managed VLAN upper.
    CreateManagedVlanUpper {
        /// Linux VLAN upper link name.
        name: String,
    },
    /// Remove a rustbgpd-owned ADR-0091 managed VLAN upper.
    RemoveManagedVlanUpper {
        /// Linux VLAN upper link name.
        name: String,
    },
    /// Install an FDB row pointing at an FDB nexthop group via
    /// `NDA_NH_ID` (ADR-0059 slice 3 aliasing-ECMP). The kernel
    /// group ID isn't reported here — operators trace it via
    /// structured logs from the coordinator. Single entry per
    /// `(VNI, MAC)`, like the single-dst variants.
    InstallFdbNhg {
        /// MAC the FDB row programs.
        mac: MacAddress,
    },
    /// Update an FDB nexthop group's member set in place (atomic
    /// alias-set swap via `NLM_F_REPLACE` — ADR-0059 §5 invariant 3).
    /// Group-level — no `(VNI, MAC)` row identity. The `(esi,
    /// ethernet_tag)` payload identifies which group the update
    /// touched; `AppliedOp` separately carries the VNI, so the
    /// three together pin down the Linux-owned `AliasGroupKey`.
    UpdateFdbNhgMembers {
        /// Ethernet Segment identifier of the group whose member
        /// set was replaced.
        esi: EthernetSegmentIdentifier,
        /// Ethernet Tag of the EVI within the segment. Distinguishes
        /// groups that share an ESI across multiple bridge domains.
        ethernet_tag: EthernetTagId,
    },
    /// Remove an FDB row that referenced an FDB nexthop group. The
    /// group teardown itself (and any per-VTEP-NH cleanup the
    /// refcount triggers) is internal to the coordinator and not
    /// reported as a separate kind row.
    RemoveFdbNhg {
        /// MAC the FDB row programmed.
        mac: MacAddress,
    },
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_intent_is_generation_zero() {
        let intent = DataplaneIntent::empty();
        assert_eq!(intent.generation, 0);
        assert!(intent.instances.is_empty());
        assert!(intent.remote_macs.is_empty());
        assert!(intent.bum_enforcement.is_empty());
    }

    #[test]
    fn empty_intents_compare_equal() {
        // Equality on Arc<EvpnInstanceTable> compares contents, not
        // pointer identity — two independently-constructed empties
        // should still be equal.
        assert_eq!(DataplaneIntent::empty(), DataplaneIntent::empty());
    }

    #[test]
    fn instance_state_is_copy() {
        let s = InstanceState::Ready;
        let t = s;
        assert_eq!(s, InstanceState::Ready);
        assert_eq!(t, s);
    }

    #[test]
    fn op_kind_distinguishes_add_update_remove() {
        let mac = MacAddress::new([1, 2, 3, 4, 5, 6]);
        let dst: IpAddr = "10.0.0.1".parse().unwrap();
        let add = DataplaneOpKind::AddRemoteFdb { mac, dst };
        let upd = DataplaneOpKind::UpdateRemoteFdb { mac, dst };
        let rem = DataplaneOpKind::RemoveRemoteFdb { mac };
        assert_ne!(add, upd);
        assert_ne!(add, rem);
        assert_ne!(upd, rem);
    }

    #[test]
    fn instance_dataplane_status_round_trips_bridge_mac() {
        // ADR-0054 §1: bridge MAC surfaces from the Linux dataplane
        // through `InstanceDataplaneStatus.bridge_mac` rather than via
        // a back-channel into the dataplane crate's LinkCache.
        let mac = MacAddress::new([0x02, 0x00, 0x00, 0x00, 0x00, 0xAB]);
        let status = InstanceDataplaneStatus {
            vni: EvpnInstanceId::new(100).unwrap(),
            state: InstanceState::Ready,
            message: None,
            bridge_mac: Some(mac),
            current_apply_failure_count: 0,
            latest_permanent_apply_error: None,
        };
        // Equality comparison preserves the field — the daemon's SVI
        // task will memcmp full status rows when deciding whether a
        // re-emission is a no-op.
        let clone = status.clone();
        assert_eq!(status, clone);
        assert_eq!(status.bridge_mac, Some(mac));
    }

    #[test]
    fn intent_generation_increments_via_struct_update() {
        // Demonstrate the daemon-side publish pattern: clone the
        // existing intent, bump generation, swap the table Arc.
        let prev = DataplaneIntent::empty();
        let next = DataplaneIntent {
            generation: prev.generation + 1,
            ..prev.clone()
        };
        assert_eq!(next.generation, 1);
        assert_eq!(prev.generation, 0);
    }

    #[test]
    fn bum_enforcement_table_derives_action_from_role() {
        let esi = EthernetSegmentIdentifier::new([1; 10]);
        let vni = EvpnInstanceId::new(100).unwrap();
        let mut table = BumEnforcementTable::new();
        table.insert(esi, vni, DfRole::NonDf, "br100".to_string());

        let row = table.get(esi, vni).unwrap();
        assert_eq!(row.role, DfRole::NonDf);
        assert_eq!(row.action, BumForwardingAction::Suppress);
        assert_eq!(row.bridge, "br100");
    }

    #[test]
    fn ac_gate_rows_round_trip_and_affect_equality() {
        let esi = EthernetSegmentIdentifier::new([2; 10]);
        let mut table = BumEnforcementTable::new();
        assert_eq!(table.ac_gates_len(), 0);
        table.set_ac_gate(esi, "eth2".to_string(), AcGateState::Blocked);

        let row = table.ac_gate(esi).unwrap();
        assert_eq!(row.interface, "eth2");
        assert_eq!(row.state, AcGateState::Blocked);
        assert!(row.state.is_blocked());

        // A gate-state change alone must make tables unequal — the
        // supervisor's unchanged-intent early return and the segment
        // actor's publish dedupe both rely on PartialEq seeing it.
        let mut other = table.clone();
        assert_eq!(table, other);
        other.set_ac_gate(esi, "eth2".to_string(), AcGateState::MixedRoles);
        assert_ne!(table, other);
        assert!(!other.ac_gate(esi).unwrap().state.is_blocked());
    }

    #[test]
    fn ac_gate_state_labels_match_gauge_convention() {
        assert_eq!(AcGateState::Blocked.as_str(), "blocked");
        assert_eq!(AcGateState::Forwarding.as_str(), "forwarding");
        assert_eq!(AcGateState::MixedRoles.as_str(), "mixed-roles");
        // Only Blocked maps to BR_STATE_DISABLED; MixedRoles is the
        // forwarding fallback.
        assert!(AcGateState::Blocked.is_blocked());
        assert!(!AcGateState::Forwarding.is_blocked());
        assert!(!AcGateState::MixedRoles.is_blocked());
    }

    #[test]
    fn df_role_maps_to_bum_action() {
        assert_eq!(
            BumForwardingAction::from_df_role(DfRole::Df),
            BumForwardingAction::Allow
        );
        assert_eq!(
            BumForwardingAction::from_df_role(DfRole::NonDf),
            BumForwardingAction::Suppress
        );
    }
}
