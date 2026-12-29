//! Local EVPN instance state — VNI, RD, RTs, source VTEP IP, bridge.
//!
//! An [`EvpnInstance`] is the daemon's resolved view of one local EVI on
//! this VTEP. The shape mirrors the durable bits operators set in TOML
//! — VNI, RD, RTs, local VTEP source IP, optional Linux bridge name,
//! optional local bridge VLAN, and the `advertise_svi_mac` flag — and
//! nothing else. Runtime state
//! the kernel/RIB will own (learned MACs, sequence numbers, peer
//! adjacency lists) lives elsewhere.
//!
//! Identity is the VNI (24-bit per RFC 8365 §5). The RD is required for
//! correctness — RFC 7432 §7 mandates a unique RD per MAC-VRF — but
//! it's *not* a primary key. [`EvpnInstanceTable`] keeps a parallel RD
//! index so two instances accidentally sharing an RD fail to install
//! with a clear error rather than silently colliding when the
//! origination path lights up later.

use std::collections::{BTreeSet, HashMap};
use std::net::IpAddr;

use rustbgpd_wire::{
    EthernetSegmentIdentifier, EthernetTagId, EvpnEadPerEvi, EvpnMacIp, MacAddress, PathAttribute,
    RouteDistinguisher,
};

use crate::duplicate_ip::DuplicateIpConfig;
use crate::duplicate_mac::DuplicateMacConfig;
use crate::route_target::RouteTarget;

/// Maximum 24-bit VXLAN Network Identifier (RFC 8365 §5).
pub const MAX_VNI: u32 = (1 << 24) - 1;

/// Largest Ethernet Tag a VLAN-aware bundle member may use (ADR-0092
/// amendment B2). Zero means VLAN-Based service and `0xFFFFFFFF` is the
/// reserved per-ES value, so bundle members use `1..=MAX_BUNDLE_ETHERNET_TAG`.
pub const MAX_BUNDLE_ETHERNET_TAG: u32 = (1 << 24) - 1;

/// Why the VTEP skips a remote route that selects a local L2VNI by VNI and
/// Route Target (ADR-0092 amendment D). The route stays in Adj-RIB-In and is
/// still reflected; only local consumption is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum L2RemoteRouteDropReason {
    /// The route's Ethernet Tag differs from the instance's tag.
    EthernetTagMismatch,
    /// `<RT, Ethernet Tag>` selects a bundle member but the route carries a
    /// different VNI (locally assigned VNIs are unsupported).
    VniMismatch,
    /// Multi-homed route (non-zero ESI Type 2, or EAD-per-EVI) for a
    /// bundle member.
    MultihomingUnsupported,
}

impl L2RemoteRouteDropReason {
    /// Stable, bounded label for Prometheus and status surfaces.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::EthernetTagMismatch => "ethernet_tag_mismatch",
            Self::VniMismatch => "vni_mismatch",
            Self::MultihomingUnsupported => "multihoming_unsupported",
        }
    }
}

/// Local-consumption decision for one remote route against one instance.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EviImport {
    /// The route belongs to this EVI and the VTEP consumes it.
    Accepted,
    /// The route is not addressed to this EVI (VNI, Route Target, next hop
    /// or encapsulation); this is not a drop.
    NotApplicable,
    /// The route selects this EVI, but the VTEP cannot consume it.
    Dropped(L2RemoteRouteDropReason),
}

/// Whether an advertisement can be consumed by the local VXLAN profile.
/// RFC 8365 §6 requires a common advertised encapsulation; absence uses the
/// statically configured VXLAN fallback. Global retention/export is separate.
#[must_use]
pub fn vxlan_encapsulation_compatible(attributes: &[PathAttribute]) -> bool {
    let mut advertised = false;
    for encapsulation in attributes
        .iter()
        .filter_map(PathAttribute::extended_communities)
        .flatten()
        .filter_map(|ec| ec.as_bgp_encapsulation())
    {
        if encapsulation == 8 {
            return true;
        }
        advertised = true;
    }
    !advertised
}

/// A validated 24-bit VXLAN Network Identifier (RFC 8365 §5).
///
/// Constructed only via [`EvpnInstanceId::new`], which rejects 0 (RFC
/// 8365 reserves VNI 0) and anything past 24 bits. Once held, the value
/// is guaranteed to be in the legal `1..=MAX_VNI` range — downstream
/// code never has to re-validate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct EvpnInstanceId(u32);

impl EvpnInstanceId {
    /// Construct from a raw VNI, rejecting 0 and values past 24 bits.
    ///
    /// # Errors
    /// Returns [`EvpnInstanceIdError`] if `vni == 0` or `vni > MAX_VNI`.
    pub fn new(vni: u32) -> Result<Self, EvpnInstanceIdError> {
        if vni == 0 {
            return Err(EvpnInstanceIdError::Zero);
        }
        if vni > MAX_VNI {
            return Err(EvpnInstanceIdError::TooLarge(vni));
        }
        Ok(Self(vni))
    }

    /// Raw 24-bit VNI.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0
    }
}

impl std::fmt::Display for EvpnInstanceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Maximum VLAN ID accepted for ADR-0089 local bridge attribution.
///
/// Linux bridge VLAN membership uses the normal VLAN range. `0` stays
/// available as the proto/default "unset" sentinel and `4095` is reserved.
pub const MAX_BRIDGE_VLAN: u16 = 4094;

/// Local Linux bridge VLAN selector for an EVPN instance.
///
/// This is not an EVPN Ethernet Tag. ADR-0089 v1 keeps Ethernet Tag ID `0`;
/// the bridge VLAN is only the Linux dataplane attribution key used by later
/// readiness/FDB/local-MAC slices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct BridgeVlan(u16);

impl BridgeVlan {
    /// Validate and construct a bridge VLAN selector.
    ///
    /// # Errors
    /// Returns [`BridgeVlanError`] when `vlan` is outside `1..=4094`.
    pub fn new(vlan: u32) -> Result<Self, BridgeVlanError> {
        if vlan == 0 {
            return Err(BridgeVlanError::Zero);
        }
        let Ok(vlan) = u16::try_from(vlan) else {
            return Err(BridgeVlanError::TooLarge(vlan));
        };
        if vlan > MAX_BRIDGE_VLAN {
            return Err(BridgeVlanError::TooLarge(u32::from(vlan)));
        }
        Ok(Self(vlan))
    }

    /// Return the VLAN ID as a `u16` for Linux/netlink call sites.
    #[must_use]
    pub const fn as_u16(self) -> u16 {
        self.0
    }

    /// Return the VLAN ID as a `u32` for API/proto surfaces.
    #[must_use]
    pub const fn as_u32(self) -> u32 {
        self.0 as u32
    }
}

impl std::fmt::Display for BridgeVlan {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Errors produced when constructing an [`EvpnInstanceId`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EvpnInstanceIdError {
    /// VNI 0 is reserved by RFC 8365 §5 and never valid.
    #[error("VNI 0 is reserved by RFC 8365 §5")]
    Zero,
    /// The VNI exceeds the 24-bit ceiling defined by RFC 8365 §5.
    #[error("VNI {0} exceeds 24-bit maximum {MAX_VNI}")]
    TooLarge(u32),
}

/// Errors produced when constructing a [`BridgeVlan`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BridgeVlanError {
    /// VLAN zero is reserved as the absent/default value.
    #[error("bridge_vlan must be in 1..={MAX_BRIDGE_VLAN} (got 0)")]
    Zero,
    /// VLAN ID exceeded [`MAX_BRIDGE_VLAN`].
    #[error("bridge_vlan must be in 1..={MAX_BRIDGE_VLAN} (got {0})")]
    TooLarge(u32),
}

/// One local EVPN instance on this VTEP.
///
/// `route_targets` is a single bidirectional list — RTs apply to both
/// import and export. Most operators set them equal; if a future use
/// case needs split import/export RT lists, the field can be replaced
/// without touching the rest of this surface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvpnInstance {
    /// Local VNI for this instance.
    pub id: EvpnInstanceId,
    /// Route Distinguisher (RFC 4364 §4.2). Must be unique per EVI per
    /// RFC 7432 §7.
    pub rd: RouteDistinguisher,
    /// Bidirectional Route Targets — applied to both import and export.
    /// Always non-empty; deduplicated and canonically sorted by
    /// [`EvpnInstance::new`] so two instances built from the same
    /// inputs in different orders compare equal.
    pub route_targets: Vec<RouteTarget>,
    /// Source IP the local VTEP uses for VXLAN encap on this EVI.
    /// Must be unicast.
    pub local_vtep_ip: IpAddr,
    /// Optional Linux bridge name this EVI is bound to. Reserved for
    /// the kernel-reconciliation slice; carrying it on the domain
    /// type now lets validation reject duplicate bindings without a
    /// later schema break.
    pub bridge: Option<String>,
    /// Optional local Linux bridge VLAN selector for ADR-0089 v1
    /// VLAN-aware bridge attribution.
    ///
    /// This is a kernel/dataplane binding only; it is never the EVPN
    /// Ethernet Tag, which is [`Self::ethernet_tag`].
    pub bridge_vlan: Option<BridgeVlan>,
    /// EVPN Ethernet Tag this instance originates and consumes: `0` for
    /// VLAN-Based service, the configured member tag for a VLAN-aware bundle
    /// row (ADR-0092). Remote routes under any other tag are dropped at VTEP
    /// projection with [`L2RemoteRouteDropReason::EthernetTagMismatch`].
    pub ethernet_tag: EthernetTagId,
    /// Originate Type 2 routes for the SVI's MAC address (RFC 9135 §6.1).
    /// Wired through to origination only once Type 2 origination
    /// lands; persisted on the domain type so the operator-facing
    /// config doesn't churn between phases.
    pub advertise_svi_mac: bool,
    /// MACs operator wants pinned with the RFC 7432 §15.2 "sticky"
    /// MAC Mobility extended community when this VTEP originates a
    /// Type 2 for them. The flag is not a static FDB — rustbgpd does
    /// not synthesize routes for these MACs, it only sets the sticky
    /// bit on Type 2s emitted as a result of normal kernel learning.
    /// See ADR-0056 for the schema choice and naming rationale.
    pub sticky_macs: BTreeSet<MacAddress>,
    /// Program ADR-0059 FDB nexthop groups for multi-homed Type 2
    /// routes on this VNI. `true` by default ([`EvpnInstance::new`]
    /// initializes it on); use [`EvpnInstance::with_apply_aliasing_ecmp`]
    /// at config-parse time to flip it off for a specific L2VNI. When
    /// disabled, the dataplane diff routes multi-homed entries to the
    /// single-dst FDB path (primary VTEP only) — same behavior as
    /// single-homed Type 2 entries. Single-homed entries are
    /// unaffected by this flag.
    pub apply_aliasing_ecmp: bool,
    /// RFC 7432 §15.1 duplicate-MAC detection / local-suppression
    /// policy for this VNI. Defaults to detect-only with the RFC M/N
    /// window (`5` moves in `180s`); operators can opt a VNI into
    /// daemon-side local-origin suppression.
    pub duplicate_mac_detection: DuplicateMacConfig,
    /// Optional detect-only duplicate-IP accounting. Disabled by default.
    pub duplicate_ip_detection: DuplicateIpConfig,
}

impl EvpnInstance {
    /// Build a new instance, normalizing the RT list (dedupe + sort).
    ///
    /// # Errors
    /// Returns [`EvpnInstanceTableError::EmptyRouteTargets`] when
    /// `route_targets` is empty, and [`EvpnInstanceTableError::NonUnicastVtepIp`]
    /// when `local_vtep_ip` is unspecified, multicast, loopback, or broadcast.
    pub fn new(
        id: EvpnInstanceId,
        rd: RouteDistinguisher,
        route_targets: Vec<RouteTarget>,
        local_vtep_ip: IpAddr,
        bridge: Option<String>,
        advertise_svi_mac: bool,
    ) -> Result<Self, EvpnInstanceTableError> {
        if route_targets.is_empty() {
            return Err(EvpnInstanceTableError::EmptyRouteTargets { vni: id.as_u32() });
        }
        if !is_unicast_vtep_ip(local_vtep_ip) {
            return Err(EvpnInstanceTableError::NonUnicastVtepIp {
                vni: id.as_u32(),
                ip: local_vtep_ip,
            });
        }
        let mut rts = route_targets;
        rts.sort();
        rts.dedup();
        Ok(Self {
            id,
            rd,
            route_targets: rts,
            local_vtep_ip,
            bridge,
            bridge_vlan: None,
            ethernet_tag: EthernetTagId(0),
            advertise_svi_mac,
            sticky_macs: BTreeSet::new(),
            apply_aliasing_ecmp: true,
            duplicate_mac_detection: DuplicateMacConfig::default(),
            duplicate_ip_detection: DuplicateIpConfig::default(),
        })
    }

    /// Whether a remote Type 2 is eligible for this local service.
    ///
    /// Call before discarding path attributes for forwarding, mobility, or
    /// gateway-IP recursion. This does not filter global RIB retention or export.
    #[must_use]
    pub fn imports_mac_ip(
        &self,
        route: &EvpnMacIp,
        next_hop: IpAddr,
        attributes: &[PathAttribute],
    ) -> bool {
        next_hop != self.local_vtep_ip
            && self.mac_ip_import(route, attributes) == EviImport::Accepted
    }

    /// Classify a remote Type 2 for local consumption: [`Self::evi_import`],
    /// then, for a VLAN-aware bundle member, a non-zero ESI is a counted
    /// [`L2RemoteRouteDropReason::MultihomingUnsupported`] drop (ADR-0092
    /// amendment E). It is never handled as single-homed.
    #[must_use]
    pub fn mac_ip_import(&self, route: &EvpnMacIp, attributes: &[PathAttribute]) -> EviImport {
        let verdict = self.evi_import(route.label1.as_vni(), route.ethernet_tag, attributes);
        if verdict == EviImport::Accepted
            && self.is_vlan_aware_bundle()
            && route.esi != EthernetSegmentIdentifier::ZERO
        {
            EviImport::Dropped(L2RemoteRouteDropReason::MultihomingUnsupported)
        } else {
            verdict
        }
    }

    /// Classify a remote Type 1 EAD-per-EVI for local consumption. A bundle
    /// member has no multi-homing in the MVP, so a route it would otherwise
    /// accept is a counted
    /// [`L2RemoteRouteDropReason::MultihomingUnsupported`] drop (ADR-0092
    /// amendment E).
    #[must_use]
    pub fn ead_per_evi_import(
        &self,
        route: &EvpnEadPerEvi,
        attributes: &[PathAttribute],
    ) -> EviImport {
        match self.evi_import(route.label.as_vni(), route.ethernet_tag, attributes) {
            EviImport::Accepted if self.is_vlan_aware_bundle() => {
                EviImport::Dropped(L2RemoteRouteDropReason::MultihomingUnsupported)
            }
            verdict => verdict,
        }
    }

    /// Whether this row is a VLAN-aware bundle member (ADR-0092): its
    /// Ethernet Tag is non-zero. VLAN-Based rows always use tag `0`.
    #[must_use]
    pub const fn is_vlan_aware_bundle(&self) -> bool {
        self.ethernet_tag.0 != 0
    }

    /// The configured service interface, spelled as in config and on the
    /// status surface: `vlan_based` or `vlan_aware_bundle`.
    #[must_use]
    pub const fn service_interface(&self) -> &'static str {
        if self.is_vlan_aware_bundle() {
            "vlan_aware_bundle"
        } else {
            "vlan_based"
        }
    }

    /// Whether `attributes` carry at least one of this instance's Route Targets.
    fn carries_route_target(&self, attributes: &[PathAttribute]) -> bool {
        attributes
            .iter()
            .filter_map(PathAttribute::extended_communities)
            .flatten()
            .filter_map(|ec| RouteTarget::from_extended_community(*ec))
            .any(|rt| self.route_targets.contains(&rt))
    }

    /// Whether a route belongs to this local EVI; see [`Self::evi_import`].
    #[must_use]
    pub fn imports_evi(
        &self,
        vni: u32,
        ethernet_tag: EthernetTagId,
        attributes: &[PathAttribute],
    ) -> bool {
        self.evi_import(vni, ethernet_tag, attributes) == EviImport::Accepted
    }

    /// Classify a route for local consumption: it is accepted with the
    /// matching VNI, at least one configured Route Target, this instance's
    /// Ethernet Tag, and compatible encapsulation for the local VXLAN
    /// profile. A route that matches VNI and RT under another tag is a
    /// counted drop rather than a silent miss, whatever its encapsulation.
    /// This gates local consumption, not global RIB retention or export.
    #[must_use]
    pub fn evi_import(
        &self,
        vni: u32,
        ethernet_tag: EthernetTagId,
        attributes: &[PathAttribute],
    ) -> EviImport {
        let selected = vni == self.id.as_u32() && self.carries_route_target(attributes);
        if !selected {
            EviImport::NotApplicable
        } else if ethernet_tag != self.ethernet_tag {
            EviImport::Dropped(L2RemoteRouteDropReason::EthernetTagMismatch)
        } else if !vxlan_encapsulation_compatible(attributes) {
            EviImport::NotApplicable
        } else {
            EviImport::Accepted
        }
    }

    /// Replace the sticky-MAC set on this instance. Used by the config
    /// layer to install the operator's `sticky_macs` list after the
    /// rest of the instance has been validated by [`Self::new`].
    #[must_use]
    pub fn with_sticky_macs(mut self, sticky_macs: BTreeSet<MacAddress>) -> Self {
        self.sticky_macs = sticky_macs;
        self
    }

    /// Attach the local Linux bridge VLAN selector parsed from config.
    #[must_use]
    pub const fn with_bridge_vlan(mut self, bridge_vlan: Option<BridgeVlan>) -> Self {
        self.bridge_vlan = bridge_vlan;
        self
    }

    /// Attach the EVPN Ethernet Tag parsed from config (ADR-0092).
    #[must_use]
    pub const fn with_ethernet_tag(mut self, ethernet_tag: EthernetTagId) -> Self {
        self.ethernet_tag = ethernet_tag;
        self
    }

    /// Override the per-instance ADR-0059 FDB-NHG application gate.
    /// `true` is the default and matches the post-slice-3b/slice-4
    /// production shape; `false` rolls this L2VNI back to single-dst
    /// FDB rows for multi-homed Type 2 entries. Used by the config
    /// layer to apply the operator's `apply_aliasing_ecmp` choice
    /// after the rest of the instance has been validated by
    /// [`Self::new`].
    #[must_use]
    pub fn with_apply_aliasing_ecmp(mut self, enabled: bool) -> Self {
        self.apply_aliasing_ecmp = enabled;
        self
    }

    /// Override the per-instance detect-only duplicate-IP policy.
    #[must_use]
    pub fn with_duplicate_ip_detection(mut self, config: DuplicateIpConfig) -> Self {
        self.duplicate_ip_detection = config;
        self
    }

    /// Override the per-instance duplicate-MAC detection policy.
    /// Used by the config layer after the rest of the instance has
    /// been validated by [`Self::new`].
    #[must_use]
    pub fn with_duplicate_mac_detection(mut self, config: DuplicateMacConfig) -> Self {
        self.duplicate_mac_detection = config;
        self
    }
}

impl std::fmt::Display for EvpnInstance {
    /// One-line operator-facing summary, suitable for logs and CLI list output.
    /// Format is intentionally stable — RT list joined with `,`, RD/VTEP/RTs
    /// laid out in the order operators are used to from FRR.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "vni={} rd={} vtep={} rts=[",
            self.id, self.rd, self.local_vtep_ip
        )?;
        for (i, rt) in self.route_targets.iter().enumerate() {
            if i > 0 {
                f.write_str(",")?;
            }
            write!(f, "{rt}")?;
        }
        f.write_str("]")?;
        if let Some(ref br) = self.bridge {
            write!(f, " bridge={br}")?;
        }
        if let Some(vlan) = self.bridge_vlan {
            write!(f, " bridge-vlan={vlan}")?;
        }
        if self.advertise_svi_mac {
            f.write_str(" advertise-svi-mac")?;
        }
        Ok(())
    }
}

/// Reject VTEP source addresses that can't be a real VXLAN tunnel
/// endpoint: unspecified, multicast, loopback and broadcast. Link-local is
/// permitted to support IPv6 link-local VTEP loopbacks if an operator
/// wants them.
pub(crate) fn is_unicast_vtep_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            !v4.is_unspecified() && !v4.is_multicast() && !v4.is_loopback() && !v4.is_broadcast()
        }
        IpAddr::V6(v6) => !v6.is_unspecified() && !v6.is_multicast() && !v6.is_loopback(),
    }
}

/// A uniqueness-enforcing collection of local EVPN instances.
///
/// Two indexes are kept in lock-step:
///
/// - `by_vni: HashMap<EvpnInstanceId, EvpnInstance>` — primary store.
/// - `rds: HashMap<RouteDistinguisher, EvpnInstanceId>` — secondary
///   index that surfaces RD collisions at insert time. RFC 7432 §7
///   requires a unique RD per MAC-VRF; without this index, a collision
///   would silently produce a malformed control plane the moment
///   origination starts emitting routes.
///
/// `insert` is all-or-nothing: a rejected instance leaves both indexes
/// unchanged, so operators can resolve the collision and retry without
/// half-applied state.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct EvpnInstanceTable {
    by_vni: HashMap<EvpnInstanceId, EvpnInstance>,
    rds: HashMap<RouteDistinguisher, EvpnInstanceId>,
}

impl EvpnInstanceTable {
    /// Empty table — no local EVPN instances yet.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Number of installed instances.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_vni.len()
    }

    /// `true` when no instance is installed.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_vni.is_empty()
    }

    /// Look up an instance by VNI.
    #[must_use]
    pub fn get(&self, id: EvpnInstanceId) -> Option<&EvpnInstance> {
        self.by_vni.get(&id)
    }

    /// Iterate installed instances in unspecified order.
    pub fn iter(&self) -> impl Iterator<Item = &EvpnInstance> {
        self.by_vni.values()
    }

    /// Snapshot of installed instances, sorted by VNI ascending. Stable
    /// ordering is a deliberate choice for CLI list output and for
    /// any diff comparison done across reloads.
    #[must_use]
    pub fn sorted(&self) -> Vec<&EvpnInstance> {
        let mut out: Vec<&EvpnInstance> = self.by_vni.values().collect();
        out.sort_by_key(|i| i.id);
        out
    }

    /// Index the VLAN-aware bundle members by `<Ethernet Tag, RT>`
    /// (ADR-0092 amendment C). Build it once per route snapshot; each lookup
    /// then costs one probe per route target the route carries.
    #[must_use]
    pub fn bundle_member_index(&self) -> BundleMemberIndex {
        let mut by_tag_rt = HashMap::new();
        for inst in self.sorted() {
            if !inst.is_vlan_aware_bundle() {
                continue;
            }
            for rt in &inst.route_targets {
                // Validation keeps `<RT, tag>` unique; ascending VNI order
                // keeps the lowest VNI if an unvalidated table repeats one.
                by_tag_rt.entry((inst.ethernet_tag, *rt)).or_insert(inst.id);
            }
        }
        BundleMemberIndex { by_tag_rt }
    }

    /// Install an instance.
    ///
    /// # Errors
    /// - [`EvpnInstanceTableError::DuplicateVni`] when an instance with
    ///   the same VNI is already installed.
    /// - [`EvpnInstanceTableError::DuplicateRd`] when the RD is already
    ///   used by a different VNI.
    pub fn insert(&mut self, instance: EvpnInstance) -> Result<(), EvpnInstanceTableError> {
        if let Some(existing) = self.by_vni.get(&instance.id) {
            return Err(EvpnInstanceTableError::DuplicateVni {
                vni: instance.id.as_u32(),
                existing_rd: existing.rd,
            });
        }
        if let Some(other_id) = self.rds.get(&instance.rd) {
            return Err(EvpnInstanceTableError::DuplicateRd {
                rd: instance.rd,
                existing_vni: other_id.as_u32(),
                attempted_vni: instance.id.as_u32(),
            });
        }
        self.rds.insert(instance.rd, instance.id);
        self.by_vni.insert(instance.id, instance);
        Ok(())
    }
}

/// VLAN-aware bundle members keyed by `<Ethernet Tag, RT>`; see
/// [`EvpnInstanceTable::bundle_member_index`].
#[derive(Debug, Clone, Default)]
pub struct BundleMemberIndex {
    by_tag_rt: HashMap<(EthernetTagId, RouteTarget), EvpnInstanceId>,
}

impl BundleMemberIndex {
    /// The bundle member whose `<RT, Ethernet Tag>` a remote route selects
    /// although the route carries another VNI (ADR-0092 amendment C). The
    /// MVP supports global VNIs only, so the caller counts such a route as
    /// [`L2RemoteRouteDropReason::VniMismatch`] against the member. Tag `0`
    /// never selects a member. When the route's RTs select two members, the
    /// lower VNI is returned.
    #[must_use]
    pub fn member_for_foreign_vni(
        &self,
        vni: u32,
        ethernet_tag: EthernetTagId,
        attributes: &[PathAttribute],
    ) -> Option<EvpnInstanceId> {
        if ethernet_tag.0 == 0 || self.by_tag_rt.is_empty() {
            return None;
        }
        attributes
            .iter()
            .filter_map(PathAttribute::extended_communities)
            .flatten()
            .filter_map(|ec| RouteTarget::from_extended_community(*ec))
            .filter_map(|rt| self.by_tag_rt.get(&(ethernet_tag, rt)).copied())
            .filter(|member| member.as_u32() != vni)
            .min()
    }
}

/// Errors raised by [`EvpnInstance::new`] and [`EvpnInstanceTable::insert`].
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum EvpnInstanceTableError {
    /// An instance with this VNI is already installed.
    #[error(
        "duplicate VNI {vni}: an EVPN instance with that VNI is already installed (existing rd={existing_rd})"
    )]
    DuplicateVni {
        /// The VNI that collided.
        vni: u32,
        /// The RD already bound to that VNI in the table — included
        /// in the error so operators can identify which prior block
        /// they're conflicting with without needing to dump the whole
        /// table.
        existing_rd: RouteDistinguisher,
    },
    /// Two instances claim the same Route Distinguisher.
    #[error(
        "duplicate route distinguisher {rd}: VNI {existing_vni} already uses this RD (attempted VNI {attempted_vni})"
    )]
    DuplicateRd {
        /// The RD that collided.
        rd: RouteDistinguisher,
        /// The VNI already bound to that RD in the table.
        existing_vni: u32,
        /// The VNI of the instance being rejected.
        attempted_vni: u32,
    },
    /// `route_targets` was empty. Each EVPN instance must have at least
    /// one Route Target so import/export filtering has a key to match.
    #[error("EVPN instance with VNI {vni} has no route_targets")]
    EmptyRouteTargets {
        /// The VNI of the instance being rejected.
        vni: u32,
    },
    /// `local_vtep_ip` was unspecified, multicast, loopback, or broadcast.
    #[error("EVPN instance with VNI {vni} has non-unicast local_vtep_ip {ip}")]
    NonUnicastVtepIp {
        /// The VNI of the instance being rejected.
        vni: u32,
        /// The bad IP address.
        ip: IpAddr,
    },
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn rd(s: &str) -> RouteDistinguisher {
        s.parse().unwrap()
    }

    fn rt(s: &str) -> RouteTarget {
        s.parse().unwrap()
    }

    fn vtep_ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn make_instance(vni: u32, rd_str: &str, vtep: &str) -> EvpnInstance {
        EvpnInstance::new(
            EvpnInstanceId::new(vni).unwrap(),
            rd(rd_str),
            vec![rt("65000:100")],
            vtep_ip(vtep),
            None,
            false,
        )
        .unwrap()
    }

    #[test]
    fn vxlan_encapsulation_uses_exact_decoder_and_all_attributes() {
        use rustbgpd_wire::ExtendedCommunity;
        let nvgre = ExtendedCommunity::bgp_encapsulation(9);
        let vxlan = ExtendedCommunity::bgp_encapsulation(8);
        assert!(vxlan_encapsulation_compatible(&[]));
        assert!(!vxlan_encapsulation_compatible(&[
            PathAttribute::ExtendedCommunities(vec![nvgre]),
        ]));
        assert!(vxlan_encapsulation_compatible(&[
            PathAttribute::ExtendedCommunities(vec![nvgre]),
            PathAttribute::ExtendedCommunitiesPartial(vec![vxlan]),
        ]));
        for type_byte in [0x43_u64, 0x83, 0xc3] {
            let unassigned = ExtendedCommunity::new((type_byte << 56) | 0x000c_0000_0000_0008);
            assert!(vxlan_encapsulation_compatible(&[
                PathAttribute::ExtendedCommunities(vec![unassigned]),
            ]));
            assert!(!vxlan_encapsulation_compatible(&[
                PathAttribute::ExtendedCommunitiesPartial(vec![nvgre, unassigned]),
            ]));
        }
    }

    #[test]
    fn imports_mac_ip_requires_local_vni_tag_next_hop_and_matching_rt() {
        use rustbgpd_wire::{
            EthernetSegmentIdentifier, EthernetTagId, ExtendedCommunity, MplsLabel,
        };
        let mut instance = make_instance(100, "65000:100", "10.0.0.1");
        let mut route = EvpnMacIp {
            rd: rd("65001:100"),
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: EthernetTagId(0),
            mac: MacAddress::new([0xaa; 6]),
            ip: Some(vtep_ip("192.0.2.10")),
            label1: MplsLabel::new(100),
            label2: None,
        };
        let remote = vtep_ip("10.0.0.2");
        let matching = rt("65000:100").to_extended_community();
        let wrong = rt("65000:999").to_extended_community();
        let attributes = [PathAttribute::ExtendedCommunities(vec![wrong, matching])];
        assert!(instance.imports_mac_ip(&route, remote, &attributes));
        assert!(!instance.imports_mac_ip(&route, remote, &[]));
        assert!(!instance.imports_mac_ip(
            &route,
            remote,
            &[PathAttribute::ExtendedCommunities(vec![
                wrong,
                ExtendedCommunity::mac_mobility(false, 9)
            ])]
        ));
        assert!(!instance.imports_mac_ip(&route, instance.local_vtep_ip, &attributes));
        route.ethernet_tag = EthernetTagId(77);
        assert!(!instance.imports_mac_ip(&route, remote, &attributes));
        route.ethernet_tag = EthernetTagId(0);
        route.label1 = MplsLabel::new(200);
        assert!(!instance.imports_mac_ip(&route, remote, &attributes));
        route.label1 = MplsLabel::new(100);
        // All supported RT encodings and the Partial attribute use the same
        // existing decoder; a nonmatching first attribute cannot hide a match.
        for target in [rt("65000:100"), rt("192.0.2.1:100"), rt("4200000000:100")] {
            instance.route_targets = vec![rt("65000:200"), target];
            assert!(instance.imports_mac_ip(
                &route,
                remote,
                &[
                    PathAttribute::ExtendedCommunities(vec![wrong]),
                    PathAttribute::ExtendedCommunitiesPartial(vec![target.to_extended_community()]),
                ]
            ));
        }
    }

    #[test]
    fn evi_import_counts_a_tag_mismatch_only_after_vni_and_rt_select_the_evi() {
        use rustbgpd_wire::EthernetTagId;
        let matching = [PathAttribute::ExtendedCommunities(vec![
            rt("65000:100").to_extended_community(),
        ])];
        let foreign = [PathAttribute::ExtendedCommunities(vec![
            rt("65000:999").to_extended_community(),
        ])];
        let tag_mismatch = EviImport::Dropped(L2RemoteRouteDropReason::EthernetTagMismatch);
        let vlan_based = make_instance(100, "65000:100", "10.0.0.1");
        assert_eq!(
            vlan_based.evi_import(100, EthernetTagId(0), &matching),
            EviImport::Accepted
        );
        assert_eq!(
            vlan_based.evi_import(100, EthernetTagId(10), &matching),
            tag_mismatch
        );
        // A non-VXLAN encapsulation does not hide a tag mismatch, and with the
        // right tag it is still not consumed.
        let nvgre_matching = [PathAttribute::ExtendedCommunities(vec![
            rt("65000:100").to_extended_community(),
            rustbgpd_wire::ExtendedCommunity::bgp_encapsulation(9),
        ])];
        assert_eq!(
            vlan_based.evi_import(100, EthernetTagId(10), &nvgre_matching),
            tag_mismatch
        );
        assert_eq!(
            vlan_based.evi_import(100, EthernetTagId(0), &nvgre_matching),
            EviImport::NotApplicable
        );
        // Another EVI's route is not a drop, whatever its tag.
        assert_eq!(
            vlan_based.evi_import(100, EthernetTagId(10), &foreign),
            EviImport::NotApplicable
        );
        assert_eq!(
            vlan_based.evi_import(200, EthernetTagId(10), &matching),
            EviImport::NotApplicable
        );

        let member = vlan_based.with_ethernet_tag(EthernetTagId(10));
        assert_eq!(
            member.evi_import(100, EthernetTagId(10), &matching),
            EviImport::Accepted
        );
        assert_eq!(
            member.evi_import(100, EthernetTagId(0), &matching),
            tag_mismatch
        );
        assert_eq!(
            L2RemoteRouteDropReason::EthernetTagMismatch.as_str(),
            "ethernet_tag_mismatch"
        );
    }

    /// ADR-0092 amendment E: a bundle member has no multi-homing, so a remote
    /// Type 2 with a non-zero ESI and any remote EAD-per-EVI it would
    /// otherwise accept are counted drops. A VLAN-Based row is unchanged.
    #[test]
    fn bundle_member_drops_multihomed_type2_and_ead_per_evi() {
        use rustbgpd_wire::MplsLabel;
        let attributes = [PathAttribute::ExtendedCommunities(vec![
            rt("65000:100").to_extended_community(),
        ])];
        let esi = EthernetSegmentIdentifier::new([7; 10]);
        let multihoming = EviImport::Dropped(L2RemoteRouteDropReason::MultihomingUnsupported);
        let vlan_based = make_instance(100, "65000:100", "10.0.0.1");
        let member = vlan_based.clone().with_ethernet_tag(EthernetTagId(10));
        assert_eq!(vlan_based.service_interface(), "vlan_based");
        assert_eq!(member.service_interface(), "vlan_aware_bundle");

        let macip = |tag, esi| EvpnMacIp {
            rd: rd("65001:100"),
            esi,
            ethernet_tag: EthernetTagId(tag),
            mac: MacAddress::new([0xaa; 6]),
            ip: None,
            label1: MplsLabel::new(100),
            label2: None,
        };
        let remote = vtep_ip("10.0.0.2");
        let single_homed = macip(10, EthernetSegmentIdentifier::ZERO);
        assert_eq!(
            member.mac_ip_import(&single_homed, &attributes),
            EviImport::Accepted
        );
        assert!(member.imports_mac_ip(&single_homed, remote, &attributes));
        assert_eq!(
            member.mac_ip_import(&macip(10, esi), &attributes),
            multihoming
        );
        assert!(!member.imports_mac_ip(&macip(10, esi), remote, &attributes));
        // A tag mismatch is still reported as such, ESI or not.
        assert_eq!(
            member.mac_ip_import(&macip(20, esi), &attributes),
            EviImport::Dropped(L2RemoteRouteDropReason::EthernetTagMismatch)
        );
        assert_eq!(
            vlan_based.mac_ip_import(&macip(0, esi), &attributes),
            EviImport::Accepted
        );

        let ead = |tag| EvpnEadPerEvi {
            rd: rd("65001:100"),
            esi,
            ethernet_tag: EthernetTagId(tag),
            label: MplsLabel::new(100),
        };
        assert_eq!(
            member.ead_per_evi_import(&ead(10), &attributes),
            multihoming
        );
        assert_eq!(
            member.ead_per_evi_import(&ead(0), &attributes),
            EviImport::Dropped(L2RemoteRouteDropReason::EthernetTagMismatch)
        );
        assert_eq!(
            vlan_based.ead_per_evi_import(&ead(0), &attributes),
            EviImport::Accepted
        );
        assert_eq!(
            L2RemoteRouteDropReason::MultihomingUnsupported.as_str(),
            "multihoming_unsupported"
        );
    }

    /// ADR-0092 amendment C: `<RT, Ethernet Tag>` selects a bundle member even
    /// when the route carries another VNI; tag 0, a foreign RT, and the
    /// member's own VNI never do.
    #[test]
    fn bundle_member_index_matches_rt_and_tag_only() {
        let attributes = |rts: &[&str]| {
            [PathAttribute::ExtendedCommunities(
                rts.iter()
                    .map(|rt_str| rt(rt_str).to_extended_community())
                    .collect(),
            )]
        };
        let mut table = EvpnInstanceTable::new();
        table
            .insert(make_instance(100, "65000:100", "10.0.0.1"))
            .unwrap();
        // Two members share RT 65000:500 under tags 10 and 20; a second
        // bundle reuses tag 10 under RT 65000:600.
        for (vni, tag, bundle_rt) in [
            (10010, 10, "65000:500"),
            (10020, 20, "65000:500"),
            (20010, 10, "65000:600"),
        ] {
            let mut member = make_instance(vni, &format!("65000:{vni}"), "10.0.0.1")
                .with_ethernet_tag(EthernetTagId(tag));
            member.route_targets = vec![rt(bundle_rt)];
            table.insert(member).unwrap();
        }
        let index = table.bundle_member_index();
        let bundle_rt = attributes(&["65000:500"]);
        let found = |vni, tag, attrs: &[PathAttribute]| {
            index
                .member_for_foreign_vni(vni, EthernetTagId(tag), attrs)
                .map(EvpnInstanceId::as_u32)
        };
        assert_eq!(found(5000, 10, &attributes(&["65000:600"])), Some(20010));
        assert_eq!(
            found(5000, 10, &attributes(&["65000:600", "65000:500"])),
            Some(10010),
            "two selected members: lowest VNI"
        );
        assert_eq!(found(5000, 10, &bundle_rt), Some(10010));
        assert_eq!(found(10020, 10, &bundle_rt), Some(10010));
        assert_eq!(found(10010, 20, &bundle_rt), Some(10020));
        assert_eq!(found(10010, 10, &bundle_rt), None, "own VNI");
        assert_eq!(found(5000, 30, &bundle_rt), None, "unknown tag");
        assert_eq!(
            found(5000, 10, &attributes(&["65000:999"])),
            None,
            "foreign RT"
        );
        assert_eq!(found(5000, 0, &attributes(&["65000:100"])), None, "tag 0");
        assert_eq!(
            L2RemoteRouteDropReason::VniMismatch.as_str(),
            "vni_mismatch"
        );
    }

    #[test]
    fn instance_id_rejects_zero() {
        assert_eq!(EvpnInstanceId::new(0), Err(EvpnInstanceIdError::Zero));
    }

    #[test]
    fn instance_id_rejects_overflow() {
        assert_eq!(
            EvpnInstanceId::new(MAX_VNI + 1),
            Err(EvpnInstanceIdError::TooLarge(MAX_VNI + 1))
        );
    }

    #[test]
    fn instance_id_accepts_extremes() {
        assert_eq!(EvpnInstanceId::new(1).unwrap().as_u32(), 1);
        assert_eq!(EvpnInstanceId::new(MAX_VNI).unwrap().as_u32(), MAX_VNI);
    }

    #[test]
    fn bridge_vlan_accepts_normal_range() {
        assert_eq!(BridgeVlan::new(1).unwrap().as_u16(), 1);
        assert_eq!(
            BridgeVlan::new(u32::from(MAX_BRIDGE_VLAN))
                .unwrap()
                .as_u32(),
            u32::from(MAX_BRIDGE_VLAN)
        );
        assert_eq!(BridgeVlan::new(10).unwrap().to_string(), "10");
    }

    #[test]
    fn bridge_vlan_rejects_zero_and_reserved_values() {
        assert_eq!(BridgeVlan::new(0), Err(BridgeVlanError::Zero));
        assert_eq!(
            BridgeVlan::new(u32::from(MAX_BRIDGE_VLAN) + 1),
            Err(BridgeVlanError::TooLarge(u32::from(MAX_BRIDGE_VLAN) + 1))
        );
        assert_eq!(
            BridgeVlan::new(70_000),
            Err(BridgeVlanError::TooLarge(70_000))
        );
    }

    #[test]
    fn instance_rejects_empty_rt_list() {
        let err = EvpnInstance::new(
            EvpnInstanceId::new(100).unwrap(),
            rd("65000:100"),
            vec![],
            vtep_ip("10.0.0.1"),
            None,
            false,
        )
        .unwrap_err();
        assert_eq!(err, EvpnInstanceTableError::EmptyRouteTargets { vni: 100 });
    }

    #[test]
    fn instance_rejects_non_unicast_vtep_ip() {
        for bad in [
            "0.0.0.0",
            "127.0.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "ff02::1",
        ] {
            let err = EvpnInstance::new(
                EvpnInstanceId::new(100).unwrap(),
                rd("65000:100"),
                vec![rt("65000:100")],
                vtep_ip(bad),
                None,
                false,
            )
            .unwrap_err();
            assert!(
                matches!(err, EvpnInstanceTableError::NonUnicastVtepIp { .. }),
                "expected NonUnicastVtepIp for {bad}, got {err:?}",
            );
        }
    }

    #[test]
    fn instance_dedupes_and_sorts_route_targets() {
        let inst = EvpnInstance::new(
            EvpnInstanceId::new(100).unwrap(),
            rd("65000:100"),
            vec![rt("65000:200"), rt("65000:100"), rt("65000:200")],
            vtep_ip("10.0.0.1"),
            None,
            false,
        )
        .unwrap();
        assert_eq!(inst.route_targets, vec![rt("65000:100"), rt("65000:200")]);
    }

    #[test]
    fn instance_display_format_is_stable() {
        let inst = make_instance(100, "65000:100", "10.0.0.1");
        assert_eq!(
            inst.to_string(),
            "vni=100 rd=65000:100 vtep=10.0.0.1 rts=[65000:100]"
        );
    }

    #[test]
    fn instance_display_includes_optional_fields() {
        let inst = EvpnInstance::new(
            EvpnInstanceId::new(100).unwrap(),
            rd("65000:100"),
            vec![rt("65000:100"), rt("65000:200")],
            vtep_ip("10.0.0.1"),
            Some("br100".into()),
            true,
        )
        .unwrap()
        .with_bridge_vlan(Some(BridgeVlan::new(10).unwrap()));
        assert_eq!(
            inst.to_string(),
            "vni=100 rd=65000:100 vtep=10.0.0.1 rts=[65000:100,65000:200] bridge=br100 bridge-vlan=10 advertise-svi-mac"
        );
    }

    #[test]
    fn table_insert_lookup_roundtrip() {
        let mut t = EvpnInstanceTable::new();
        assert!(t.is_empty());
        let inst = make_instance(100, "65000:100", "10.0.0.1");
        t.insert(inst.clone()).unwrap();
        assert_eq!(t.len(), 1);
        assert_eq!(t.get(EvpnInstanceId::new(100).unwrap()), Some(&inst));
        assert!(t.get(EvpnInstanceId::new(101).unwrap()).is_none());
    }

    #[test]
    fn table_rejects_duplicate_vni() {
        let mut t = EvpnInstanceTable::new();
        t.insert(make_instance(100, "65000:100", "10.0.0.1"))
            .unwrap();
        let err = t
            .insert(make_instance(100, "65000:200", "10.0.0.2"))
            .unwrap_err();
        assert!(matches!(
            err,
            EvpnInstanceTableError::DuplicateVni { vni: 100, .. }
        ));
        // Insert was rejected — both indexes still reflect only the first install.
        assert_eq!(t.len(), 1);
        assert_eq!(
            t.get(EvpnInstanceId::new(100).unwrap()).unwrap().rd,
            rd("65000:100")
        );
    }

    #[test]
    fn table_rejects_duplicate_rd_across_different_vnis() {
        let mut t = EvpnInstanceTable::new();
        t.insert(make_instance(100, "65000:100", "10.0.0.1"))
            .unwrap();
        let err = t
            .insert(make_instance(200, "65000:100", "10.0.0.2"))
            .unwrap_err();
        assert!(matches!(
            err,
            EvpnInstanceTableError::DuplicateRd {
                existing_vni: 100,
                attempted_vni: 200,
                ..
            }
        ));
        // Both indexes intact: VNI 200 wasn't partially installed.
        assert_eq!(t.len(), 1);
        assert!(t.get(EvpnInstanceId::new(200).unwrap()).is_none());
    }

    #[test]
    fn table_sorted_returns_ascending_vnis() {
        let mut t = EvpnInstanceTable::new();
        t.insert(make_instance(300, "65000:300", "10.0.0.3"))
            .unwrap();
        t.insert(make_instance(100, "65000:100", "10.0.0.1"))
            .unwrap();
        t.insert(make_instance(200, "65000:200", "10.0.0.2"))
            .unwrap();
        let ids: Vec<u32> = t.sorted().iter().map(|i| i.id.as_u32()).collect();
        assert_eq!(ids, vec![100, 200, 300]);
    }

    #[test]
    fn ipv6_vtep_ip_accepted() {
        // Globally routable IPv6 should pass the unicast check.
        let inst = EvpnInstance::new(
            EvpnInstanceId::new(100).unwrap(),
            rd("65000:100"),
            vec![rt("65000:100")],
            vtep_ip("2001:db8::1"),
            None,
            false,
        )
        .unwrap();
        assert_eq!(
            inst.local_vtep_ip,
            IpAddr::V6("2001:db8::1".parse().unwrap())
        );
    }

    #[test]
    fn instance_id_display() {
        assert_eq!(EvpnInstanceId::new(100).unwrap().to_string(), "100");
        assert_eq!(
            EvpnInstanceId::new(MAX_VNI).unwrap().to_string(),
            "16777215"
        );
    }

    #[test]
    fn instance_id_ordering() {
        let mut ids = [
            EvpnInstanceId::new(300).unwrap(),
            EvpnInstanceId::new(100).unwrap(),
            EvpnInstanceId::new(200).unwrap(),
        ];
        ids.sort();
        assert_eq!(ids[0].as_u32(), 100);
        assert_eq!(ids[2].as_u32(), 300);
    }

    #[test]
    fn ipv4_link_local_accepted() {
        // 169.254.0.0/16 — link-local IPv4. We accept it; operators
        // running unusual lab topologies should not be blocked here.
        let ip = IpAddr::V4(Ipv4Addr::new(169, 254, 1, 1));
        assert!(is_unicast_vtep_ip(ip));
    }
}
