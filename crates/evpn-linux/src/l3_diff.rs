//! Pure-function L3 diff for Gate 9 slice 6c symmetric IRB.
//!
//! Translates the desired [`rustbgpd_evpn::ip_vrf::RemoteIpPrefixTable`]
//! (carried on `DataplaneIntent.remote_ip_prefixes`) into a sequence
//! of [`DataplaneOp`]s against the actor's current
//! [`L3OwnedState`]. The function is deterministic, allocation-bounded,
//! and free of any I/O — the reconcile actor wraps it inside its
//! `tokio::select!` loop and feeds the resulting ops through
//! `Dataplane::apply`.
//!
//! ## Transactional ownership
//!
//! Three kernel objects per remote prefix — IP route, L3 neighbor,
//! L3VXLAN FDB — but only one of them (the route) is uniquely owned
//! by a single `(IpVrfId, prefix)`. The neighbor and FDB rows are
//! *shared* across every prefix that advertises the same
//! `(l3vxlan_ifindex, next_hop)` or `(l3vxlan_ifindex, router_mac)`
//! tuple.
//!
//! [`L3OwnedState`] tracks the two layers separately so a partial-
//! success window doesn't leak kernel state:
//!
//! - [`L3OwnedState::installs`] — one receipt per kernel `(table, prefix)`.
//!   Each tracks `route_installed` plus the cached identity needed
//!   to emit the symmetric remove op.
//! - [`L3OwnedState::kernel_neighbors`] — `(l3vxlan_ifindex,
//!   next_hop) → L3ResolutionReceipt<MacAddress>` map for every L3
//!   neighbor row we have programmed. The receipt carries the
//!   lladdr (value drift must replace) and the IP-VRF that
//!   programmed it.
//! - [`L3OwnedState::kernel_fdb`] — `(l3vxlan_ifindex,
//!   router_mac) → L3ResolutionReceipt<L3FdbDst>` map for every
//!   L3VXLAN FDB row. The receipt carries the dst (VTEP or VNI drift
//!   must replace) and the programming IP-VRF.
//!
//! With this split, the diff derives `desired_neighbors` /
//! `desired_fdb` from the live `want` set (not from `installs`), so a
//! prefix whose route install failed but whose neighbor/FDB adds
//! succeeded — and that the operator subsequently removed from the
//! intent — still triggers `RemoveL3Neighbor` + `RemoveL3VxlanFdb`
//! cleanup on the next reconcile pass (because the kernel rows are
//! in `kernel_neighbors` / `kernel_fdb` but not in the new
//! `desired_*` sets).
//!
//! The inverse case (a `RemoveRemoteIpRoute` succeeds but the
//! follow-up `RemoveL3Neighbor` fails) likewise stays correctly
//! retryable: `kernel_neighbors` still contains the key, no `want`
//! entry needs it, so the next pass re-emits the remove.
//!
//! ## Router MAC conflict
//!
//! The kernel-side FDB row is `(l3vxlan_ifindex, router_mac) → dst`.
//! Two `want` prefixes carrying the same `router_mac` but different
//! target sets would have the second `AddL3VxlanFdb` overwrite the
//! first via `.replace()` in the scalar case, or would require one
//! Router-MAC FDB-NHG row to mean two different member sets in the
//! future all-active case. Either silently misforwards one prefix's
//! traffic. The diff detects this as
//! [`L3Drop::RouterMacConflict`] in one pass exactly like before; what it
//! admits stays admitted. A refused overlay-index prefix then tries its
//! retained fallback routes in order and takes the first one that
//! conflicts with no admitted route (FDB key value or neighbor MAC).
//! Refused ordinary routes and prefixes with no fitting fallback drop
//! (operator misconfig — fail loud).
//!
//! ## Overlay-index routes
//!
//! A Gateway Address route has a kernel next hop of its own: the gateway
//! for IPv4, a link-local address made from its MAC for IPv6. It has its
//! own neighbor row, and an FDB row that carries the VNI of the
//! gateway's Type 2 route. It can need the FDB or neighbor row of an
//! ordinary (interface-less) route with another value. The ordinary route
//! stays and the overlay-index route is refused as
//! [`L3Drop::RouterMacConflict`]; its prefix tries the routes the
//! projection kept through the first ordinary route. The projection
//! refuses received ESI routes, so none reaches this diff.
//!
//! ## Apply / withdraw order
//!
//! Per ADR-0054 and the user's PR-B research notes, plan ops are
//! emitted in the following four-phase order:
//!
//! 1. **Route removes** — routes go away first so no in-flight
//!    encapsulation depends on resolution rows we're about to tear
//!    down. A route stays if only its Router MAC changes: the kernel
//!    route holds no MAC.
//! 2. **Resolution adds** — FDB adds then neighbor adds, so any
//!    fresh route in phase 3 has a complete inner-DMAC resolution, and
//!    a neighbor never names a MAC that has no FDB row yet. If a MAC goes
//!    to another VTEP, the neighbors that should no longer name it are
//!    removed before its FDB row is written. Until they are written again,
//!    their routes drop packets instead of sending them to the wrong VTEP.
//! 3. **Route adds** — only after neighbor/FDB are in the kernel.
//! 4. **Resolution removes** — the other neighbor + FDB rows the diff
//!    determined are no longer needed (no want entry references
//!    them after phase 1's removals).
//!
//! ## Foreign preservation
//!
//! The diff never iterates kernel state — only [`L3OwnedState`], the
//! actor's record of what *we* installed. Routes / neighbors / FDB
//! rows the kernel learned through other paths (`ip route add` by
//! the operator, FRR co-tenant, etc.) are structurally invisible to
//! the withdraw path. Mirrors ADR-0054 §5's foreign-preservation
//! rule on the L2 side.
//!
//! ## Family mismatch
//!
//! IPv6 prefix over IPv4 VTEP (and vice versa) requires `RTA_VIA`
//! for the cross-family gateway encoding, which the current
//! `linux::l3` apply path does not implement. The diff drops
//! mismatched routes into [`L3Drop::FamilyMismatch`] (counted,
//! observable) — explicit suppression rather than a silent
//! miscompose.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rustbgpd_evpn::ip_vrf::{
    IpVrf, IpVrfTable, RemoteIpPrefixEntry, RemoteIpPrefixKind, RemoteIpPrefixTable,
    RemoteIpPrefixTargets,
};
use rustbgpd_evpn::{EvpnIpPrefixValue, IpVrfId, MacAddress};

use crate::dataplane::DataplaneOp;
use crate::group_state::{L3FdbNhgOwnedMap, L3NhgKey};
use crate::l3_adoption::{L3FdbDst, L3RowKey};

/// State the L3 diff loop owns. Updated only on successful kernel
/// apply by the reconcile actor; a failed op leaves the in-memory
/// state at its prior shape so the next reconcile pass retries.
///
/// The split between `installs` (per-prefix routes) and
/// `kernel_neighbors` / `kernel_fdb` (shared resolution rows) is
/// load-bearing for partial-success safety — see the module-level
/// docs.
///
/// `kernel_neighbors` and `kernel_fdb` track the row *value*, not
/// just the row *key*. The kernel L3 neighbor row is
/// `(dev, dst) → lladdr`; the L3VXLAN FDB row is
/// `(dev, lladdr) → dst`. In both cases the value is load-bearing
/// forwarding state — a remote PE rotating its router MAC, or a
/// MAC-mobility-style next-hop change carrying the same router MAC,
/// must trigger a replace. Tracking only the key (as a `BTreeSet`)
/// would miss those transitions because `desired ∩ current` would
/// look unchanged.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct L3OwnedState {
    /// Per-prefix install state. Created on the first successful
    /// kernel op for that prefix; deleted only when
    /// `route_installed` falls back to false (a `RemoveRemoteIpRoute`
    /// has succeeded). The cached identity stays present for the
    /// withdraw path even if the IP-VRF's `l3vxlan_device` /
    /// `table_id` change at runtime.
    pub installs: BTreeMap<(u32, EvpnIpPrefixValue), InstallState>,
    /// Per-VRF cache of how many entries in `installs` have
    /// `route_installed == true`. Kept in lock-step with `installs`
    /// through `record_install` / `record_remove` so
    /// `route_count_for` is O(log VRFs) instead of an O(N) scan.
    pub installed_route_counts: BTreeMap<IpVrfId, u64>,
    /// `(l3vxlan_ifindex, next_hop) → receipt` for every programmed
    /// L3 neighbor row. The lladdr drives replacement on drift; the
    /// VRF is retained so cleanup names the original owner even when
    /// no route install remains.
    pub kernel_neighbors: BTreeMap<(u32, IpAddr), L3ResolutionReceipt<MacAddress>>,
    /// Subset of written neighbors acknowledged without a confirmed protocol
    /// mark. Retry the mark even when the desired MAC has not changed.
    pub unstamped: BTreeSet<(u32, IpAddr)>,
    /// `(l3vxlan_ifindex, router_mac) → receipt` for every programmed
    /// L3VXLAN FDB row. Same lifecycle as `kernel_neighbors`; the dst
    /// drives replacement on VTEP or VNI drift.
    pub kernel_fdb: BTreeMap<(u32, MacAddress), L3ResolutionReceipt<L3FdbDst>>,
    /// Recorded routes and neighbors that the last complete read did not
    /// show. Their records stay, so that a withdrawal still names the
    /// right row. A read can skip a live row, so this is no proof. Each
    /// complete read renews the set; a route also leaves it when written.
    pub missing: BTreeSet<L3RowKey>,
    /// L3VXLAN FDB keys that another program held in the last complete read.
    /// Its row blocks ours, so that MAC does not move.
    pub foreign_fdb: BTreeSet<(u32, MacAddress)>,
}

/// Exact receipt for one programmed L3 resolution row: the
/// load-bearing value plus the IP-VRF whose successful write
/// programmed it. The VRF and the row share one lifetime, so teardown
/// after the VRF left configuration still names the original identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct L3ResolutionReceipt<T> {
    /// IP-VRF whose successful write programmed the row.
    pub vrf_id: IpVrfId,
    /// The row's load-bearing programmed value.
    pub value: T,
}

impl<T> L3ResolutionReceipt<T> {
    pub(crate) fn map<U>(self, f: impl FnOnce(T) -> U) -> L3ResolutionReceipt<U> {
        L3ResolutionReceipt {
            vrf_id: self.vrf_id,
            value: f(self.value),
        }
    }
}

/// Per-prefix install bookkeeping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallState {
    /// True iff the kernel has the IP route row for this prefix.
    pub route_installed: bool,
    /// Next hop of the kernel route — cached so the symmetric remove op
    /// uses the correct gateway even if the projection layer subsequently
    /// changes its mind on the desired next-hop.
    pub next_hop: IpAddr,
    /// Full route target-set shape.
    pub targets: L3RouteTargetSet,
    /// Remote PE's router MAC.
    pub router_mac: MacAddress,
    /// L3 VXLAN ifindex at the time of install.
    pub l3vxlan_ifindex: u32,
    /// IP-VRF whose write programmed this physical route slot.
    pub vrf_id: IpVrfId,
}

/// Next hops of the kernel route: the remote VTEPs, or the next hop of a
/// Type 5 route's gateway (link-local for IPv6).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub enum L3RouteTargetSet {
    /// Route with one next hop.
    Single { next_hop: IpAddr },
    /// Route with several VTEPs. No received route has this shape now;
    /// earlier versions installed it, and their rows must still be adopted
    /// and removed. Members are sorted and de-duplicated.
    AllActive { next_hops: Vec<IpAddr> },
}

impl L3RouteTargetSet {
    fn from_entry(entry: &RemoteIpPrefixEntry) -> Self {
        match &entry.targets {
            RemoteIpPrefixTargets::Single { next_hop } => Self::Single {
                next_hop: *next_hop,
            },
            RemoteIpPrefixTargets::AllActive(targets) => Self::AllActive {
                next_hops: targets.next_hops().to_vec(),
            },
        }
    }

    pub(crate) fn next_hops(&self) -> &[IpAddr] {
        match self {
            Self::Single { next_hop } => std::slice::from_ref(next_hop),
            Self::AllActive { next_hops } => next_hops,
        }
    }

    fn representative_next_hop(&self) -> IpAddr {
        self.next_hops()[0]
    }

    fn first(&self) -> IpAddr {
        self.representative_next_hop()
    }
}

impl L3OwnedState {
    /// Currently-installed routes for one IP-VRF. Backing store for
    /// the `IpVrfState.installed_routes_count` gRPC field. Reads
    /// the per-VRF count cache maintained by `record_install` /
    /// `record_remove`; absent means zero.
    #[must_use]
    pub fn route_count_for(&self, vrf_id: IpVrfId) -> u64 {
        self.installed_route_counts
            .get(&vrf_id)
            .copied()
            .unwrap_or(0)
    }

    /// True when the owned set has no routes installed and no
    /// resolution rows in the kernel.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.installs.is_empty() && self.kernel_neighbors.is_empty() && self.kernel_fdb.is_empty()
    }

    /// Insert / replace an install row, keeping the per-VRF
    /// `installed_route_counts` cache in lock-step. Every install
    /// site in this crate that previously did `installs.insert(...)`
    /// must route through here.
    pub(crate) fn record_install(&mut self, key: (u32, EvpnIpPrefixValue), install: InstallState) {
        self.missing.remove(&L3RowKey::Route(key));
        let owner = install.route_installed.then_some(install.vrf_id);
        let previous = self
            .installs
            .insert(key, install)
            .and_then(|row| row.route_installed.then_some(row.vrf_id));
        if owner != previous {
            if let Some(id) = previous {
                self.decrement_count(id);
            }
            if let Some(id) = owner {
                *self.installed_route_counts.entry(id).or_default() += 1;
            }
        }
    }

    /// Remove an install row, keeping the per-VRF
    /// `installed_route_counts` cache in lock-step. Returns the
    /// removed `InstallState` if one was present (parity with
    /// `BTreeMap::remove`).
    pub(crate) fn record_remove(&mut self, key: &(u32, EvpnIpPrefixValue)) -> Option<InstallState> {
        let removed = self.installs.remove(key);
        if let Some(row) = removed.as_ref().filter(|row| row.route_installed) {
            self.decrement_count(row.vrf_id);
        }
        removed
    }

    fn decrement_count(&mut self, vrf_id: IpVrfId) {
        if let Some(count) = self.installed_route_counts.get_mut(&vrf_id) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.installed_route_counts.remove(&vrf_id);
            }
        }
    }
}

/// Why a desired remote prefix did not make it into the apply plan.
/// Distinct from the projection layer's `DropReason` (which captures
/// projection-time drops); this enum captures install-time drops,
/// surfaced for per-VRF Prometheus counters.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum L3Drop {
    /// IP-VRF is `NotReady` — every desired prefix in it is
    /// suppressed.
    NotReady {
        vrf_id: IpVrfId,
        prefix: EvpnIpPrefixValue,
    },
    /// Cross-family prefix vs next-hop. Slice 6c does not implement
    /// `RTA_VIA`.
    FamilyMismatch {
        vrf_id: IpVrfId,
        prefix: EvpnIpPrefixValue,
        next_hop: IpAddr,
    },
    /// The prefix needs another value in an FDB or neighbor row that
    /// other prefixes share. An overlay-index prefix gives way to
    /// ordinary ones.
    ///
    /// Among equals, two or more desired prefixes share an
    /// `(l3vxlan_ifindex, router_mac)` key but advertise different
    /// normalized target sets. The current scalar kernel FDB can only
    /// store one destination per `(idx, mac)` key, and the future
    /// FDB-NHG row can only name one member set, so installing both
    /// would silently misforward one prefix. Each refused route is
    /// counted once; a prefix with no surviving fallback is dropped —
    /// operator must reconfigure.
    RouterMacConflict {
        vrf_id: IpVrfId,
        prefix: EvpnIpPrefixValue,
        router_mac: MacAddress,
        conflicting_next_hop: IpAddr,
        /// Another route for this prefix was installed after this refusal.
        fallback_installed: bool,
    },
    /// The desired route carried an all-active target set, but the
    /// current L3 writer can only program a scalar route + scalar
    /// L3VXLAN FDB row. Drop before emitting any scalar ops so an
    /// accidental target-set intent cannot partially program
    /// forwarding state.
    UnsupportedAllActiveTargetSet {
        vrf_id: IpVrfId,
        prefix: EvpnIpPrefixValue,
        router_mac: MacAddress,
        candidates: usize,
    },
}

impl L3Drop {
    /// Operator-facing, bounded Prometheus/status reason label for
    /// this install-time drop. Prefixes, next-hops, Router MACs, and
    /// other unbounded values deliberately stay out of the label.
    #[must_use]
    pub fn reason_label(&self) -> &'static str {
        match self {
            Self::NotReady { .. } => "ip_vrf_not_ready",
            Self::FamilyMismatch { .. } => "family_mismatch",
            Self::RouterMacConflict { .. } => "router_mac_conflict",
            Self::UnsupportedAllActiveTargetSet { .. } => "unsupported_all_active_target_set",
        }
    }

    /// The prefix, if it runs on a later route than the refused one.
    pub(crate) fn prefix_on_fallback(&self) -> Option<(IpVrfId, EvpnIpPrefixValue)> {
        match self {
            Self::RouterMacConflict {
                vrf_id,
                prefix,
                fallback_installed: true,
                ..
            } => Some((*vrf_id, *prefix)),
            _ => None,
        }
    }

    /// The prefix, unless it only waits for its IP-VRF or has another route.
    #[must_use]
    pub(crate) fn refused_prefix(&self) -> Option<(IpVrfId, EvpnIpPrefixValue)> {
        match self {
            Self::NotReady { .. } => None,
            Self::FamilyMismatch { vrf_id, prefix, .. }
            | Self::UnsupportedAllActiveTargetSet { vrf_id, prefix, .. } => {
                Some((*vrf_id, *prefix))
            }
            Self::RouterMacConflict {
                vrf_id,
                prefix,
                fallback_installed,
                ..
            } => (!*fallback_installed).then_some((*vrf_id, *prefix)),
        }
    }

    #[must_use]
    fn vrf_id(&self) -> IpVrfId {
        match self {
            Self::NotReady { vrf_id, .. }
            | Self::FamilyMismatch { vrf_id, .. }
            | Self::RouterMacConflict { vrf_id, .. }
            | Self::UnsupportedAllActiveTargetSet { vrf_id, .. } => *vrf_id,
        }
    }
}

/// Count install-time remote-prefix drops by bounded `(vrf, reason)`
/// labels for Prometheus. These are distinct from projection-layer
/// drops in `rustbgpd-evpn`: the route resolved to a desired L3
/// prefix, then the Linux writer rejected the install shape.
#[must_use]
pub fn drop_counts_by_vrf_reason(
    drops: &[L3Drop],
    ip_vrfs: &IpVrfTable,
) -> BTreeMap<(String, String), u64> {
    let mut counts = BTreeMap::new();
    for drop in drops {
        let vrf_id = drop.vrf_id();
        let vrf_label = ip_vrfs
            .iter()
            .find(|vrf| vrf.id == vrf_id)
            .map_or_else(|| vrf_id.as_u32().to_string(), |vrf| vrf.name.clone());
        *counts
            .entry((vrf_label, drop.reason_label().to_string()))
            .or_insert(0) += 1;
    }
    counts
}

/// Output of one L3 diff pass.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct L3Plan {
    /// Ops to apply, in the four-phase order documented at the
    /// module level. The reconcile actor feeds them through
    /// `Dataplane::apply` sequentially.
    pub ops: Vec<DataplaneOp>,
    /// Drops captured this pass, for per-`(vrf, reason)` Prometheus
    /// counters.
    pub drops: Vec<L3Drop>,
    /// Rows that `ops` adds only because they are in
    /// [`L3OwnedState::missing`], or routes that stay while their Router MAC
    /// changes.
    pub restores: BTreeSet<L3RowKey>,
}

/// L3VXLAN ifindex, next hop and Router MAC of a route.
pub(crate) type L3Hop = (u32, IpAddr, MacAddress);

/// An [`L3Hop`] whose routes do not use this Router MAC. `None` if they drop
/// their packets.
pub(crate) type StaleL3Hop = (u32, IpAddr, Option<MacAddress>);

/// Table and prefix of a kernel route, its hop, its IP-VRF, and the Router MAC
/// on record.
pub(crate) type StaleL3Route = (
    (u32, EvpnIpPrefixValue),
    StaleL3Hop,
    IpVrfId,
    Option<MacAddress>,
);

/// Drop reason of [`L3Plan::routes_with_old_mac`], and of routes that drop
/// their packets because their next hop has no neighbor or FDB row. The kernel
/// has the routes.
pub(crate) const ROUTER_MAC_NOT_UPDATED: &str = "router_mac_not_updated";

impl L3Plan {
    /// After the ops of this plan ran: the routes that stay although the FDB or
    /// neighbor row of their new Router MAC was not written.
    pub(crate) fn routes_with_old_mac<'a>(
        &'a self,
        owned: &'a L3OwnedState,
    ) -> impl Iterator<Item = StaleL3Route> + 'a {
        self.ops.iter().filter_map(|op| {
            let DataplaneOp::AddRemoteIpRoute {
                vrf_id,
                prefix,
                table_id,
                l3vxlan_ifindex,
                next_hop,
                router_mac,
            } = op
            else {
                return None;
            };
            let route = (*table_id, *prefix);
            let old_mac = owned.installs.get(&route)?.router_mac;
            let neighbor = owned.kernel_neighbors.get(&(*l3vxlan_ifindex, *next_hop));
            let row = L3RowKey::Route(route);
            (self.restores.contains(&row)
                && !owned.missing.contains(&row)
                && old_mac != *router_mac
                && neighbor.is_none_or(|row| row.value != *router_mac))
            .then_some((
                route,
                (*l3vxlan_ifindex, *next_hop, Some(*router_mac)),
                *vrf_id,
                Some(old_mac),
            ))
        })
    }
}

/// Resolved install target derived from one `(vrf, prefix)` in
/// `want`. Carries every identity the apply path needs.
#[derive(Debug, Clone)]
struct Target {
    targets: L3RouteTargetSet,
    gateway_dst: Option<L3FdbDst>,
    router_mac: MacAddress,
    l3vxlan_ifindex: u32,
    table_id: u32,
}

impl Target {
    fn shape_matches(&self, install: &InstallState) -> bool {
        self.targets == install.targets
            && self.router_mac == install.router_mac
            && self.l3vxlan_ifindex == install.l3vxlan_ifindex
    }

    fn next_hops(&self) -> &[IpAddr] {
        self.targets.next_hops()
    }

    /// Destination of the Router MAC's FDB row. A nexthop group has none.
    fn fdb_dst(&self) -> Option<L3FdbDst> {
        match &self.targets {
            L3RouteTargetSet::Single { next_hop } => {
                Some(self.gateway_dst.unwrap_or((*next_hop).into()))
            }
            L3RouteTargetSet::AllActive { .. } => None,
        }
    }

    fn l3_nhg_key(&self, vrf_id: IpVrfId) -> L3NhgKey {
        L3NhgKey::new(vrf_id, self.l3vxlan_ifindex, self.router_mac)
    }
}

#[derive(Debug)]
struct Candidate {
    vrf_id: IpVrfId,
    prefix: EvpnIpPrefixValue,
    router_mac: MacAddress,
    l3vxlan_ifindex: u32,
    table_id: u32,
    targets: L3RouteTargetSet,
    /// Where the frames for the gateway host go, if `targets` names one.
    gateway_dst: Option<L3FdbDst>,
    /// An interface-less route: not resolved through an overlay index.
    ordinary: bool,
}

impl Candidate {
    fn fdb_key(&self) -> (u32, MacAddress) {
        (self.l3vxlan_ifindex, self.router_mac)
    }

    /// VTEPs and VNI that the FDB row must name.
    fn fdb_value(&self) -> (&[IpAddr], Option<u32>) {
        match &self.gateway_dst {
            Some(dst) => (std::slice::from_ref(&dst.vtep), dst.vni),
            None => (self.targets.next_hops(), None),
        }
    }

    fn representative_next_hop(&self) -> IpAddr {
        self.targets.representative_next_hop()
    }
}

/// Compute the next L3 plan from the desired projection + current
/// owned state + the per-VRF Ready / ifindex map.
///
/// `ready_l3vxlan_ifindex` is `IpVrfId → l3vxlan_ifindex` for every
/// VRF whose readiness probe returned `Ready`. Not-Ready VRFs are
/// simply absent from the map (the diff treats them as "no install"
/// → withdraw everything we own).
///
/// # Panics
///
/// Panics if an internally derived nexthop-group key has no matching
/// desired route.
#[expect(
    clippy::too_many_lines,
    reason = "the L3 diff keeps all dependent kernel object comparisons in order"
)]
#[must_use]
pub fn compute_l3_diff(
    intent: &RemoteIpPrefixTable,
    owned: &L3OwnedState,
    l3_groups: &L3FdbNhgOwnedMap,
    ready_l3vxlan_ifindex: &BTreeMap<IpVrfId, u32>,
    ip_vrfs: &IpVrfTable,
) -> L3Plan {
    let mut plan = L3Plan::default();

    // ── Build `want` ───────────────────────────────────────────
    let want = build_want(intent, ip_vrfs, ready_l3vxlan_ifindex, &mut plan);

    // ── Compute desired resolution maps from `want` ────────────
    //
    // Each entry carries `(owner VRF, programmed value)`. The values
    // matter: kernel neighbor rows are `(dev, dst) → lladdr` and FDB
    // rows are `(dev, lladdr) → dst or NHG`. `build_want` already drops
    // prefixes that need another FDB value, and overlay-index prefixes
    // that need another neighbor value, for the same key. Only ordinary
    // prefixes of one VTEP can differ in the Router MAC, for example
    // while the VTEP changes it. The owner is also part of the desired identity: a Ready
    // VRF that reuses an ifindex and value must not be suppressed by
    // an older VRF's receipt. First definition wins, matching the
    // previous op-owner map.
    let mut desired_neighbors: BTreeMap<(u32, IpAddr), (IpVrfId, MacAddress)> = BTreeMap::new();
    let mut desired_fdb = BTreeMap::new();
    let mut desired_l3_groups: BTreeMap<(IpVrfId, EvpnIpPrefixValue), (L3NhgKey, Vec<IpAddr>)> =
        BTreeMap::new();
    // Physical `(table, prefix)` → group. A table migration can leave
    // the old table's receipt alive for the same `(vrf, prefix)`; its
    // group ref is released only when that physical receipt leaves
    // `want`, never because the logical route moved tables.
    let mut desired_physical_groups: BTreeMap<(u32, EvpnIpPrefixValue), L3NhgKey> = BTreeMap::new();
    for ((vrf_id, prefix), target) in &want {
        for next_hop in target.next_hops() {
            desired_neighbors
                .entry((target.l3vxlan_ifindex, *next_hop))
                .or_insert((*vrf_id, target.router_mac));
        }
        // A destination and an NHID occupy the same physical slot. Neither
        // is a stale key for Phase D while the other is desired.
        desired_fdb
            .entry((target.l3vxlan_ifindex, target.router_mac))
            .or_insert((*vrf_id, target));
        if let L3RouteTargetSet::AllActive { next_hops } = &target.targets {
            let group_key = target.l3_nhg_key(*vrf_id);
            desired_l3_groups.insert((*vrf_id, *prefix), (group_key, next_hops.clone()));
            desired_physical_groups.insert((target.table_id, *prefix), group_key);
        }
    }

    // FDB rows to write. A neighbor that names such a MAC, but is to name
    // another one or go away, would send its routes to the wrong VTEP then.
    // It leaves the MAC first.
    let writes_fdb = |ifindex: u32, mac: MacAddress| {
        let Some((vrf_id, target)) = desired_fdb.get(&(ifindex, mac)) else {
            return false;
        };
        target.fdb_dst().is_some_and(|dst| {
            owned
                .kernel_fdb
                .get(&(ifindex, mac))
                .is_none_or(|row| row.vrf_id != *vrf_id || row.value != dst)
        })
    };
    let leaving: BTreeMap<(u32, IpAddr), L3ResolutionReceipt<MacAddress>> = owned
        .kernel_neighbors
        .iter()
        .filter(|(row, receipt)| {
            writes_fdb(row.0, receipt.value)
                && !owned.foreign_fdb.contains(&(row.0, receipt.value))
                && desired_neighbors
                    .get(row)
                    .is_none_or(|(_, mac)| *mac != receipt.value)
        })
        .map(|(row, receipt)| (*row, *receipt))
        .collect();
    let left_first: BTreeSet<(u32, MacAddress)> = leaving
        .iter()
        .map(|(row, receipt)| (row.0, receipt.value))
        .collect();
    // The kernel route holds no Router MAC. If its next hop stays, the route
    // stays too, and the FDB and neighbor rows carry a changed MAC.
    let route_stays = |target: &Target, install: &InstallState| match target.targets {
        L3RouteTargetSet::Single { .. } => {
            target.targets == install.targets && target.l3vxlan_ifindex == install.l3vxlan_ifindex
        }
        L3RouteTargetSet::AllActive { .. } => target.shape_matches(install),
    };

    // ── Phase A: route removes ─────────────────────────────────
    //
    // Any owned install whose shape no longer matches `want` (or
    // whose prefix dropped from `want` entirely) has its route
    // torn down first. Resolution-row removal happens in Phase D
    // once we've torn down every dependent route.
    for (&(table_id, prefix), install) in &owned.installs {
        // A successor VRF wanting this physical slot replaces the route
        // in Phase C. Keep forwarding and keep the old receipt until ACK.
        let wanted = ip_vrfs
            .get_by_table_id(table_id)
            .and_then(|vrf| want.get(&(vrf.id, prefix)).map(|target| (vrf.id, target)));
        if wanted
            .is_some_and(|(owner, target)| owner != install.vrf_id || route_stays(target, install))
        {
            continue;
        }
        if install.route_installed {
            push_remove_route(&mut plan.ops, table_id, prefix, install);
        }
    }

    // ── Phase A2: stale all-active group refs ──────────────────
    //
    // The route has already been removed for any shape change above,
    // so it is now safe to tear down stale L3 FDB-NHG refs before a
    // new InstallL3FdbNhg records the route against a replacement
    // group.
    for (route, group_key) in l3_groups.iter_cleanup_refs() {
        if desired_physical_groups.get(route) == Some(group_key) {
            continue;
        }
        let (table_id, prefix) = *route;
        plan.ops.push(DataplaneOp::RemoveL3FdbNhg {
            vrf_id: group_key.vrf_id,
            table_id,
            prefix,
            group_key: *group_key,
            router_mac: group_key.router_mac,
            l3vxlan_ifindex: group_key.l3vxlan_ifindex,
        });
    }

    // ── Phase B: resolution adds (or replaces) ─────────────────
    //
    // Order: FDB adds, then neighbor adds: a neighbor of a standing
    // route must not name a MAC without an FDB row. Emit an add when the key
    // is missing, its receipt names a different owner VRF (a new
    // Ready VRF reuses the ifindex), or its receipt value differs
    // (router-MAC/VTEP drift); `.replace()` makes the latter two
    // atomic. Without the owner check an old VRF's receipt would
    // suppress the new owner's install; without the value check a
    // router-MAC-stable VTEP migration would silently misforward.
    // The receipt moves only in `record_l3_success` for a confirmed
    // Add, so a failed write re-emits next pass.
    let mut moves = Vec::new();
    for ((idx, router_mac), (vrf_id, target)) in &desired_fdb {
        let installed = owned.kernel_fdb.get(&(*idx, *router_mac));
        let Some(dst) = target.fdb_dst() else {
            // Linux refuses to replace a destination with an NHID in place.
            // Remove the exact owned scalar before any group installs.
            if let Some(receipt) = installed {
                plan.ops.push(DataplaneOp::RemoveL3VxlanFdb {
                    vrf_id: receipt.vrf_id,
                    l3vxlan_ifindex: *idx,
                    router_mac: *router_mac,
                });
            }
            continue;
        };
        if writes_fdb(*idx, *router_mac) {
            let ops = if left_first.contains(&(*idx, *router_mac)) {
                &mut moves
            } else {
                &mut plan.ops
            };
            ops.push(DataplaneOp::AddL3VxlanFdb {
                vrf_id: *vrf_id,
                l3vxlan_ifindex: *idx,
                router_mac: *router_mac,
                dst,
            });
        }
    }
    for (row, receipt) in &leaving {
        plan.ops.push(DataplaneOp::RemoveL3Neighbor {
            vrf_id: receipt.vrf_id,
            l3vxlan_ifindex: row.0,
            next_hop: row.1,
        });
    }
    plan.ops.append(&mut moves);
    for ((idx, nh), (vrf_id, desired_router_mac)) in &desired_neighbors {
        let installed = owned.kernel_neighbors.get(&(*idx, *nh));
        let changed =
            installed.is_none_or(|r| r.vrf_id != *vrf_id || r.value != *desired_router_mac);
        let row = L3RowKey::Neighbor((*idx, *nh));
        let missing = owned.missing.contains(&row);
        if changed || missing || owned.unstamped.contains(&(*idx, *nh)) {
            if !changed && missing {
                plan.restores.insert(row);
            }
            plan.ops.push(DataplaneOp::AddL3Neighbor {
                vrf_id: *vrf_id,
                l3vxlan_ifindex: *idx,
                next_hop: *nh,
                router_mac: *desired_router_mac,
            });
        }
    }
    for ((vrf_id, prefix), (group_key, members)) in &desired_l3_groups {
        let target = want
            .get(&(*vrf_id, *prefix))
            .expect("desired_l3_groups keys come from want");
        let needs_install = match l3_groups.group(group_key) {
            None => true,
            Some(group) => {
                group.members.iter().copied().collect::<Vec<_>>() != *members
                    || l3_groups.route_group(&(target.table_id, *prefix)) != Some(*group_key)
            }
        };
        if needs_install {
            plan.ops.push(DataplaneOp::InstallL3FdbNhg {
                vrf_id: *vrf_id,
                table_id: target.table_id,
                prefix: *prefix,
                group_key: *group_key,
                router_mac: target.router_mac,
                l3vxlan_ifindex: target.l3vxlan_ifindex,
                members: members.clone(),
            });
        }
    }

    // ── Phase C: route adds ────────────────────────────────────
    //
    // For each `want` entry whose owned install is missing, has a
    // shape mismatch, has `route_installed=false`, or was not in the
    // last read, emit `AddRemoteIpRoute`. The shape-mismatch case is covered by
    // Phase A's RemoveRemoteIpRoute earlier in the same plan — the
    // apply path executes them in order, so the kernel sees
    // remove then add for shape transitions. If only the Router MAC
    // changed, the add finds the route in place and renews its record.
    for ((vrf_id, prefix), target) in &want {
        let needs_route = match owned.installs.get(&(target.table_id, *prefix)) {
            None => true,
            Some(install) if install.vrf_id != *vrf_id || !route_stays(target, install) => true,
            Some(install) if !install.route_installed => true,
            Some(install) => {
                let row = L3RowKey::Route((target.table_id, *prefix));
                (!target.shape_matches(install) || owned.missing.contains(&row))
                    && plan.restores.insert(row)
            }
        };
        if needs_route {
            match &target.targets {
                L3RouteTargetSet::Single { next_hop } => {
                    plan.ops.push(DataplaneOp::AddRemoteIpRoute {
                        vrf_id: *vrf_id,
                        prefix: *prefix,
                        table_id: target.table_id,
                        l3vxlan_ifindex: target.l3vxlan_ifindex,
                        next_hop: *next_hop,
                        router_mac: target.router_mac,
                    });
                }
                L3RouteTargetSet::AllActive { next_hops } => {
                    plan.ops.push(DataplaneOp::AddRemoteIpRouteEcmp {
                        vrf_id: *vrf_id,
                        prefix: *prefix,
                        table_id: target.table_id,
                        l3vxlan_ifindex: target.l3vxlan_ifindex,
                        next_hops: next_hops.clone(),
                        router_mac: target.router_mac,
                    });
                }
            }
        }
    }

    // ── Phase D: resolution removes ────────────────────────────
    //
    // Any kernel resolution row whose key is no longer in
    // `desired_*` is torn down. Order: neighbor removes, then FDB
    // removes (the reverse of the adds in Phase B).
    //
    // Value drift on a key that *is* still desired does NOT remove
    // here — Phase B already emitted a `.replace()` AddL3* op for
    // it, which the kernel applies atomically. Emitting Remove +
    // Add for the same key would leave a brief window with no
    // resolution row, and the AddL3* replace is sufficient.
    //
    // The remove op names the receipt's VRF: the row and its
    // programming VRF share one lifetime, so cleanup stays exact even
    // after every route install for that VRF is gone. No synthetic
    // fallback and no current-ifindex owner inference — either would
    // authorize or withhold the delete against another VRF's identity.
    for ((idx, nh), receipt) in &owned.kernel_neighbors {
        let row = (*idx, *nh);
        if !desired_neighbors.contains_key(&row) && !leaving.contains_key(&row) {
            plan.ops.push(DataplaneOp::RemoveL3Neighbor {
                vrf_id: receipt.vrf_id,
                l3vxlan_ifindex: *idx,
                next_hop: *nh,
            });
        }
    }
    for ((idx, router_mac), receipt) in &owned.kernel_fdb {
        if !desired_fdb.contains_key(&(*idx, *router_mac)) {
            plan.ops.push(DataplaneOp::RemoveL3VxlanFdb {
                vrf_id: receipt.vrf_id,
                l3vxlan_ifindex: *idx,
                router_mac: *router_mac,
            });
        }
    }

    plan
}

type PrefixKey = (IpVrfId, EvpnIpPrefixValue);
type FdbRow = (Vec<IpAddr>, Option<u32>);

/// Build the validated `want` set and record drops.
#[expect(
    clippy::too_many_lines,
    reason = "the main conflict check stays in one pass and the fallback pass follows it"
)]
fn build_want(
    intent: &RemoteIpPrefixTable,
    ip_vrfs: &IpVrfTable,
    ready_l3vxlan_ifindex: &BTreeMap<IpVrfId, u32>,
    plan: &mut L3Plan,
) -> BTreeMap<(IpVrfId, EvpnIpPrefixValue), Target> {
    let mut candidates: Vec<Candidate> = Vec::new();
    for ((vrf_id, prefix), entry) in intent.iter() {
        let Some(vrf) = ip_vrfs.iter().find(|v| v.id == *vrf_id) else {
            // Projection produced an entry for an unknown VRF; drop
            // silently — the projection-side `DropReason` would have
            // already caught this if reachable.
            continue;
        };
        let Some(ifindex) = ready_l3vxlan_ifindex.get(vrf_id).copied() else {
            plan.drops.push(L3Drop::NotReady {
                vrf_id: *vrf_id,
                prefix: *prefix,
            });
            continue;
        };
        if let Some(candidate) = build_candidate(*vrf_id, *prefix, entry, vrf, ifindex, plan) {
            candidates.push(candidate);
        }
    }

    // ── Router MAC conflict detection ──────────────────────────
    //
    // The kernel FDB row is `(l3vxlan_ifindex, router_mac) → dst` in
    // the scalar writer and `(l3vxlan_ifindex, router_mac) → NHG
    // members` in the future all-active writer. If two desired
    // entries claim the same key but map it to different normalized
    // target sets, one kernel row would silently misforward the other
    // prefix's traffic. Drop every conflicting entry (operator
    // misconfig — fail loud).
    // The current writer is scalar, but conflict detection is already
    // target-set-aware: a single-target claim and an all-active claim
    // sharing the same `(idx, router_mac)` are compatible only when
    // their normalized target members are identical.
    let (ordinary, overlay): (Vec<_>, Vec<_>) = candidates.iter().partition(|c| c.ordinary);
    let conflicting = conflicting_fdb_keys(&ordinary);
    let mut want: BTreeMap<(IpVrfId, EvpnIpPrefixValue), Target> = BTreeMap::new();
    for candidate in ordinary {
        let conflict = conflicting.contains(&candidate.fdb_key());
        admit_candidate(candidate, conflict, plan, &mut want);
    }
    if overlay.is_empty() {
        return want;
    }

    // An overlay-index route must not change a row of an ordinary route.
    let conflicting = conflicting_fdb_keys(&candidates.iter().collect::<Vec<_>>());
    let mut neighbors: BTreeMap<(u32, IpAddr), MacAddress> = BTreeMap::new();
    for target in want.values() {
        for next_hop in target.next_hops() {
            // The first MAC wins, as in `compute_l3_diff`.
            neighbors
                .entry((target.l3vxlan_ifindex, *next_hop))
                .or_insert(target.router_mac);
        }
    }
    let mut refused_overlay: Vec<&Candidate> = Vec::new();
    let mut refused_conflicts: Vec<(PrefixKey, MacAddress, IpAddr)> = Vec::new();
    for candidate in overlay {
        let conflict = conflicting.contains(&candidate.fdb_key())
            || candidate.targets.next_hops().iter().any(|next_hop| {
                neighbors
                    .get(&(candidate.l3vxlan_ifindex, *next_hop))
                    .is_some_and(|mac| *mac != candidate.router_mac)
            });
        if conflict {
            refused_overlay.push(candidate);
            refused_conflicts.push((
                (candidate.vrf_id, candidate.prefix),
                candidate.router_mac,
                candidate.representative_next_hop(),
            ));
        } else {
            admit_candidate(candidate, false, plan, &mut want);
        }
    }

    // A refused overlay-index prefix may take a kept fallback route that
    // conflicts with nothing admitted so far. Admitted rows never change.
    if refused_overlay.iter().any(|candidate| {
        intent
            .candidates_for(candidate.vrf_id, candidate.prefix)
            .nth(1)
            .is_some()
    }) {
        let mut fdb: BTreeMap<(u32, MacAddress), FdbRow> = BTreeMap::new();
        let mut neighbor_macs: BTreeMap<(u32, IpAddr), MacAddress> = BTreeMap::new();
        for target in want.values() {
            let row = match target.gateway_dst {
                Some(dst) => (vec![dst.vtep], dst.vni),
                None => (target.targets.next_hops().to_vec(), None),
            };
            fdb.entry((target.l3vxlan_ifindex, target.router_mac))
                .or_insert(row);
            for next_hop in target.next_hops() {
                neighbor_macs
                    .entry((target.l3vxlan_ifindex, *next_hop))
                    .or_insert(target.router_mac);
            }
        }
        for candidate in refused_overlay {
            let key = (candidate.vrf_id, candidate.prefix);
            let vrf = ip_vrfs
                .iter()
                .find(|v| v.id == candidate.vrf_id)
                .expect("refused overlay came from a known VRF");
            for entry in intent
                .candidates_for(candidate.vrf_id, candidate.prefix)
                .skip(1)
            {
                let Some(fallback) = build_candidate(
                    candidate.vrf_id,
                    candidate.prefix,
                    entry,
                    vrf,
                    candidate.l3vxlan_ifindex,
                    plan,
                ) else {
                    continue;
                };
                let (next_hops, vni) = fallback.fdb_value();
                let row = (next_hops.to_vec(), vni);
                let conflict = fdb
                    .get(&fallback.fdb_key())
                    .is_some_and(|seen| *seen != row)
                    || fallback.targets.next_hops().iter().any(|next_hop| {
                        neighbor_macs
                            .get(&(fallback.l3vxlan_ifindex, *next_hop))
                            .is_some_and(|mac| *mac != fallback.router_mac)
                    });
                if conflict {
                    refused_conflicts.push((
                        key,
                        fallback.router_mac,
                        fallback.representative_next_hop(),
                    ));
                    continue;
                }
                admit_candidate(&fallback, false, plan, &mut want);
                if want.contains_key(&key) {
                    fdb.entry(fallback.fdb_key()).or_insert(row);
                    for next_hop in fallback.targets.next_hops() {
                        neighbor_macs
                            .entry((fallback.l3vxlan_ifindex, *next_hop))
                            .or_insert(fallback.router_mac);
                    }
                    break;
                }
            }
        }
    }
    for (key, router_mac, conflicting_next_hop) in refused_conflicts {
        plan.drops.push(L3Drop::RouterMacConflict {
            vrf_id: key.0,
            prefix: key.1,
            router_mac,
            conflicting_next_hop,
            fallback_installed: want.contains_key(&key),
        });
    }
    want
}

fn build_candidate(
    vrf_id: IpVrfId,
    prefix: EvpnIpPrefixValue,
    entry: &RemoteIpPrefixEntry,
    vrf: &IpVrf,
    l3vxlan_ifindex: u32,
    plan: &mut L3Plan,
) -> Option<Candidate> {
    let targets = L3RouteTargetSet::from_entry(entry);
    let mismatched_next_hop = targets
        .next_hops()
        .iter()
        .copied()
        .find(|next_hop| !family_matches(prefix, *next_hop));
    if let Some(next_hop) = mismatched_next_hop {
        plan.drops.push(L3Drop::FamilyMismatch {
            vrf_id,
            prefix,
            next_hop,
        });
        return None;
    }
    if !family_matches(prefix, vrf.local_vtep_ip) {
        plan.drops.push(L3Drop::FamilyMismatch {
            vrf_id,
            prefix,
            next_hop: vrf.local_vtep_ip,
        });
        return None;
    }
    let (targets, gateway_dst) = match entry.kind {
        RemoteIpPrefixKind::Gateway { route_via, l2vni } => (
            L3RouteTargetSet::Single {
                next_hop: route_via,
            },
            Some(L3FdbDst {
                vtep: entry.next_hop,
                vni: Some(l2vni.as_u32()),
            }),
        ),
        RemoteIpPrefixKind::InterfaceLess | RemoteIpPrefixKind::Esi => (targets, None),
    };
    Some(Candidate {
        vrf_id,
        prefix,
        router_mac: entry.router_mac,
        l3vxlan_ifindex,
        table_id: vrf.table_id,
        targets,
        gateway_dst,
        ordinary: entry.kind == RemoteIpPrefixKind::InterfaceLess,
    })
}

fn conflicting_fdb_keys(candidates: &[&Candidate]) -> BTreeSet<(u32, MacAddress)> {
    let mut by_mac: BTreeMap<_, BTreeSet<_>> = BTreeMap::new();
    for candidate in candidates {
        by_mac
            .entry(candidate.fdb_key())
            .or_default()
            .insert(candidate.fdb_value());
    }
    by_mac
        .iter()
        .filter(|(_, target_sets)| target_sets.len() > 1)
        .map(|(key, _)| *key)
        .collect()
}

/// Adds the prefix to `want`, or records why it is dropped.
fn admit_candidate(
    candidate: &Candidate,
    conflict: bool,
    plan: &mut L3Plan,
    want: &mut BTreeMap<(IpVrfId, EvpnIpPrefixValue), Target>,
) {
    if conflict {
        plan.drops.push(L3Drop::RouterMacConflict {
            vrf_id: candidate.vrf_id,
            prefix: candidate.prefix,
            router_mac: candidate.router_mac,
            conflicting_next_hop: candidate.representative_next_hop(),
            fallback_installed: false,
        });
        return;
    }
    if let L3RouteTargetSet::AllActive { next_hops } = &candidate.targets
        && next_hops.len() < 2
    {
        plan.drops.push(L3Drop::UnsupportedAllActiveTargetSet {
            vrf_id: candidate.vrf_id,
            prefix: candidate.prefix,
            router_mac: candidate.router_mac,
            candidates: next_hops.len(),
        });
        return;
    }

    want.insert(
        (candidate.vrf_id, candidate.prefix),
        Target {
            targets: candidate.targets.clone(),
            gateway_dst: candidate.gateway_dst,
            router_mac: candidate.router_mac,
            l3vxlan_ifindex: candidate.l3vxlan_ifindex,
            table_id: candidate.table_id,
        },
    );
}

fn push_remove_route(
    ops: &mut Vec<DataplaneOp>,
    table_id: u32,
    prefix: EvpnIpPrefixValue,
    install: &InstallState,
) {
    match &install.targets {
        L3RouteTargetSet::Single { next_hop } => {
            ops.push(DataplaneOp::RemoveRemoteIpRoute {
                vrf_id: install.vrf_id,
                prefix,
                table_id,
                l3vxlan_ifindex: install.l3vxlan_ifindex,
                next_hop: *next_hop,
            });
        }
        L3RouteTargetSet::AllActive { next_hops } => {
            ops.push(DataplaneOp::RemoveRemoteIpRouteEcmp {
                vrf_id: install.vrf_id,
                prefix,
                table_id,
                l3vxlan_ifindex: install.l3vxlan_ifindex,
                next_hops: next_hops.clone(),
            });
        }
    }
}

fn record_route_install_success(
    owned: &mut L3OwnedState,
    vrf_id: IpVrfId,
    table_id: u32,
    prefix: EvpnIpPrefixValue,
    l3vxlan_ifindex: u32,
    router_mac: MacAddress,
    targets: L3RouteTargetSet,
) {
    owned.record_install(
        (table_id, prefix),
        InstallState {
            route_installed: true,
            next_hop: targets.first(),
            targets,
            router_mac,
            l3vxlan_ifindex,
            vrf_id,
        },
    );
}

/// Apply a successful op to the owned state. Called once per
/// `Ok(())` from `Dataplane::apply`. Failed ops leave the state
/// unchanged so the next reconcile pass retries.
///
/// Every receipt is formed from the acknowledged op itself, never by
/// searching the intent or the current Ready map: the op names the
/// physical identity the kernel was asked to program, so a plan
/// applied after a config reload still records what was actually
/// written.
#[allow(
    clippy::too_many_lines,
    reason = "exhaustive dispatch requires each new dataplane op to declare whether it records an L3 receipt"
)]
pub fn record_l3_success(owned: &mut L3OwnedState, op: &DataplaneOp) {
    match op {
        DataplaneOp::AddRemoteIpRoute {
            vrf_id,
            prefix,
            table_id,
            l3vxlan_ifindex,
            next_hop,
            router_mac,
        } => {
            record_route_install_success(
                owned,
                *vrf_id,
                *table_id,
                *prefix,
                *l3vxlan_ifindex,
                *router_mac,
                L3RouteTargetSet::Single {
                    next_hop: *next_hop,
                },
            );
        }
        DataplaneOp::AddRemoteIpRouteEcmp {
            vrf_id,
            prefix,
            table_id,
            l3vxlan_ifindex,
            next_hops,
            router_mac,
        } => {
            record_route_install_success(
                owned,
                *vrf_id,
                *table_id,
                *prefix,
                *l3vxlan_ifindex,
                *router_mac,
                L3RouteTargetSet::AllActive {
                    next_hops: next_hops.clone(),
                },
            );
        }
        DataplaneOp::RemoveRemoteIpRoute {
            table_id, prefix, ..
        }
        | DataplaneOp::RemoveRemoteIpRouteEcmp {
            table_id, prefix, ..
        } => {
            owned.record_remove(&(*table_id, *prefix));
        }
        DataplaneOp::AddL3Neighbor {
            vrf_id,
            l3vxlan_ifindex,
            next_hop,
            router_mac,
        } => {
            owned.unstamped.remove(&(*l3vxlan_ifindex, *next_hop));
            owned.kernel_neighbors.insert(
                (*l3vxlan_ifindex, *next_hop),
                L3ResolutionReceipt {
                    vrf_id: *vrf_id,
                    value: *router_mac,
                },
            );
        }
        DataplaneOp::RemoveL3Neighbor {
            l3vxlan_ifindex,
            next_hop,
            ..
        } => {
            owned.unstamped.remove(&(*l3vxlan_ifindex, *next_hop));
            owned
                .kernel_neighbors
                .remove(&(*l3vxlan_ifindex, *next_hop));
        }
        DataplaneOp::AddL3VxlanFdb {
            vrf_id,
            l3vxlan_ifindex,
            router_mac,
            dst,
        } => {
            // Insert-or-replace with the VRF whose confirmed write
            // programmed the row.
            owned.kernel_fdb.insert(
                (*l3vxlan_ifindex, *router_mac),
                L3ResolutionReceipt {
                    vrf_id: *vrf_id,
                    value: *dst,
                },
            );
        }
        DataplaneOp::RemoveL3VxlanFdb {
            l3vxlan_ifindex,
            router_mac,
            ..
        } => {
            owned.kernel_fdb.remove(&(*l3vxlan_ifindex, *router_mac));
        }
        DataplaneOp::AddPeerSyncFdb { .. }
        | DataplaneOp::RemovePeerSyncFdb { .. }
        | DataplaneOp::AddRemoteFdb { .. }
        | DataplaneOp::UpdateRemoteFdb { .. }
        | DataplaneOp::RemoveRemoteFdb { .. }
        | DataplaneOp::AddFloodFdb { .. }
        | DataplaneOp::RemoveFloodFdb { .. }
        | DataplaneOp::SetBumPortFlags { .. }
        | DataplaneOp::SetAcPortState { .. }
        | DataplaneOp::CreateManagedBridge { .. }
        | DataplaneOp::RemoveManagedBridge { .. }
        | DataplaneOp::CreateManagedVxlan { .. }
        | DataplaneOp::RemoveManagedVxlan { .. }
        | DataplaneOp::CreateManagedSvdVxlan { .. }
        | DataplaneOp::RemoveManagedSvdVxlan { .. }
        | DataplaneOp::CreateManagedVrf { .. }
        | DataplaneOp::RemoveManagedVrf { .. }
        | DataplaneOp::CreateManagedL3Vxlan { .. }
        | DataplaneOp::RemoveManagedL3Vxlan { .. }
        | DataplaneOp::CreateManagedVlanUpper { .. }
        | DataplaneOp::RemoveManagedVlanUpper { .. }
        | DataplaneOp::InstallFdbNhg { .. }
        | DataplaneOp::UpdateFdbNhgMembers { .. }
        | DataplaneOp::RemoveFdbNhg { .. }
        | DataplaneOp::InstallL3FdbNhg { .. }
        | DataplaneOp::RemoveL3FdbNhg { .. } => {
            // L2 FDB / BUM / AC-gate / FDB-NHG ops have their own
            // owned state.
        }
    }
}

fn family_matches(prefix: EvpnIpPrefixValue, addr: IpAddr) -> bool {
    matches!(
        (prefix, addr),
        (EvpnIpPrefixValue::V4(_), IpAddr::V4(_)) | (EvpnIpPrefixValue::V6(_), IpAddr::V6(_))
    )
}

#[cfg(test)]
#[allow(
    clippy::unwrap_used,
    reason = "the test helper constructs a fixed valid six-octet MAC address"
)]
mod tests {
    use super::*;

    type FdbKey = (u32, MacAddress);
    type FdbValue = (Vec<IpAddr>, Option<u32>);
    type NeighborKey = (u32, IpAddr);

    fn candidate_neighbor_keys(candidate: &Candidate) -> impl Iterator<Item = (u32, IpAddr)> + '_ {
        candidate
            .targets
            .next_hops()
            .iter()
            .map(|next_hop| (candidate.l3vxlan_ifindex, *next_hop))
    }
    use rustbgpd_evpn::ip_vrf::{
        IpVrf, ProjectedIpPrefixRoute, ProjectedOverlayIndexRoute, RemoteIpPrefixEntry,
        project_ip_prefix_routes, project_ip_prefix_routes_with_overlay_index,
    };
    use rustbgpd_evpn::{EthernetSegmentIdentifier, Ipv4Prefix};
    use std::net::{IpAddr, Ipv4Addr};

    fn mac(b: u8) -> MacAddress {
        MacAddress::new([0xaa, 0xbb, 0xcc, 0xdd, 0xee, b])
    }

    fn vrf(id: u32, table_id: u32, vtep: IpAddr) -> IpVrf {
        IpVrf::new(
            format!("vrf{id}"),
            IpVrfId::new(id).unwrap(),
            format!("65000:{id}")
                .parse::<rustbgpd_evpn::RouteDistinguisher>()
                .unwrap(),
            vec![
                format!("65000:{id}")
                    .parse::<rustbgpd_evpn::RouteTarget>()
                    .unwrap(),
            ],
            vtep,
            mac(0x10),
            format!("vrf{id}"),
            format!("l3vxlan{id}"),
            table_id,
        )
        .unwrap()
    }

    fn one_vrf_table(id: u32, table_id: u32, vtep: IpAddr) -> IpVrfTable {
        let mut t = IpVrfTable::new();
        t.insert(vrf(id, table_id, vtep)).unwrap();
        t
    }

    fn v4(octets: [u8; 4], len: u8) -> EvpnIpPrefixValue {
        EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::from(octets), len))
    }

    fn ip4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
        IpAddr::V4(Ipv4Addr::new(a, b, c, d))
    }

    fn receipt<T>(vrf: u32, value: T) -> L3ResolutionReceipt<T> {
        L3ResolutionReceipt {
            vrf_id: IpVrfId::new(vrf).unwrap(),
            value,
        }
    }

    /// Build a `RemoteIpPrefixTable` containing a list of routes
    /// for a single VRF. The routes here are pre-built
    /// `ProjectedIpPrefixRoute`s — we pass them through the pure
    /// projection helper so the resulting table looks identical
    /// to one the supervisor would produce.
    fn intent_with(
        ip_vrfs: &IpVrfTable,
        routes: Vec<ProjectedIpPrefixRoute>,
    ) -> RemoteIpPrefixTable {
        project_ip_prefix_routes(ip_vrfs, routes)
    }

    fn t5(
        prefix: EvpnIpPrefixValue,
        next_hop: IpAddr,
        vni: u32,
        rmac: MacAddress,
    ) -> ProjectedIpPrefixRoute {
        let gateway = match prefix {
            EvpnIpPrefixValue::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            EvpnIpPrefixValue::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
        };
        ProjectedIpPrefixRoute {
            rd: format!("65000:{vni}").parse().unwrap(),
            prefix,
            next_hop,
            gateway,
            esi: EthernetSegmentIdentifier::ZERO,
            ethernet_tag: rustbgpd_evpn::EthernetTagId(0),
            l3vni: vni,
            route_targets: vec![format!("65000:{vni}").parse().unwrap()],
            router_mac: Some(rmac),
        }
    }

    fn all_active_intent(
        vrf_id: IpVrfId,
        prefix: EvpnIpPrefixValue,
        next_hops: Vec<IpAddr>,
        rmac: MacAddress,
    ) -> RemoteIpPrefixTable {
        let mut intent = RemoteIpPrefixTable::new();
        let entry = RemoteIpPrefixEntry::all_active(prefix, next_hops, vrf_id.as_u32(), rmac)
            .expect("test all-active target set must be non-empty");
        intent.insert_resolved(vrf_id, entry);
        intent
    }

    /// Cold start with one prefix → three ops in canonical phase
    /// order: FDB add (B) → neighbor add (B) → route add (C).
    #[test]
    fn cold_start_one_prefix_emits_fdb_then_neighbor_then_route() {
        let prefix = v4([198, 51, 100, 0], 24);
        let nh = ip4(10, 0, 0, 2);
        let rmac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        let intent = intent_with(&ip_vrfs, vec![t5(prefix, nh, 101, rmac)]);
        let owned = L3OwnedState::default();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);

        let plan = compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);
        assert_eq!(plan.drops, vec![]);
        assert_eq!(plan.ops.len(), 3);
        assert!(matches!(plan.ops[0], DataplaneOp::AddL3VxlanFdb { .. }));
        assert!(matches!(plan.ops[1], DataplaneOp::AddL3Neighbor { .. }));
        assert!(matches!(plan.ops[2], DataplaneOp::AddRemoteIpRoute { .. }));
    }

    /// Two prefixes sharing `(idx, vtep, mac)` → second prefix's
    /// plan emits only the route op; the resolution rows already
    /// exist in `kernel_neighbors` / `kernel_fdb`.
    #[test]
    fn second_prefix_sharing_vtep_emits_route_only() {
        let prefix_a = v4([198, 51, 100, 0], 24);
        let prefix_b = v4([198, 51, 101, 0], 24);
        let nh = ip4(10, 0, 0, 2);
        let rmac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        // Simulate "first install already complete".
        let mut owned = L3OwnedState::default();
        owned.record_install(
            (201, prefix_a),
            InstallState {
                route_installed: true,
                next_hop: nh,
                targets: L3RouteTargetSet::Single { next_hop: nh },
                router_mac: rmac,
                l3vxlan_ifindex: 42,
                vrf_id,
            },
        );
        owned.kernel_neighbors.insert((42, nh), receipt(101, rmac));
        owned.kernel_fdb.insert((42, rmac), receipt(101, nh.into()));

        let intent = intent_with(
            &ip_vrfs,
            vec![t5(prefix_a, nh, 101, rmac), t5(prefix_b, nh, 101, rmac)],
        );
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let plan = compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);

        let adds: Vec<_> = plan
            .ops
            .iter()
            .filter(|op| {
                matches!(
                    op,
                    DataplaneOp::AddRemoteIpRoute { .. }
                        | DataplaneOp::AddL3Neighbor { .. }
                        | DataplaneOp::AddL3VxlanFdb { .. }
                )
            })
            .collect();
        assert_eq!(adds.len(), 1, "only the route op should fire, got {adds:?}");
        assert!(matches!(adds[0], DataplaneOp::AddRemoteIpRoute { .. }));
    }

    /// The three row kinds of one L3VXLAN device and one table.
    #[derive(Default)]
    struct Rows {
        routes: BTreeMap<EvpnIpPrefixValue, IpAddr>,
        neighbors: BTreeMap<IpAddr, MacAddress>,
        fdb: BTreeMap<MacAddress, L3FdbDst>,
    }

    impl Rows {
        fn apply(&mut self, op: &DataplaneOp) {
            match op {
                DataplaneOp::AddRemoteIpRoute {
                    prefix, next_hop, ..
                } => {
                    self.routes.insert(*prefix, *next_hop);
                }
                DataplaneOp::RemoveRemoteIpRoute { prefix, .. } => {
                    self.routes.remove(prefix);
                }
                DataplaneOp::AddL3Neighbor {
                    next_hop,
                    router_mac,
                    ..
                } => {
                    self.neighbors.insert(*next_hop, *router_mac);
                }
                DataplaneOp::RemoveL3Neighbor { next_hop, .. } => {
                    self.neighbors.remove(next_hop);
                }
                DataplaneOp::AddL3VxlanFdb {
                    router_mac, dst, ..
                } => {
                    self.fdb.insert(*router_mac, *dst);
                }
                DataplaneOp::RemoveL3VxlanFdb { router_mac, .. } => {
                    self.fdb.remove(router_mac);
                }
                other => panic!("unexpected op {other:?}"),
            }
        }

        /// Inner MAC, VTEP and VNI of a packet for `prefix`.
        fn sent_to(&self, prefix: EvpnIpPrefixValue) -> Option<(MacAddress, IpAddr, Option<u32>)> {
            let mac = *self.neighbors.get(self.routes.get(&prefix)?)?;
            let dst = self.fdb.get(&mac)?;
            Some((mac, dst.vtep, dst.vni))
        }
    }

    /// Two prefixes, two VTEPs and three Router MACs, from each state to each
    /// other one. After every single write, a prefix is sent only to its old
    /// or new VTEP. It is always sent if it keeps its VTEP and no Router MAC of
    /// that VTEP comes from the other one or goes there.
    #[test]
    fn router_mac_changes_keep_the_routes_and_the_vtep() {
        let prefixes = [v4([10, 1, 0, 0], 24), v4([10, 2, 0, 0], 24)];
        let vtep = |state: usize| ip4(10, 0, 0, 2 + u8::from(state >= 3));
        let router_mac = |state: usize| mac([0xaa, 0xbb, 0xcc][state % 3]);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let groups = L3FdbNhgOwnedMap::new();
        let intent = |states: [usize; 2]| {
            let routes = prefixes.iter().zip(states);
            let routes = routes.map(|(p, s)| t5(*p, vtep(s), 101, router_mac(s)));
            intent_with(&ip_vrfs, routes.collect())
        };
        // One MAC on both VTEPs: both prefixes are refused.
        let refused = |[a, b]: [usize; 2]| a != b && a % 3 == b % 3;
        let (mut kept, mut moved) = (0, 0);
        for from in 0..36 {
            for to in 0..36 {
                let (from, to) = ([from / 6, from % 6], [to / 6, to % 6]);
                let mut owned = L3OwnedState::default();
                let mut kernel = Rows::default();
                for op in &compute_l3_diff(&intent(from), &owned, &groups, &ready, &ip_vrfs).ops {
                    kernel.apply(op);
                    record_l3_success(&mut owned, op);
                }
                let mac_moves = |at: IpAddr| {
                    from.iter().any(|a| {
                        let goes = |b: &usize| a % 3 == b % 3 && a != b;
                        to.iter()
                            .any(|b| goes(b) && (vtep(*a) == at || vtep(*b) == at))
                    })
                };
                let plan = compute_l3_diff(&intent(to), &owned, &groups, &ready, &ip_vrfs);
                for op in &plan.ops {
                    kernel.apply(op);
                    record_l3_success(&mut owned, op);
                    for (i, prefix) in prefixes.iter().enumerate() {
                        let sent_to = kernel.sent_to(*prefix).map(|(_, vtep, _)| vtep);
                        let both = [vtep(from[i]), vtep(to[i])];
                        assert!(
                            sent_to.is_none_or(|vtep| both.contains(&vtep)),
                            "{from:?} to {to:?}, prefix {i}: {sent_to:?} after {op:?}"
                        );
                        let installed = !refused(from) && !refused(to);
                        if installed && both[0] == both[1] && !mac_moves(both[0]) {
                            kept += 1;
                            assert!(
                                sent_to.is_some(),
                                "{from:?} to {to:?}, prefix {i}: not sent after {op:?}"
                            );
                        }
                        moved += usize::from(mac_moves(both[0]));
                    }
                }
                let again = compute_l3_diff(&intent(to), &owned, &groups, &ready, &ip_vrfs);
                assert_eq!(again.ops, [], "{from:?} to {to:?}");
                for (i, prefix) in prefixes.iter().enumerate() {
                    let sent_to = kernel.sent_to(*prefix).map(|(_, vtep, _)| vtep);
                    assert_eq!(
                        sent_to,
                        (!refused(to)).then(|| vtep(to[i])),
                        "{from:?} to {to:?}, prefix {i}"
                    );
                }
            }
        }
        assert!(kept > 0 && moved > 0);
    }

    /// Gateway hosts appear, move, change their MAC or VNI, and go away.
    /// Their prefixes sort before and after the ordinary one. After every
    /// single write, the ordinary prefix still leaves with its Router MAC on
    /// the L3VNI.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table lists the life of the gateway hosts"
    )]
    fn gateway_routes_never_change_the_rows_of_ordinary_routes() {
        let [low, ordinary, high] =
            [[10, 50, 0, 0], [172, 16, 20, 0], [192, 168, 0, 0]].map(|p| v4(p, 24));
        let (vtep2, vtep3) = (ip4(10, 0, 0, 2), ip4(10, 0, 0, 3));
        let (gw, gw2) = (ip4(172, 16, 10, 50), ip4(172, 16, 10, 51));
        let router_mac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let mut ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        for vni in [100, 200] {
            let vni = rustbgpd_evpn::EvpnInstanceId::new(vni).unwrap();
            ip_vrfs.mark_referenced_by_l2vni("vrf101".to_string(), vni);
        }
        let host =
            |host_ip, host_mac, next_hop, vni| rustbgpd_evpn::ip_vrf::ProjectedOverlayIndexRoute {
                vni: rustbgpd_evpn::EvpnInstanceId::new(vni).unwrap(),
                host_ip,
                mac: host_mac,
                next_hop,
                mobility_sequence: None,
                sticky: false,
            };
        let both = vec![(low, gw), (high, gw)];
        let bb = Some((mac(0xbb), vtep2, Some(100)));

        let mut owned = L3OwnedState::default();
        let mut kernel = Rows::default();
        // (step, ordinary route, (prefix, gateway), Type 2 routes, where the
        // gateway prefixes go, refused prefixes, FDB rows)
        for (step, with_ordinary, via, hosts, expected, refused, rows) in [
            ("ordinary only", true, vec![], vec![], None, 0, 1),
            (
                "one gateway, two prefixes",
                true,
                both.clone(),
                vec![host(gw, mac(0xbb), vtep2, 100)],
                bb,
                0,
                2,
            ),
            (
                "the host moves",
                true,
                both.clone(),
                vec![host(gw, mac(0xbb), vtep3, 100)],
                Some((mac(0xbb), vtep3, Some(100))),
                0,
                2,
            ),
            (
                "another MAC takes over the address",
                true,
                both.clone(),
                vec![host(gw, mac(0xcc), vtep3, 100)],
                Some((mac(0xcc), vtep3, Some(100))),
                0,
                2,
            ),
            (
                "another VNI",
                true,
                both.clone(),
                vec![host(gw, mac(0xcc), vtep3, 200)],
                Some((mac(0xcc), vtep3, Some(200))),
                0,
                2,
            ),
            ("no Type 2 route", true, both.clone(), vec![], None, 0, 1),
            (
                "the Type 2 route is back",
                true,
                both.clone(),
                vec![host(gw, mac(0xbb), vtep2, 100)],
                bb,
                0,
                2,
            ),
            (
                "one of two prefixes left",
                true,
                vec![(high, gw)],
                vec![host(gw, mac(0xbb), vtep2, 100)],
                bb,
                0,
                2,
            ),
            (
                "two addresses of one host",
                true,
                vec![(low, gw), (high, gw2)],
                vec![
                    host(gw, mac(0xbb), vtep2, 100),
                    host(gw2, mac(0xbb), vtep2, 100),
                ],
                bb,
                0,
                2,
            ),
            ("no gateway prefix", true, vec![], vec![], None, 0, 1),
            (
                "the host has the Router MAC",
                true,
                both.clone(),
                vec![host(gw, router_mac, vtep2, 100)],
                None,
                2,
                1,
            ),
            (
                "the same without the ordinary route",
                false,
                both.clone(),
                vec![host(gw, router_mac, vtep2, 100)],
                Some((router_mac, vtep2, Some(100))),
                0,
                1,
            ),
            (
                "the ordinary route is back",
                true,
                both.clone(),
                vec![host(gw, router_mac, vtep2, 100)],
                None,
                2,
                1,
            ),
            (
                "the gateway has the address of the VTEP",
                true,
                vec![(low, vtep2), (high, vtep2)],
                vec![host(vtep2, mac(0xbb), vtep3, 100)],
                None,
                2,
                1,
            ),
        ] {
            let mut routes: Vec<_> = via
                .iter()
                .map(|&(prefix, gateway)| ProjectedIpPrefixRoute {
                    gateway,
                    router_mac: None,
                    ..t5(prefix, vtep2, 101, router_mac)
                })
                .collect();
            if with_ordinary {
                routes.push(t5(ordinary, vtep2, 101, router_mac));
            }
            let intent = rustbgpd_evpn::ip_vrf::project_ip_prefix_routes_with_overlay_index(
                &ip_vrfs, routes, hosts,
            );
            let own = Some((router_mac, vtep2, None));
            let kept = with_ordinary && kernel.sent_to(ordinary) == own;
            let plan = compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);
            for op in &plan.ops {
                kernel.apply(op);
                record_l3_success(&mut owned, op);
                assert!(
                    !kept || kernel.sent_to(ordinary) == own,
                    "{step}: {op:?} harms the ordinary route"
                );
            }
            assert_eq!(
                kernel.sent_to(ordinary),
                own.filter(|_| with_ordinary),
                "{step}"
            );
            for prefix in [low, high] {
                let wanted = via.iter().any(|(p, _)| *p == prefix);
                assert_eq!(
                    kernel.sent_to(prefix),
                    expected.filter(|_| wanted),
                    "{step}: {prefix:?}"
                );
            }
            assert_eq!(plan.drops.len(), refused, "{step}: {:?}", plan.drops);
            assert!(
                plan.drops
                    .iter()
                    .all(|drop| drop.reason_label() == "router_mac_conflict")
            );
            assert_eq!(kernel.fdb.len(), rows, "{step}: {:?}", kernel.fdb);
            let again =
                compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);
            assert_eq!(again.ops, vec![], "{step}: the plan converges");
        }
        assert_eq!(kernel.neighbors.len(), 1);
    }

    /// An ESI route that needs another MAC for a VTEP, or another VTEP set
    /// for a MAC, is refused. The rows of the ordinary route do not change.
    #[test]
    fn esi_routes_give_way_to_ordinary_routes() {
        let [low, ordinary, high] =
            [[10, 50, 0, 0], [172, 16, 20, 0], [192, 168, 0, 0]].map(|p| v4(p, 24));
        let (vtep2, vtep3) = (ip4(10, 0, 0, 2), ip4(10, 0, 0, 3));
        let vrf_id = IpVrfId::new(101).unwrap();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        let esi = |prefix, hops: &[IpAddr], esi_mac| {
            let mut entry =
                RemoteIpPrefixEntry::all_active(prefix, hops.to_vec(), 101, esi_mac).unwrap();
            if let [hop] = hops {
                entry.targets = RemoteIpPrefixTargets::single(*hop);
            }
            entry
        };
        let plan = |esi_entry: Option<RemoteIpPrefixEntry>| {
            let mut intent = intent_with(&ip_vrfs, vec![t5(ordinary, vtep2, 101, mac(0xaa))]);
            if let Some(entry) = esi_entry {
                intent.insert_resolved(vrf_id, entry);
            }
            let owned = L3OwnedState::default();
            compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs)
        };
        let ordinary_only = plan(None);
        for entry in [
            esi(low, &[vtep2], mac(0xbb)),
            esi(high, &[vtep2], mac(0xbb)),
            esi(low, &[vtep3], mac(0xaa)),
            esi(low, &[vtep2, vtep3], mac(0xbb)),
            esi(high, &[vtep2, vtep3], mac(0xaa)),
        ] {
            let with_esi = plan(Some(entry.clone()));
            assert_eq!(with_esi.ops, ordinary_only.ops, "{entry:?}");
            assert_eq!(with_esi.drops.len(), 1, "{entry:?}");
            assert_eq!(with_esi.drops[0].reason_label(), "router_mac_conflict");
        }
        // The same MAC and VTEP is no conflict.
        assert_eq!(plan(Some(esi(low, &[vtep2], mac(0xaa)))).drops, vec![]);

        // While the VTEP changes its Router MAC, its ordinary routes have two
        // of them. An ESI route must not change which one the neighbor has.
        let neighbor = |esi_entry: Option<RemoteIpPrefixEntry>| {
            let mut intent = intent_with(
                &ip_vrfs,
                vec![
                    t5(ordinary, vtep2, 101, mac(0xa1)),
                    t5(high, vtep2, 101, mac(0xa2)),
                ],
            );
            if let Some(entry) = esi_entry {
                intent.insert_resolved(vrf_id, entry);
            }
            let owned = L3OwnedState::default();
            let plan = compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);
            let macs: Vec<_> = plan
                .ops
                .iter()
                .filter_map(|op| match op {
                    DataplaneOp::AddL3Neighbor { router_mac, .. } => Some(*router_mac),
                    _ => None,
                })
                .collect();
            (macs, plan.drops.len())
        };
        assert_eq!(neighbor(None), (vec![mac(0xa1)], 0));
        assert_eq!(
            neighbor(Some(esi(low, &[vtep2], mac(0xa1)))),
            (vec![mac(0xa1)], 0)
        );
        assert_eq!(
            neighbor(Some(esi(low, &[vtep2], mac(0xa2)))),
            (vec![mac(0xa1)], 1)
        );
    }

    /// Withdrawing one of two shared prefixes keeps the resolution
    /// rows alive — the second prefix still needs them.
    #[test]
    fn withdraw_one_of_two_keeps_shared_neighbor_and_fdb() {
        let prefix_a = v4([198, 51, 100, 0], 24);
        let prefix_b = v4([198, 51, 101, 0], 24);
        let nh = ip4(10, 0, 0, 2);
        let rmac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        let mut owned = L3OwnedState::default();
        for p in [prefix_a, prefix_b] {
            owned.record_install(
                (201, p),
                InstallState {
                    route_installed: true,
                    next_hop: nh,
                    targets: L3RouteTargetSet::Single { next_hop: nh },
                    router_mac: rmac,
                    l3vxlan_ifindex: 42,
                    vrf_id,
                },
            );
        }
        owned.kernel_neighbors.insert((42, nh), receipt(101, rmac));
        owned.kernel_fdb.insert((42, rmac), receipt(101, nh.into()));

        let intent = intent_with(&ip_vrfs, vec![t5(prefix_a, nh, 101, rmac)]);
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let plan = compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);

        let route_removes = plan
            .ops
            .iter()
            .filter(|op| matches!(op, DataplaneOp::RemoveRemoteIpRoute { .. }))
            .count();
        let neighbor_removes = plan
            .ops
            .iter()
            .filter(|op| matches!(op, DataplaneOp::RemoveL3Neighbor { .. }))
            .count();
        let fdb_removes = plan
            .ops
            .iter()
            .filter(|op| matches!(op, DataplaneOp::RemoveL3VxlanFdb { .. }))
            .count();
        assert_eq!(route_removes, 1);
        assert_eq!(neighbor_removes, 0, "neighbor still in desired set");
        assert_eq!(fdb_removes, 0, "FDB still in desired set");
    }

    /// Withdrawing the last prefix on a shared key tears down
    /// route + neighbor + FDB in canonical phase order.
    #[test]
    fn withdraw_last_prefix_tears_down_neighbor_and_fdb() {
        let prefix = v4([198, 51, 100, 0], 24);
        let nh = ip4(10, 0, 0, 2);
        let rmac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        let mut owned = L3OwnedState::default();
        owned.record_install(
            (201, prefix),
            InstallState {
                route_installed: true,
                next_hop: nh,
                targets: L3RouteTargetSet::Single { next_hop: nh },
                router_mac: rmac,
                l3vxlan_ifindex: 42,
                vrf_id,
            },
        );
        owned.kernel_neighbors.insert((42, nh), receipt(101, rmac));
        owned.kernel_fdb.insert((42, rmac), receipt(101, nh.into()));

        let intent = RemoteIpPrefixTable::new();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let plan = compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);

        let kinds: Vec<&str> = plan
            .ops
            .iter()
            .map(|op| match op {
                DataplaneOp::RemoveRemoteIpRoute { .. } => "route",
                DataplaneOp::RemoveL3Neighbor { .. } => "neighbor",
                DataplaneOp::RemoveL3VxlanFdb { .. } => "fdb",
                _ => "other",
            })
            .collect();
        // Phase A (route remove) → Phase D (neighbor remove → fdb remove).
        assert_eq!(kinds, vec!["route", "neighbor", "fdb"]);
    }

    /// IP-VRF drops out of the ready map → every prefix in it is
    /// withdrawn.
    #[test]
    fn vrf_not_ready_drains_all_owned_routes() {
        let prefix = v4([198, 51, 100, 0], 24);
        let nh = ip4(10, 0, 0, 2);
        let rmac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        let mut owned = L3OwnedState::default();
        owned.record_install(
            (201, prefix),
            InstallState {
                route_installed: true,
                next_hop: nh,
                targets: L3RouteTargetSet::Single { next_hop: nh },
                router_mac: rmac,
                l3vxlan_ifindex: 42,
                vrf_id,
            },
        );
        owned.kernel_neighbors.insert((42, nh), receipt(101, rmac));
        owned.kernel_fdb.insert((42, rmac), receipt(101, nh.into()));

        let intent = intent_with(&ip_vrfs, vec![t5(prefix, nh, 101, rmac)]);
        let ready = BTreeMap::new(); // no Ready ifindex → drop

        let plan = compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);
        assert!(matches!(plan.drops.as_slice(), [L3Drop::NotReady { .. }]));
        assert_eq!(plan.ops.len(), 3);
    }

    /// Applying the entire cold-start plan via `record_l3_success`
    /// converges the owned state. A second diff pass against the
    /// same intent emits zero ops.
    #[test]
    fn record_success_makes_diff_idempotent_on_next_pass() {
        let prefix = v4([198, 51, 100, 0], 24);
        let nh = ip4(10, 0, 0, 2);
        let rmac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        let intent = intent_with(&ip_vrfs, vec![t5(prefix, nh, 101, rmac)]);
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);

        let mut owned = L3OwnedState::default();
        let plan = compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);
        for op in &plan.ops {
            record_l3_success(&mut owned, op);
        }
        assert_eq!(
            owned.kernel_neighbors.get(&(42, nh)).copied(),
            Some(receipt(101, rmac)),
            "a successful neighbor write records its VRF with the row"
        );
        assert_eq!(
            owned.kernel_fdb.get(&(42, rmac)).copied(),
            Some(receipt(101, nh.into())),
            "a successful FDB write records its VRF with the row"
        );

        let plan2 = compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);
        assert_eq!(plan2.ops, vec![]);
    }

    /// Regression for review finding #2 (partial-success leak):
    /// `AddL3Neighbor` + `AddL3VxlanFdb` succeed but
    /// `AddRemoteIpRoute` fails. If the operator then removes the
    /// prefix from intent, the next diff pass must emit
    /// `RemoveL3Neighbor` + `RemoveL3VxlanFdb` even though no
    /// install ever recorded `route_installed=true`.
    #[test]
    fn partial_success_cleans_up_when_intent_disappears() {
        let prefix = v4([198, 51, 100, 0], 24);
        let nh = ip4(10, 0, 0, 2);
        let rmac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        // Cold-start plan computed below. We only call
        // `record_l3_success` for the neighbor + FDB ops (simulating
        // a kernel that accepted those but rejected the route).
        let intent = intent_with(&ip_vrfs, vec![t5(prefix, nh, 101, rmac)]);
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let mut owned = L3OwnedState::default();
        let plan = compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);
        for op in &plan.ops {
            if matches!(op, DataplaneOp::AddRemoteIpRoute { .. }) {
                continue; // simulate route apply failure
            }
            record_l3_success(&mut owned, op);
        }
        assert!(owned.installs.is_empty(), "route never installed");
        assert!(owned.kernel_neighbors.contains_key(&(42, nh)));
        assert!(owned.kernel_fdb.contains_key(&(42, rmac)));

        // Intent disappears.
        let empty_intent = RemoteIpPrefixTable::new();
        let cleanup = compute_l3_diff(
            &empty_intent,
            &owned,
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        let kinds: Vec<&str> = cleanup
            .ops
            .iter()
            .map(|op| match op {
                DataplaneOp::RemoveL3Neighbor { .. } => "neighbor",
                DataplaneOp::RemoveL3VxlanFdb { .. } => "fdb",
                _ => "other",
            })
            .collect();
        assert_eq!(
            kinds,
            vec!["neighbor", "fdb"],
            "stranded kernel rows must be cleaned up on the next reconcile"
        );
    }

    /// Regression for review finding #2 (inverse leak):
    /// `RemoveRemoteIpRoute` succeeds, then `RemoveL3Neighbor` fails.
    /// Owned state: route gone from `installs`, neighbor still in
    /// `kernel_neighbors`. Next diff pass must retry the neighbor
    /// remove even though no route remains.
    #[test]
    fn failed_neighbor_remove_retries_on_next_pass() {
        let nh = ip4(10, 0, 0, 2);
        let rmac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        // Simulate post-route-remove state: route gone, kernel
        // resolution rows still present.
        let mut owned = L3OwnedState::default();
        owned.kernel_neighbors.insert((42, nh), receipt(101, rmac));
        owned.kernel_fdb.insert((42, rmac), receipt(101, nh.into()));

        let empty_intent = RemoteIpPrefixTable::new();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let plan = compute_l3_diff(
            &empty_intent,
            &owned,
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        let neighbor_removes = plan
            .ops
            .iter()
            .filter(|op| matches!(op, DataplaneOp::RemoveL3Neighbor { .. }))
            .count();
        let fdb_removes = plan
            .ops
            .iter()
            .filter(|op| matches!(op, DataplaneOp::RemoveL3VxlanFdb { .. }))
            .count();
        assert_eq!(neighbor_removes, 1, "neighbor removal must retry");
        assert_eq!(fdb_removes, 1, "FDB removal must retry");
    }

    /// A resolution row outlives the route install that created it.
    /// Cleanup must name the VRF whose successful write programmed
    /// the row, even when no install remains and another Ready VRF
    /// currently owns the same ifindex. A synthetic fallback or an
    /// ifindex-owner inference would hand the delete to the wrong
    /// VRF's census scope.
    #[test]
    fn orphan_resolution_cleanup_uses_the_programmed_vrf() {
        let nh = ip4(10, 0, 0, 2);
        let rmac = mac(0xaa);
        let original = IpVrfId::new(101).unwrap();
        let replacement = IpVrfId::new(202).unwrap();
        let ip_vrfs = one_vrf_table(202, 202, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut owned = L3OwnedState::default();
        owned.kernel_neighbors.insert((42, nh), receipt(101, rmac));
        owned.kernel_fdb.insert((42, rmac), receipt(101, nh.into()));

        let ready = BTreeMap::from([(original, 42_u32), (replacement, 42_u32)]);
        let plan = compute_l3_diff(
            &RemoteIpPrefixTable::new(),
            &owned,
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );

        assert_eq!(
            plan.ops,
            vec![
                DataplaneOp::RemoveL3Neighbor {
                    vrf_id: original,
                    l3vxlan_ifindex: 42,
                    next_hop: nh,
                },
                DataplaneOp::RemoveL3VxlanFdb {
                    vrf_id: original,
                    l3vxlan_ifindex: 42,
                    router_mac: rmac,
                },
            ],
            "cleanup must retain the programming VRF"
        );
    }

    /// A new Ready VRF that reuses an ifindex and value must not be
    /// suppressed by the previous VRF's receipt. The install is
    /// emitted for the new owner and only a confirmed success moves
    /// the receipt.
    #[test]
    fn reused_ifindex_and_value_installs_for_the_new_owner() {
        let prefix = v4([198, 51, 100, 0], 24);
        let nh = ip4(10, 0, 0, 2);
        let rmac = mac(0xaa);
        let new_owner = IpVrfId::new(202).unwrap();
        let ip_vrfs = one_vrf_table(202, 202, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let intent = intent_with(&ip_vrfs, vec![t5(prefix, nh, 202, rmac)]);
        let ready = BTreeMap::from([(new_owner, 42_u32)]);
        let mut owned = L3OwnedState::default();
        owned.kernel_neighbors.insert((42, nh), receipt(101, rmac));
        owned.kernel_fdb.insert((42, rmac), receipt(101, nh.into()));

        let plan = compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);
        let resolution_adds: Vec<_> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                DataplaneOp::AddL3Neighbor { vrf_id, .. }
                | DataplaneOp::AddL3VxlanFdb { vrf_id, .. } => Some(*vrf_id),
                _ => None,
            })
            .collect();
        assert_eq!(
            resolution_adds,
            vec![new_owner, new_owner],
            "a reused ifindex must install for the new VRF"
        );

        for op in &plan.ops {
            record_l3_success(&mut owned, op);
        }
        assert_eq!(
            owned.kernel_neighbors.get(&(42, nh)).copied(),
            Some(receipt(202, rmac))
        );
        assert_eq!(
            owned.kernel_fdb.get(&(42, rmac)).copied(),
            Some(receipt(202, nh.into()))
        );
    }

    /// Regression for review finding #3: two prefixes claim the
    /// same `(l3vxlan_ifindex, router_mac)` but advertise different
    /// `next_hop` values → both dropped with
    /// `L3Drop::RouterMacConflict`, no `AddL3VxlanFdb` emitted.
    #[test]
    fn router_mac_conflict_drops_both_prefixes() {
        let prefix_a = v4([198, 51, 100, 0], 24);
        let prefix_b = v4([198, 51, 101, 0], 24);
        let nh_a = ip4(10, 0, 0, 2);
        let nh_b = ip4(10, 0, 0, 3);
        let rmac = mac(0xaa); // same MAC, different VTEPs!
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        let intent = intent_with(
            &ip_vrfs,
            vec![t5(prefix_a, nh_a, 101, rmac), t5(prefix_b, nh_b, 101, rmac)],
        );
        let owned = L3OwnedState::default();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let plan = compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);

        // Both prefixes dropped.
        let conflict_drops: Vec<_> = plan
            .drops
            .iter()
            .filter(|d| matches!(d, L3Drop::RouterMacConflict { .. }))
            .collect();
        assert_eq!(conflict_drops.len(), 2, "both prefixes must drop");
        // No FDB add emitted — the conflict drops both candidates.
        assert!(
            plan.ops
                .iter()
                .all(|op| !matches!(op, DataplaneOp::AddL3VxlanFdb { .. })),
            "no FDB add when the (idx, mac) maps to multiple VTEPs",
        );
        // Same for neighbor adds — neither owner survived.
        assert!(
            plan.ops
                .iter()
                .all(|op| !matches!(op, DataplaneOp::AddRemoteIpRoute { .. })),
        );
    }

    /// Two-or-more all-active target-set intent installs per-VTEP
    /// neighbor rows, then the L3 FDB-NHG row, then the ECMP route.
    /// It must not emit scalar L3VXLAN FDB rows.
    #[test]
    fn all_active_target_set_intent_emits_l3_nhg_then_ecmp_route() {
        let prefix = v4([198, 51, 102, 0], 24);
        let rmac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let intent = all_active_intent(
            vrf_id,
            prefix,
            vec![ip4(10, 0, 0, 3), ip4(10, 0, 0, 2), ip4(10, 0, 0, 3)],
            rmac,
        );
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);

        let plan = compute_l3_diff(
            &intent,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );

        assert_eq!(plan.drops.len(), 0);
        assert_eq!(plan.ops.len(), 4, "{:?}", plan.ops);
        assert!(matches!(
            &plan.ops[0],
            DataplaneOp::AddL3Neighbor { next_hop, router_mac, .. }
                if *next_hop == ip4(10, 0, 0, 2) && *router_mac == rmac
        ));
        assert!(matches!(
            &plan.ops[1],
            DataplaneOp::AddL3Neighbor { next_hop, router_mac, .. }
                if *next_hop == ip4(10, 0, 0, 3) && *router_mac == rmac
        ));
        assert!(matches!(
            &plan.ops[2],
            DataplaneOp::InstallL3FdbNhg {
                group_key,
                members,
                router_mac,
                ..
            } if group_key.vrf_id == vrf_id
                && group_key.l3vxlan_ifindex == 42
                && group_key.router_mac == rmac
                && members == &vec![ip4(10, 0, 0, 2), ip4(10, 0, 0, 3)]
                && *router_mac == rmac
        ));
        assert!(matches!(
            &plan.ops[3],
            DataplaneOp::AddRemoteIpRouteEcmp {
                prefix: p,
                next_hops,
                router_mac,
                ..
            } if *p == prefix
                && next_hops == &vec![ip4(10, 0, 0, 2), ip4(10, 0, 0, 3)]
                && *router_mac == rmac
        ));
        assert!(
            !plan
                .ops
                .iter()
                .any(|op| matches!(op, DataplaneOp::AddL3VxlanFdb { .. }))
        );

        let mut scalar = L3OwnedState::default();
        scalar.kernel_fdb.insert(
            (42, rmac),
            L3ResolutionReceipt {
                vrf_id,
                value: ip4(10, 0, 0, 2).into(),
            },
        );
        let replacing =
            compute_l3_diff(&intent, &scalar, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);
        let mut expected = plan.ops;
        expected.insert(
            0,
            DataplaneOp::RemoveL3VxlanFdb {
                vrf_id,
                l3vxlan_ifindex: 42,
                router_mac: rmac,
            },
        );
        assert_eq!(
            replacing.ops, expected,
            "remove the scalar before installing the group, never after"
        );
    }

    /// A one-member all-active set is still an all-active policy
    /// shape, not a single-active route. Downgrading it to the scalar
    /// path would make later member growth change route ownership
    /// semantics under the same prefix.
    #[test]
    fn one_member_all_active_target_set_stays_unsupported_not_scalar() {
        let prefix = v4([198, 51, 103, 0], 24);
        let rmac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let intent = all_active_intent(vrf_id, prefix, vec![ip4(10, 0, 0, 2)], rmac);
        // The projection leaves the prefix to another route in this case.
        assert!(intent.iter().all(|(_, entry)| !entry.is_installable()));
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);

        let plan = compute_l3_diff(
            &intent,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );

        assert_eq!(plan.ops.len(), 0);
        assert!(matches!(
            plan.drops.as_slice(),
            [L3Drop::UnsupportedAllActiveTargetSet { candidates: 1, .. }]
        ));
    }

    #[test]
    fn install_drop_counts_use_bounded_vrf_reason_labels() {
        let prefix = v4([198, 51, 103, 0], 24);
        let rmac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let intent = all_active_intent(vrf_id, prefix, vec![ip4(10, 0, 0, 2)], rmac);
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);

        let plan = compute_l3_diff(
            &intent,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        let counts = drop_counts_by_vrf_reason(&plan.drops, &ip_vrfs);

        assert_eq!(
            counts.get(&(
                "vrf101".to_string(),
                "unsupported_all_active_target_set".to_string(),
            )),
            Some(&1),
        );
        assert_eq!(
            plan.drops[0].reason_label(),
            "unsupported_all_active_target_set"
        );
    }

    #[test]
    fn different_all_active_target_sets_for_router_mac_drop_all_claims() {
        let prefix_a = v4([198, 51, 106, 0], 24);
        let prefix_b = v4([198, 51, 107, 0], 24);
        let nh_a = ip4(10, 0, 0, 2);
        let nh_b = ip4(10, 0, 0, 3);
        let nh_c = ip4(10, 0, 0, 4);
        let rmac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));
        let mut intent = RemoteIpPrefixTable::new();
        intent.insert_resolved(
            vrf_id,
            RemoteIpPrefixEntry::all_active(prefix_a, vec![nh_a, nh_b], 101, rmac).unwrap(),
        );
        intent.insert_resolved(
            vrf_id,
            RemoteIpPrefixEntry::all_active(prefix_b, vec![nh_a, nh_c], 101, rmac).unwrap(),
        );
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);

        let plan = compute_l3_diff(
            &intent,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );

        assert_eq!(
            plan.drops
                .iter()
                .filter(|drop| matches!(drop, L3Drop::RouterMacConflict { .. }))
                .count(),
            2
        );
        assert_eq!(plan.ops.len(), 0);
    }

    /// Regression for review finding #4 (FDB dst drift): the owned
    /// state has an FDB row `(idx, router_mac) → vtep_A`, but the
    /// desired intent maps the same `(idx, router_mac)` to
    /// `vtep_B`. Without value tracking, the diff would see the
    /// `(idx, router_mac)` key in both `desired` and `kernel` and
    /// emit no `AddL3VxlanFdb` — leaving the FDB pointing at
    /// `vtep_A` while the route went to `vtep_B`. Now the diff
    /// emits `AddL3VxlanFdb` so the kernel's `.replace()`
    /// overwrites the dst atomically.
    #[test]
    fn fdb_dst_drift_emits_replace() {
        let prefix = v4([198, 51, 100, 0], 24);
        let old_vtep = ip4(10, 0, 0, 2);
        let new_vtep = ip4(10, 0, 0, 3);
        let rmac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        // Simulate: a previous reconcile installed the prefix
        // pointing at old_vtep. Now the remote PE has migrated the
        // prefix behind the same router MAC to new_vtep — the
        // intent now carries new_vtep for the same (idx, router_mac).
        let mut owned = L3OwnedState::default();
        owned.record_install(
            (201, prefix),
            InstallState {
                route_installed: true,
                next_hop: old_vtep,
                targets: L3RouteTargetSet::Single { next_hop: old_vtep },
                router_mac: rmac,
                l3vxlan_ifindex: 42,
                vrf_id,
            },
        );
        owned
            .kernel_neighbors
            .insert((42, old_vtep), receipt(101, rmac));
        owned
            .kernel_fdb
            .insert((42, rmac), receipt(101, old_vtep.into()));

        let intent = intent_with(&ip_vrfs, vec![t5(prefix, new_vtep, 101, rmac)]);
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let plan = compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);

        // The prefix's identity changed (next_hop), so Phase A
        // emits a RemoveRemoteIpRoute against the old shape, and
        // Phase C emits AddRemoteIpRoute against the new shape.
        // The (idx, router_mac) → dst FDB key is still in
        // `desired_fdb`, but its value has changed → AddL3VxlanFdb
        // is emitted to replace the row with the new dst.
        let fdb_adds: Vec<_> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                DataplaneOp::AddL3VxlanFdb { dst, .. } => Some(dst.vtep),
                _ => None,
            })
            .collect();
        assert_eq!(
            fdb_adds,
            vec![new_vtep],
            "FDB dst drift must emit a replace op targeting the new VTEP",
        );
    }

    /// Regression for review finding #4 (neighbor lladdr drift):
    /// the owned state has a neighbor row `(idx, next_hop) →
    /// router_mac_A`, but the desired intent now maps the same
    /// `(idx, next_hop)` to `router_mac_B` (remote PE rotated its
    /// router MAC). Without value tracking, the diff would emit no
    /// `AddL3Neighbor` and the kernel would keep using the old
    /// lladdr for the inner Ethernet header.
    #[test]
    fn neighbor_lladdr_drift_emits_replace() {
        let prefix = v4([198, 51, 100, 0], 24);
        let nh = ip4(10, 0, 0, 2);
        let old_rmac = mac(0xaa);
        let new_rmac = mac(0xbb);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ip_vrfs = one_vrf_table(101, 201, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)));

        let mut owned = L3OwnedState::default();
        owned.record_install(
            (201, prefix),
            InstallState {
                route_installed: true,
                next_hop: nh,
                targets: L3RouteTargetSet::Single { next_hop: nh },
                router_mac: old_rmac,
                l3vxlan_ifindex: 42,
                vrf_id,
            },
        );
        owned
            .kernel_neighbors
            .insert((42, nh), receipt(101, old_rmac));
        owned
            .kernel_fdb
            .insert((42, old_rmac), receipt(101, nh.into()));

        let intent = intent_with(&ip_vrfs, vec![t5(prefix, nh, 101, new_rmac)]);
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let plan = compute_l3_diff(&intent, &owned, &L3FdbNhgOwnedMap::new(), &ready, &ip_vrfs);

        // The (idx, next_hop) key is still in `desired_neighbors`,
        // but the value (lladdr) has changed → AddL3Neighbor emits
        // the new router_mac.
        let neighbor_adds: Vec<_> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                DataplaneOp::AddL3Neighbor { router_mac, .. } => Some(*router_mac),
                _ => None,
            })
            .collect();
        assert_eq!(
            neighbor_adds,
            vec![new_rmac],
            "neighbor lladdr drift must emit a replace op with the new router MAC",
        );
    }

    /// Regression for the reconcile L3 sweep gate
    /// (`!intent.ip_vrfs.is_empty() || !self.state.l3_owned.is_empty()`):
    /// when config reload removes every `[[evpn_ip_vrfs]]`
    /// entry, the `IpVrfTable` carried on `DataplaneIntent`
    /// becomes empty, but `L3OwnedState` can still hold the
    /// kernel rows we installed before the reload. The diff
    /// must drain every owned row in that case — otherwise
    /// the kernel keeps forwarding through L3VXLAN devices
    /// whose IP-VRF config is gone.
    #[test]
    fn empty_intent_with_non_empty_owned_state_drains_everything() {
        let prefix = v4([198, 51, 100, 0], 24);
        let nh = ip4(10, 0, 0, 2);
        let rmac = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();

        let mut owned = L3OwnedState::default();
        owned.record_install(
            (201, prefix),
            InstallState {
                route_installed: true,
                next_hop: nh,
                targets: L3RouteTargetSet::Single { next_hop: nh },
                router_mac: rmac,
                l3vxlan_ifindex: 42,
                vrf_id,
            },
        );
        owned.kernel_neighbors.insert((42, nh), receipt(101, rmac));
        owned.kernel_fdb.insert((42, rmac), receipt(101, nh.into()));

        // Both intent tables empty — simulates "operator removed
        // every [[evpn_ip_vrfs]] entry and reloaded".
        let empty_intent = RemoteIpPrefixTable::new();
        let empty_ip_vrfs = IpVrfTable::new();
        let empty_ready: BTreeMap<IpVrfId, u32> = BTreeMap::new();

        let plan = compute_l3_diff(
            &empty_intent,
            &owned,
            &L3FdbNhgOwnedMap::new(),
            &empty_ready,
            &empty_ip_vrfs,
        );

        let kinds: Vec<&str> = plan
            .ops
            .iter()
            .map(|op| match op {
                DataplaneOp::RemoveRemoteIpRoute { .. } => "route_remove",
                DataplaneOp::RemoveL3Neighbor { .. } => "neighbor_remove",
                DataplaneOp::RemoveL3VxlanFdb { .. } => "fdb_remove",
                _ => "other",
            })
            .collect();
        assert_eq!(
            kinds,
            vec!["route_remove", "neighbor_remove", "fdb_remove"],
            "empty intent with non-empty owned must drain in canonical phase order \
             (Phase A route remove → Phase D neighbor remove → Phase D FDB remove)",
        );
    }

    #[test]
    fn refused_gateway_route_installs_next_ordinary_route_for_same_prefix() {
        let prefix = v4([10, 50, 0, 0], 24);
        let other = v4([172, 16, 20, 0], 24);
        let (vtep2, vtep3, vtep4) = (ip4(10, 0, 0, 2), ip4(10, 0, 0, 3), ip4(10, 0, 0, 4));
        let gateway = ip4(172, 16, 10, 50);
        let conflicting_mac = mac(0xaa);
        let fallback_mac = mac(0xbb);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let mut ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        ip_vrfs.mark_referenced_by_l2vni(
            "vrf101".to_string(),
            rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
        );
        let host = rustbgpd_evpn::ip_vrf::ProjectedOverlayIndexRoute {
            vni: rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
            host_ip: gateway,
            mac: conflicting_mac,
            next_hop: vtep3,
            mobility_sequence: None,
            sticky: false,
        };
        let gateway_route = ProjectedIpPrefixRoute {
            gateway,
            router_mac: None,
            ..t5(prefix, vtep2, 101, conflicting_mac)
        };
        let fallback_route = t5(prefix, vtep4, 101, fallback_mac);
        let ordinary_conflict = t5(other, vtep2, 101, conflicting_mac);
        let intent = rustbgpd_evpn::ip_vrf::project_ip_prefix_routes_with_overlay_index(
            &ip_vrfs,
            vec![gateway_route, fallback_route, ordinary_conflict],
            vec![host],
        );
        let plan = compute_l3_diff(
            &intent,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        let installed: Vec<_> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                DataplaneOp::AddRemoteIpRoute {
                    prefix,
                    next_hop,
                    router_mac,
                    ..
                } => Some((*prefix, *next_hop, *router_mac)),
                _ => None,
            })
            .collect();
        assert!(
            installed.contains(&(prefix, vtep4, fallback_mac)),
            "the refused gateway route must yield to the ordinary route for the same prefix: {installed:?} drops={:?}",
            plan.drops
        );
        assert!(installed.contains(&(other, vtep2, conflicting_mac)));
        assert!(
            plan.drops
                .iter()
                .all(|drop| drop.refused_prefix() != Some((vrf_id, prefix))),
            "a prefix with an installed fallback must not be reported refused: {:?}",
            plan.drops
        );
    }

    fn host_route(
        gateway: IpAddr,
        mac: MacAddress,
        next_hop: IpAddr,
        vni: u32,
    ) -> ProjectedOverlayIndexRoute {
        ProjectedOverlayIndexRoute {
            vni: rustbgpd_evpn::EvpnInstanceId::new(vni).unwrap(),
            host_ip: gateway,
            mac,
            next_hop,
            mobility_sequence: None,
            sticky: false,
        }
    }

    fn gateway_intent(
        ip_vrfs: &IpVrfTable,
        routes: Vec<ProjectedIpPrefixRoute>,
        hosts: Vec<ProjectedOverlayIndexRoute>,
    ) -> RemoteIpPrefixTable {
        project_ip_prefix_routes_with_overlay_index(ip_vrfs, routes, hosts)
    }

    #[test]
    fn refused_gateway_route_counts_the_refusal_once_and_installs_fallback() {
        let prefix = v4([10, 50, 0, 0], 24);
        let other = v4([172, 16, 20, 0], 24);
        let (vtep2, vtep3, vtep4) = (ip4(10, 0, 0, 2), ip4(10, 0, 0, 3), ip4(10, 0, 0, 4));
        let gateway = ip4(172, 16, 10, 50);
        let (conflict_mac, fallback_mac) = (mac(0xaa), mac(0xbb));
        let vrf_id = IpVrfId::new(101).unwrap();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let mut ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        ip_vrfs.mark_referenced_by_l2vni(
            "vrf101".to_string(),
            rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
        );
        let routes = vec![
            ProjectedIpPrefixRoute {
                gateway,
                router_mac: None,
                ..t5(prefix, vtep2, 101, conflict_mac)
            },
            t5(prefix, vtep4, 101, fallback_mac),
            t5(other, vtep2, 101, conflict_mac),
        ];
        let intent = gateway_intent(
            &ip_vrfs,
            routes,
            vec![host_route(gateway, conflict_mac, vtep3, 100)],
        );
        let plan = compute_l3_diff(
            &intent,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        let conflicts: Vec<_> = plan
            .drops
            .iter()
            .filter_map(|drop| match drop {
                L3Drop::RouterMacConflict {
                    prefix,
                    fallback_installed,
                    ..
                } => Some((*prefix, *fallback_installed)),
                _ => None,
            })
            .collect();
        assert_eq!(conflicts, vec![(prefix, true)]);
        assert_eq!(
            drop_counts_by_vrf_reason(&plan.drops, &ip_vrfs)
                .get(&("vrf101".to_string(), "router_mac_conflict".to_string())),
            Some(&1),
        );
    }

    #[test]
    fn conflicting_ordinary_routes_drop_both_prefixes_although_one_has_a_later_route() {
        let first = v4([10, 50, 0, 0], 24);
        let second = v4([172, 16, 20, 0], 24);
        let (vtep2, vtep3, vtep4) = (ip4(10, 0, 0, 2), ip4(10, 0, 0, 3), ip4(10, 0, 0, 4));
        let (m1, m2) = (mac(0xaa), mac(0xbb));
        let vrf_id = IpVrfId::new(101).unwrap();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        let intent = intent_with(
            &ip_vrfs,
            vec![
                t5(first, vtep2, 101, m1),
                t5(first, vtep4, 101, m2),
                t5(second, vtep3, 101, m1),
            ],
        );
        assert_eq!(intent.candidates_for(vrf_id, first).count(), 1);
        let plan = compute_l3_diff(
            &intent,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        let mut conflicts: Vec<_> = plan
            .drops
            .iter()
            .filter_map(|drop| match drop {
                L3Drop::RouterMacConflict {
                    prefix,
                    fallback_installed,
                    ..
                } => Some((*prefix, *fallback_installed)),
                _ => None,
            })
            .collect();
        conflicts.sort();
        assert_eq!(conflicts, vec![(first, false), (second, false)]);
        assert!(
            plan.ops.iter().all(|op| !matches!(
                op,
                DataplaneOp::AddRemoteIpRoute { prefix, .. }
                    if *prefix == first || *prefix == second
            )),
            "neither ordinary route may install: {:?}",
            plan.ops
        );
    }

    #[test]
    fn ordinary_best_prefix_keeps_no_later_routes() {
        let prefix = v4([10, 50, 0, 0], 24);
        let (vtep2, vtep4) = (ip4(10, 0, 0, 2), ip4(10, 0, 0, 4));
        let (m1, m2) = (mac(0xaa), mac(0xbb));
        let vrf_id = IpVrfId::new(101).unwrap();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        let intent = intent_with(
            &ip_vrfs,
            vec![t5(prefix, vtep2, 101, m1), t5(prefix, vtep4, 101, m2)],
        );
        assert_eq!(intent.candidates_for(vrf_id, prefix).count(), 1);
        let plan = compute_l3_diff(
            &intent,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        let installed: Vec<_> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                DataplaneOp::AddRemoteIpRoute {
                    prefix: added,
                    next_hop,
                    router_mac,
                    ..
                } if *added == prefix => Some((*next_hop, *router_mac)),
                _ => None,
            })
            .collect();
        assert_eq!(installed, vec![(vtep2, m1)]);
    }

    #[test]
    fn refused_gateway_fallback_does_not_remove_an_ordinary_prefix() {
        let prefix = v4([10, 50, 0, 0], 24);
        let other = v4([172, 16, 20, 0], 24);
        let (vtep1, vtep2, vtep3) = (ip4(10, 0, 0, 2), ip4(10, 0, 0, 3), ip4(10, 0, 0, 4));
        let gateway = ip4(172, 16, 10, 50);
        let m = mac(0xaa);
        let vrf_id = IpVrfId::new(101).unwrap();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let mut ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        ip_vrfs.mark_referenced_by_l2vni(
            "vrf101".to_string(),
            rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
        );
        let intent = gateway_intent(
            &ip_vrfs,
            vec![
                ProjectedIpPrefixRoute {
                    gateway,
                    router_mac: None,
                    ..t5(prefix, vtep2, 101, m)
                },
                t5(prefix, vtep2, 101, m),
                t5(other, vtep1, 101, m),
            ],
            vec![host_route(gateway, m, vtep3, 100)],
        );
        let plan = compute_l3_diff(
            &intent,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        let installed: BTreeMap<_, _> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                DataplaneOp::AddRemoteIpRoute {
                    prefix,
                    next_hop,
                    router_mac,
                    ..
                } => Some((*prefix, (*next_hop, *router_mac))),
                _ => None,
            })
            .collect();
        assert_eq!(installed.get(&other), Some(&(vtep1, m)));
        assert_eq!(installed.get(&prefix), None);
        let prefix_refusals = plan
            .drops
            .iter()
            .filter(|drop| drop.refused_prefix() == Some((vrf_id, prefix)))
            .count();
        assert!(
            prefix_refusals > 0,
            "prefix must stay refused: {:?}",
            plan.drops
        );
    }

    #[test]
    fn refused_gateway_fallback_does_not_remove_an_installed_gateway_prefix() {
        let prefix = v4([10, 50, 0, 0], 24);
        let other = v4([172, 16, 20, 0], 24);
        let gateway_prefix = v4([192, 168, 0, 0], 24);
        let (vtep1, vtep2, vtep3, vtep4) = (
            ip4(10, 0, 0, 2),
            ip4(10, 0, 0, 3),
            ip4(10, 0, 0, 4),
            ip4(10, 0, 0, 5),
        );
        let (gateway_p, gateway_q) = (ip4(172, 16, 10, 50), ip4(172, 16, 10, 51));
        let (m_o, m_q) = (mac(0xaa), mac(0xbb));
        let vrf_id = IpVrfId::new(101).unwrap();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let mut ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        ip_vrfs.mark_referenced_by_l2vni(
            "vrf101".to_string(),
            rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
        );
        let intent = gateway_intent(
            &ip_vrfs,
            vec![
                ProjectedIpPrefixRoute {
                    gateway: gateway_p,
                    router_mac: None,
                    ..t5(prefix, vtep2, 101, m_o)
                },
                t5(prefix, vtep4, 101, m_q),
                t5(other, vtep1, 101, m_o),
                ProjectedIpPrefixRoute {
                    gateway: gateway_q,
                    router_mac: None,
                    ..t5(gateway_prefix, vtep2, 101, m_q)
                },
            ],
            vec![
                host_route(gateway_p, m_o, vtep3, 100),
                host_route(gateway_q, m_q, vtep4, 100),
            ],
        );
        let plan = compute_l3_diff(
            &intent,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        let installed: BTreeMap<_, _> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                DataplaneOp::AddRemoteIpRoute {
                    prefix,
                    next_hop,
                    router_mac,
                    ..
                } => Some((*prefix, (*next_hop, *router_mac))),
                _ => None,
            })
            .collect();
        assert_eq!(installed.get(&other), Some(&(vtep1, m_o)));
        assert_eq!(installed.get(&gateway_prefix), Some(&(gateway_q, m_q)));
        assert_eq!(installed.get(&prefix), None);
        assert!(
            plan.drops
                .iter()
                .all(|drop| drop.refused_prefix() != Some((vrf_id, gateway_prefix))),
            "the installed gateway prefix must not be reported refused: {:?}",
            plan.drops
        );
    }

    #[test]
    fn installed_gateway_does_not_build_a_wrong_family_fallback() {
        let prefix = v4([10, 50, 0, 0], 24);
        let (gateway, gateway_bad) = (ip4(172, 16, 10, 50), ip4(172, 16, 10, 51));
        let (vtep2, vtep3) = (ip4(10, 0, 0, 2), ip4(10, 0, 0, 3));
        let (m1, m2) = (mac(0xaa), mac(0xbb));
        let bad_next_hop = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 4));
        let vrf_id = IpVrfId::new(101).unwrap();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let mut ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        ip_vrfs.mark_referenced_by_l2vni(
            "vrf101".to_string(),
            rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
        );
        let intent = gateway_intent(
            &ip_vrfs,
            vec![
                ProjectedIpPrefixRoute {
                    gateway,
                    router_mac: None,
                    ..t5(prefix, vtep2, 101, m1)
                },
                ProjectedIpPrefixRoute {
                    gateway: gateway_bad,
                    router_mac: None,
                    ..t5(prefix, vtep2, 101, m2)
                },
            ],
            vec![
                host_route(gateway, m1, vtep3, 100),
                host_route(gateway_bad, m2, bad_next_hop, 100),
            ],
        );
        assert_eq!(intent.candidates_for(vrf_id, prefix).count(), 1);
        let plan = compute_l3_diff(
            &intent,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        assert!(plan.ops.iter().any(|op| matches!(
            op,
            DataplaneOp::AddRemoteIpRoute { prefix: added, router_mac, .. }
                if *added == prefix && *router_mac == m1
        )));
        assert!(
            plan.drops
                .iter()
                .all(|drop| drop.refused_prefix() != Some((vrf_id, prefix))),
            "an installed prefix must not report its unused fallback: {:?}",
            plan.drops
        );
    }

    #[test]
    fn wrong_family_ordinary_fallback_before_a_fitting_route_is_not_reported_refused() {
        let prefix = v4([10, 50, 0, 0], 24);
        let other = v4([172, 16, 20, 0], 24);
        let gateway = ip4(172, 16, 10, 50);
        let (vtep2, vtep3, vtep5) = (ip4(10, 0, 0, 2), ip4(10, 0, 0, 3), ip4(10, 0, 0, 5));
        let (m1, m2, m3) = (mac(0xaa), mac(0xbb), mac(0xcc));
        let bad_next_hop = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 4));
        let vrf_id = IpVrfId::new(101).unwrap();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let mut ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        ip_vrfs.mark_referenced_by_l2vni(
            "vrf101".to_string(),
            rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
        );
        let intent = gateway_intent(
            &ip_vrfs,
            vec![
                ProjectedIpPrefixRoute {
                    gateway,
                    router_mac: None,
                    ..t5(prefix, vtep2, 101, m1)
                },
                t5(prefix, bad_next_hop, 101, m2),
                t5(prefix, vtep5, 101, m3),
                t5(other, vtep2, 101, m1),
            ],
            vec![host_route(gateway, m1, vtep3, 100)],
        );
        assert_eq!(intent.candidates_for(vrf_id, prefix).count(), 2);
        let plan = compute_l3_diff(
            &intent,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        let installed: Vec<_> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                DataplaneOp::AddRemoteIpRoute {
                    prefix: added,
                    next_hop,
                    router_mac,
                    ..
                } if *added == prefix => Some((*next_hop, *router_mac)),
                _ => None,
            })
            .collect();
        assert_eq!(installed, vec![(vtep5, m3)]);
        assert!(
            plan.drops
                .iter()
                .all(|drop| drop.refused_prefix() != Some((vrf_id, prefix))),
            "the prefix installed through a later route must not be refused: {:?}",
            plan.drops
        );
    }

    #[test]
    fn wrong_family_fallback_before_a_fitting_route_is_not_reported_refused() {
        let prefix = v4([10, 50, 0, 0], 24);
        let other = v4([172, 16, 20, 0], 24);
        let (gateway, gateway_bad) = (ip4(172, 16, 10, 50), ip4(172, 16, 10, 51));
        let (vtep2, vtep3, vtep5) = (ip4(10, 0, 0, 2), ip4(10, 0, 0, 3), ip4(10, 0, 0, 5));
        let (m1, m2, m3) = (mac(0xaa), mac(0xbb), mac(0xcc));
        let bad_next_hop = IpAddr::V6(std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 4));
        let vrf_id = IpVrfId::new(101).unwrap();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let mut ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        ip_vrfs.mark_referenced_by_l2vni(
            "vrf101".to_string(),
            rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
        );
        let intent = gateway_intent(
            &ip_vrfs,
            vec![
                ProjectedIpPrefixRoute {
                    gateway,
                    router_mac: None,
                    ..t5(prefix, vtep2, 101, m1)
                },
                ProjectedIpPrefixRoute {
                    gateway: gateway_bad,
                    router_mac: None,
                    ..t5(prefix, vtep2, 101, m2)
                },
                t5(prefix, vtep5, 101, m3),
                t5(other, vtep2, 101, m1),
            ],
            vec![
                host_route(gateway, m1, vtep3, 100),
                host_route(gateway_bad, m2, bad_next_hop, 100),
            ],
        );
        let plan = compute_l3_diff(
            &intent,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        let installed: Vec<_> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                DataplaneOp::AddRemoteIpRoute {
                    prefix: added,
                    next_hop,
                    router_mac,
                    ..
                } if *added == prefix => Some((*next_hop, *router_mac)),
                _ => None,
            })
            .collect();
        assert_eq!(installed, vec![(vtep5, m3)]);
        assert!(
            plan.drops
                .iter()
                .all(|drop| drop.refused_prefix() != Some((vrf_id, prefix))),
            "the prefix installed through a later route must not be refused: {:?}",
            plan.drops
        );
    }

    #[test]
    fn fallback_chain_tries_each_refused_route_and_installs_the_third() {
        let prefix = v4([10, 50, 0, 0], 24);
        let other = v4([172, 16, 20, 0], 24);
        let third = v4([172, 16, 21, 0], 24);
        let (vtep2, vtep3, vtep4, vtep5, vtep6) = (
            ip4(10, 0, 0, 2),
            ip4(10, 0, 0, 3),
            ip4(10, 0, 0, 4),
            ip4(10, 0, 0, 5),
            ip4(10, 0, 0, 6),
        );
        let (gateway, gateway2) = (ip4(172, 16, 10, 50), ip4(172, 16, 10, 51));
        let (m1, m2, m3) = (mac(0xaa), mac(0xbb), mac(0xcc));
        let vrf_id = IpVrfId::new(101).unwrap();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let mut ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        ip_vrfs.mark_referenced_by_l2vni(
            "vrf101".to_string(),
            rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
        );
        let routes = vec![
            ProjectedIpPrefixRoute {
                gateway,
                router_mac: None,
                ..t5(prefix, vtep2, 101, m1)
            },
            ProjectedIpPrefixRoute {
                gateway: gateway2,
                router_mac: None,
                ..t5(prefix, vtep4, 101, m2)
            },
            t5(prefix, vtep6, 101, m3),
            t5(other, vtep2, 101, m1),
            t5(third, vtep5, 101, m2),
        ];
        let intent = gateway_intent(
            &ip_vrfs,
            routes,
            vec![
                host_route(gateway, m1, vtep3, 100),
                host_route(gateway2, m2, vtep5, 100),
            ],
        );
        let plan = compute_l3_diff(
            &intent,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        let installed: BTreeMap<_, _> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                DataplaneOp::AddRemoteIpRoute {
                    prefix,
                    next_hop,
                    router_mac,
                    ..
                } => Some((*prefix, (*next_hop, *router_mac))),
                _ => None,
            })
            .collect();
        assert_eq!(installed.get(&prefix), Some(&(vtep6, m3)));
        assert_eq!(installed.get(&other), Some(&(vtep2, m1)));
        assert_eq!(installed.get(&third), Some(&(vtep5, m2)));
        let prefix_conflicts = plan
            .drops
            .iter()
            .filter(|drop| {
                matches!(
                    drop,
                    L3Drop::RouterMacConflict { prefix: refused_prefix, fallback_installed: true, .. }
                    if *refused_prefix == prefix
                )
            })
            .count();
        assert_eq!(
            prefix_conflicts, 2,
            "both overlay routes were refused before the ordinary third route"
        );
        assert!(
            plan.drops
                .iter()
                .all(|drop| drop.refused_prefix() != Some((vrf_id, prefix))),
            "prefix installed via third route must not be reported refused"
        );
        assert!(
            plan.drops
                .iter()
                .all(|drop| drop.refused_prefix() != Some((vrf_id, other))
                    && drop.refused_prefix() != Some((vrf_id, third))),
            "ordinary routes that beat overlay routes stay admitted: {:?}",
            plan.drops
        );
    }

    #[test]
    fn fallback_replaces_old_gateway_rows_with_the_ordinary_route() {
        let prefix = v4([10, 50, 0, 0], 24);
        let other = v4([172, 16, 20, 0], 24);
        let (vtep2, vtep3, vtep4) = (ip4(10, 0, 0, 2), ip4(10, 0, 0, 3), ip4(10, 0, 0, 4));
        let gateway = ip4(172, 16, 10, 50);
        let (m1, m2) = (mac(0xaa), mac(0xbb));
        let vrf_id = IpVrfId::new(101).unwrap();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let mut ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        ip_vrfs.mark_referenced_by_l2vni(
            "vrf101".to_string(),
            rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
        );
        let hosts = vec![host_route(gateway, m1, vtep3, 100)];
        let old_route = ProjectedIpPrefixRoute {
            gateway,
            router_mac: None,
            ..t5(prefix, vtep2, 101, m1)
        };
        let old_intent = gateway_intent(&ip_vrfs, vec![old_route.clone()], hosts.clone());
        let mut owned = L3OwnedState::default();
        let mut kernel = Rows::default();
        let old_plan = compute_l3_diff(
            &old_intent,
            &owned,
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        for op in &old_plan.ops {
            kernel.apply(op);
            record_l3_success(&mut owned, op);
        }
        assert_eq!(kernel.sent_to(prefix), Some((m1, vtep3, Some(100))));

        let new_intent = gateway_intent(
            &ip_vrfs,
            vec![
                old_route,
                t5(prefix, vtep4, 101, m2),
                t5(other, vtep2, 101, m1),
            ],
            hosts,
        );
        let plan = compute_l3_diff(
            &new_intent,
            &owned,
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        for op in &plan.ops {
            kernel.apply(op);
        }
        assert_eq!(kernel.sent_to(prefix), Some((m2, vtep4, None)));
        assert_eq!(kernel.sent_to(other), Some((m1, vtep2, None)));
        assert!(
            !kernel.neighbors.contains_key(&gateway),
            "the gateways's old neighbor row must go away: {:?}",
            kernel.neighbors
        );
        assert!(
            !kernel.routes.values().any(|next_hop| *next_hop == gateway),
            "no route may still use the refused gateway next hop: {:?}",
            kernel.routes
        );
    }

    #[test]
    fn same_routes_shuffled_across_prefixes_give_the_same_plan() {
        let prefixes = [
            v4([10, 50, 0, 0], 24),
            v4([172, 16, 20, 0], 24),
            v4([192, 168, 0, 0], 24),
        ];
        let (vtep2, vtep3, vtep4) = (ip4(10, 0, 0, 2), ip4(10, 0, 0, 3), ip4(10, 0, 0, 4));
        let gateway = ip4(172, 16, 10, 50);
        let (m1, m2, m3) = (mac(0xaa), mac(0xbb), mac(0xcc));
        let vrf_id = IpVrfId::new(101).unwrap();
        let ready = BTreeMap::from([(vrf_id, 42_u32)]);
        let mut ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
        ip_vrfs.mark_referenced_by_l2vni(
            "vrf101".to_string(),
            rustbgpd_evpn::EvpnInstanceId::new(100).unwrap(),
        );
        let per_prefix = vec![
            vec![
                ProjectedIpPrefixRoute {
                    gateway,
                    router_mac: None,
                    ..t5(prefixes[0], vtep2, 101, m1)
                },
                t5(prefixes[0], vtep4, 101, m2),
            ],
            vec![t5(prefixes[1], vtep2, 101, m1)],
            vec![
                t5(prefixes[2], vtep2, 101, m1),
                t5(prefixes[2], vtep4, 101, m3),
            ],
        ];
        let hosts = vec![host_route(gateway, m1, vtep3, 100)];
        let grouped: Vec<_> = per_prefix.iter().flatten().cloned().collect();
        let mut interleaved = Vec::new();
        for index in 0..3 {
            for routes in &per_prefix {
                if let Some(route) = routes.get(index) {
                    interleaved.push(route.clone());
                }
            }
        }
        let first = gateway_intent(&ip_vrfs, grouped, hosts.clone());
        let second = gateway_intent(&ip_vrfs, interleaved, hosts);
        assert_eq!(first, second, "route order across prefixes must not matter");
        let plan_a = compute_l3_diff(
            &first,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        let plan_b = compute_l3_diff(
            &second,
            &L3OwnedState::default(),
            &L3FdbNhgOwnedMap::new(),
            &ready,
            &ip_vrfs,
        );
        assert_eq!(plan_a.ops, plan_b.ops);
        assert_eq!(plan_a.drops, plan_b.drops);
    }

    type MainRoutes = BTreeMap<PrefixKey, (IpAddr, MacAddress, u32)>;

    fn candidate_value(candidate: &Candidate) -> FdbValue {
        let (next_hops, vni) = candidate.fdb_value();
        (next_hops.to_vec(), vni)
    }

    fn candidate_conflicts(
        candidate: &Candidate,
        fdb: &BTreeMap<FdbKey, FdbValue>,
        neighbors: &BTreeMap<NeighborKey, MacAddress>,
    ) -> bool {
        fdb.get(&candidate.fdb_key())
            .is_some_and(|seen| *seen != candidate_value(candidate))
            || candidate_neighbor_keys(candidate).any(|key| {
                neighbors
                    .get(&key)
                    .is_some_and(|mac| *mac != candidate.router_mac)
            })
    }

    fn admitted_maps<'a>(
        candidates: impl IntoIterator<Item = &'a Candidate>,
    ) -> (
        BTreeMap<FdbKey, FdbValue>,
        BTreeMap<NeighborKey, MacAddress>,
    ) {
        let mut fdb = BTreeMap::new();
        let mut neighbors = BTreeMap::new();
        for candidate in candidates {
            fdb.entry(candidate.fdb_key())
                .or_insert_with(|| candidate_value(candidate));
            for key in candidate_neighbor_keys(candidate) {
                neighbors.entry(key).or_insert(candidate.router_mac);
            }
        }
        (fdb, neighbors)
    }

    /// Copy of origin/main's conflict check, used as the main-route oracle.
    fn main_conflicting_fdb_keys(candidates: &[&Candidate]) -> BTreeSet<FdbKey> {
        let mut by_mac: BTreeMap<FdbKey, BTreeSet<FdbValue>> = BTreeMap::new();
        for candidate in candidates {
            by_mac
                .entry(candidate.fdb_key())
                .or_default()
                .insert(candidate_value(candidate));
        }
        by_mac
            .iter()
            .filter(|(_, values)| values.len() > 1)
            .map(|(key, _)| *key)
            .collect()
    }

    fn main_route_value(candidate: &Candidate) -> (IpAddr, MacAddress, u32) {
        (
            candidate.representative_next_hop(),
            candidate.router_mac,
            candidate.l3vxlan_ifindex,
        )
    }

    fn main_admitted_routes(
        intent: &RemoteIpPrefixTable,
        ip_vrfs: &IpVrfTable,
        ready: &BTreeMap<IpVrfId, u32>,
    ) -> MainRoutes {
        let mut candidates = Vec::new();
        for ((vrf_id, prefix), entry) in intent.iter() {
            let Some(vrf) = ip_vrfs.iter().find(|vrf| vrf.id == *vrf_id) else {
                continue;
            };
            let Some(ifindex) = ready.get(vrf_id).copied() else {
                continue;
            };
            let mut scratch = L3Plan::default();
            if let Some(candidate) =
                build_candidate(*vrf_id, *prefix, entry, vrf, ifindex, &mut scratch)
                && !matches!(
                    &candidate.targets,
                    L3RouteTargetSet::AllActive { next_hops } if next_hops.len() < 2
                )
            {
                candidates.push(candidate);
            }
        }
        let (ordinary, overlay): (Vec<_>, Vec<_>) = candidates.iter().partition(|c| c.ordinary);
        let conflicting = main_conflicting_fdb_keys(&ordinary);
        let mut admitted: BTreeMap<PrefixKey, &Candidate> = BTreeMap::new();
        for candidate in ordinary {
            if !conflicting.contains(&candidate.fdb_key()) {
                admitted.insert((candidate.vrf_id, candidate.prefix), candidate);
            }
        }
        if !overlay.is_empty() {
            let conflicting = main_conflicting_fdb_keys(&candidates.iter().collect::<Vec<_>>());
            let mut neighbors: BTreeMap<NeighborKey, MacAddress> = BTreeMap::new();
            for candidate in admitted.values() {
                for next_hop in candidate.targets.next_hops() {
                    neighbors
                        .entry((candidate.l3vxlan_ifindex, *next_hop))
                        .or_insert(candidate.router_mac);
                }
            }
            for candidate in overlay {
                let conflict = conflicting.contains(&candidate.fdb_key())
                    || candidate.targets.next_hops().iter().any(|next_hop| {
                        neighbors
                            .get(&(candidate.l3vxlan_ifindex, *next_hop))
                            .is_some_and(|mac| *mac != candidate.router_mac)
                    });
                if !conflict {
                    admitted.insert((candidate.vrf_id, candidate.prefix), candidate);
                }
            }
        }
        admitted
            .into_iter()
            .map(|(key, candidate)| (key, main_route_value(candidate)))
            .collect()
    }

    fn installed_route_map(plan: &L3Plan) -> MainRoutes {
        plan.ops
            .iter()
            .filter_map(|op| match op {
                DataplaneOp::AddRemoteIpRoute {
                    vrf_id,
                    prefix,
                    next_hop,
                    router_mac,
                    l3vxlan_ifindex,
                    ..
                } => Some((
                    (*vrf_id, *prefix),
                    (*next_hop, *router_mac, *l3vxlan_ifindex),
                )),
                _ => None,
            })
            .collect()
    }

    fn installed_candidates(
        intent: &RemoteIpPrefixTable,
        ip_vrfs: &IpVrfTable,
        plan: &L3Plan,
    ) -> BTreeMap<PrefixKey, Candidate> {
        let routes = installed_route_map(plan);
        let fdb_rows: BTreeMap<FdbKey, FdbValue> = plan
            .ops
            .iter()
            .filter_map(|op| match op {
                DataplaneOp::AddL3VxlanFdb {
                    l3vxlan_ifindex,
                    router_mac,
                    dst,
                    ..
                } => Some(((*l3vxlan_ifindex, *router_mac), (vec![dst.vtep], dst.vni))),
                _ => None,
            })
            .collect();
        let mut installed = BTreeMap::new();
        for (key, (next_hop, router_mac, ifindex)) in routes {
            let vrf = ip_vrfs
                .iter()
                .find(|vrf| vrf.id == key.0)
                .expect("installed route has a VRF");
            let mut scratch = L3Plan::default();
            let chosen = intent.candidates_for(key.0, key.1).find_map(|entry| {
                let candidate = build_candidate(key.0, key.1, entry, vrf, ifindex, &mut scratch)?;
                if candidate.representative_next_hop() != next_hop
                    || candidate.router_mac != router_mac
                    || candidate.l3vxlan_ifindex != ifindex
                {
                    return None;
                }
                let value = candidate_value(&candidate);
                (fdb_rows
                    .get(&candidate.fdb_key())
                    .is_some_and(|row| *row == value))
                .then_some(candidate)
            });
            installed.insert(
                key,
                chosen.unwrap_or_else(|| {
                    panic!("installed route {key:?} has no kept candidate matching its FDB row")
                }),
            );
        }
        installed
    }

    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "the random generator and its four comparison properties stay in one case loop"
    )]
    fn random_type5_candidates_keep_main_routes_and_never_conflict() {
        let prefixes = [
            v4([10, 50, 0, 0], 24),
            v4([172, 16, 20, 0], 24),
            v4([192, 168, 0, 0], 24),
            v4([203, 0, 113, 0], 24),
        ];
        let vteps = [ip4(10, 0, 0, 2), ip4(10, 0, 0, 3), ip4(10, 0, 0, 4)];
        let gateways = [ip4(172, 16, 10, 50), ip4(172, 16, 10, 51)];
        let macs = [mac(0xaa), mac(0xbb), mac(0xcc)];
        let vni_values = [100, 200];
        let mut seed = 0x9e37_79b9_7f4a_7c15_u64;
        let mut next = || {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            seed
        };
        for case in 0..64usize {
            let vrf_id = IpVrfId::new(101).unwrap();
            let ready = BTreeMap::from([(vrf_id, 42_u32)]);
            let mut ip_vrfs = one_vrf_table(101, 201, ip4(10, 0, 0, 1));
            for vni in vni_values {
                ip_vrfs.mark_referenced_by_l2vni(
                    "vrf101".to_string(),
                    rustbgpd_evpn::EvpnInstanceId::new(vni).unwrap(),
                );
            }
            let hosts: Vec<_> = gateways
                .iter()
                .map(|&gateway| {
                    host_route(
                        gateway,
                        macs[usize::try_from(next()).unwrap() % macs.len()],
                        vteps[usize::try_from(next()).unwrap() % vteps.len()],
                        vni_values[usize::try_from(next()).unwrap() % vni_values.len()],
                    )
                })
                .collect();
            let vtep_macs = [mac(0xaa), mac(0xbb), mac(0xaa)];
            let mut per_prefix: Vec<Vec<ProjectedIpPrefixRoute>> = Vec::new();
            for &prefix in &prefixes {
                let count = 1 + usize::try_from(next()).unwrap() % 4;
                let mut routes = Vec::with_capacity(count);
                for index in 0..count {
                    let nh_index = usize::try_from(next()).unwrap() % vteps.len();
                    let nh = vteps[nh_index];
                    let rmac = if index == 0 {
                        vtep_macs[nh_index]
                    } else {
                        macs[usize::try_from(next()).unwrap() % macs.len()]
                    };
                    if next() % 3 == 0 {
                        let gateway = gateways[usize::try_from(next()).unwrap() % gateways.len()];
                        routes.push(ProjectedIpPrefixRoute {
                            gateway,
                            router_mac: None,
                            ..t5(prefix, nh, 101, rmac)
                        });
                    } else {
                        routes.push(t5(prefix, nh, 101, rmac));
                    }
                }
                per_prefix.push(routes);
            }
            let grouped: Vec<_> = per_prefix.iter().flatten().cloned().collect();
            let mut shuffled = Vec::new();
            let max = per_prefix.iter().map(Vec::len).max().unwrap_or(0);
            for index in 0..max {
                for routes in &per_prefix {
                    if let Some(route) = routes.get(index) {
                        shuffled.push(route.clone());
                    }
                }
            }
            let intent = gateway_intent(&ip_vrfs, grouped, hosts.clone());
            let shuffled_intent = gateway_intent(&ip_vrfs, shuffled, hosts);
            assert_eq!(intent, shuffled_intent, "seed={case} shuffled intent");
            let plan = compute_l3_diff(
                &intent,
                &L3OwnedState::default(),
                &L3FdbNhgOwnedMap::new(),
                &ready,
                &ip_vrfs,
            );
            let shuffled_plan = compute_l3_diff(
                &shuffled_intent,
                &L3OwnedState::default(),
                &L3FdbNhgOwnedMap::new(),
                &ready,
                &ip_vrfs,
            );
            assert_eq!(plan.ops, shuffled_plan.ops, "seed={case} shuffled ops");
            assert_eq!(
                plan.drops, shuffled_plan.drops,
                "seed={case} shuffled drops"
            );

            let actual = installed_route_map(&plan);
            let main_routes = main_admitted_routes(&intent, &ip_vrfs, &ready);
            for (key, expected) in &main_routes {
                assert_eq!(
                    actual.get(key),
                    Some(expected),
                    "seed={case} main route changed for {key:?}: actual={actual:?}"
                );
            }
            let installed = installed_candidates(&intent, &ip_vrfs, &plan);
            let entries: Vec<_> = installed.iter().collect();
            for (index, (key_a, candidate_a)) in entries.iter().enumerate() {
                for (key_b, candidate_b) in entries.iter().skip(index + 1) {
                    let conflict_fdb = candidate_a.fdb_key() == candidate_b.fdb_key()
                        && candidate_value(candidate_a) != candidate_value(candidate_b);
                    let conflict_neighbor = candidate_a.router_mac != candidate_b.router_mac
                        && candidate_neighbor_keys(candidate_a).any(|key| {
                            candidate_neighbor_keys(candidate_b).any(|other| key == other)
                        });
                    assert!(
                        !conflict_fdb && !conflict_neighbor,
                        "seed={case} installed routes conflict: {key_a:?} {candidate_a:?} and {key_b:?} {candidate_b:?}"
                    );
                }
            }
            let (admitted_fdb, admitted_neighbors) = admitted_maps(installed.values());
            let refused_gateway_prefixes: BTreeSet<PrefixKey> = plan
                .drops
                .iter()
                .filter_map(|drop| match drop {
                    L3Drop::RouterMacConflict {
                        vrf_id,
                        prefix,
                        fallback_installed: false,
                        ..
                    } => Some((*vrf_id, *prefix)),
                    _ => None,
                })
                .collect();
            for key in refused_gateway_prefixes {
                let Some((_, primary)) = intent.iter().find(|(entry_key, _)| **entry_key == key)
                else {
                    continue;
                };
                if !matches!(primary.kind, RemoteIpPrefixKind::Gateway { .. }) {
                    continue;
                }
                let vrf = ip_vrfs
                    .iter()
                    .find(|vrf| vrf.id == key.0)
                    .expect("refused gateway has a VRF");
                let ifindex = ready[&key.0];
                let mut scratch = L3Plan::default();
                for entry in intent.candidates_for(key.0, key.1).skip(1) {
                    let Some(candidate) =
                        build_candidate(key.0, key.1, entry, vrf, ifindex, &mut scratch)
                    else {
                        continue;
                    };
                    if matches!(
                        &candidate.targets,
                        L3RouteTargetSet::AllActive { next_hops } if next_hops.len() < 2
                    ) {
                        continue;
                    }
                    assert!(
                        candidate_conflicts(&candidate, &admitted_fdb, &admitted_neighbors),
                        "seed={case} refused gateway prefix {key:?} still has a fitting fallback: {candidate:?}"
                    );
                }
            }
        }
    }
}
