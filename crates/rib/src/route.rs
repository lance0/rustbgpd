//! Route types stored in the RIB: unicast [`Route`], per-family route types
//! (`FlowSpec`, EVPN, BGP-LS, VPN, labeled unicast, RTC) with their RIB keys
//! (EVPN uses the wire `EvpnRouteKey`), and the FIB install candidates
//! derived from best-path selection.

use crate::peer_id::PeerId;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Arc, LazyLock, RwLock};
use std::time::{Duration, Instant, SystemTime};

use rustbgpd_wire::{
    Afi, AsPath, AspaValidation, AspaValidationContext, EvpnRoute, EvpnRouteKey, ExtendedCommunity,
    FlowSpecRule, LabeledNlri, LargeCommunity, Origin, PathAttribute, Prefix, RouteDistinguisher,
    RpkiValidation, RtcNlri, Safi, VpnAddressFamily, VpnNlri, VpnRouteKey,
    bgpls::{BgpLsNlri, BgpLsNlriKey},
};

use crate::attr_set::AttrSet;
use crate::fast_hash::FastMap;

/// Interface scope required to resolve an IPv6 link-local next-hop.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NextHopScope {
    /// Configured interface name, kept for operator-facing status and later FIB
    /// projection.
    pub interface: Arc<str>,
    /// Linux interface index for the scope.
    pub ifindex: u32,
}

/// How a route was learned, used for best-path selection and iBGP split-horizon.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RouteOrigin {
    /// Learned from an eBGP peer (remote ASN != local ASN).
    Ebgp,
    /// Learned from an iBGP peer (remote ASN == local ASN).
    Ibgp,
    /// Locally originated (gRPC injection).
    Local,
}

/// BGP-LS route family carried by the ADR-0077 receive/API slice.
///
/// This is deliberately independent from wire-level `Afi`/`Safi` enums while
/// the RIB keeps BGP-LS as its own typed family instead of reusing unicast
/// prefix identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum BgpLsFamily {
    /// AFI 16388 / SAFI 71 — base BGP-LS.
    LinkState,
    /// AFI 16388 / SAFI 72 — BGP-LS VPN with an 8-octet Route Distinguisher.
    LinkStateVpn,
}

impl BgpLsFamily {
    /// Convert a wire AFI/SAFI pair into the typed BGP-LS RIB family.
    #[must_use]
    pub fn from_afi_safi(afi: Afi, safi: Safi) -> Option<Self> {
        match (afi, safi) {
            (Afi::BgpLs, Safi::BgpLs) => Some(Self::LinkState),
            (Afi::BgpLs, Safi::BgpLsVpn) => Some(Self::LinkStateVpn),
            _ => None,
        }
    }

    /// Convert the typed BGP-LS RIB family back to its wire AFI/SAFI pair.
    #[must_use]
    pub fn to_afi_safi(self) -> (Afi, Safi) {
        match self {
            Self::LinkState => (Afi::BgpLs, Safi::BgpLs),
            Self::LinkStateVpn => (Afi::BgpLs, Safi::BgpLsVpn),
        }
    }

    /// Whether this family requires the NLRI to carry an 8-octet Route Distinguisher.
    #[must_use]
    pub fn requires_route_distinguisher(self) -> bool {
        matches!(self, Self::LinkStateVpn)
    }
}

/// Opaque BGP-LS route identity for the RIB.
///
/// The key preserves the complete NLRI identity bytes from the wire codec, so
/// unknown NLRI types and descriptor TLVs remain distinguishable without display
/// parsing. `path_id` is reserved for a future Add-Path-enabled BGP-LS slice and
/// is always zero until negotiation grows that capability.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BgpLsRouteKey {
    /// Base BGP-LS or BGP-LS VPN.
    pub family: BgpLsFamily,
    /// Opaque RFC 9552 NLRI identity.
    pub nlri: BgpLsNlriKey,
    /// Add-Path path identifier. Zero means no Add-Path.
    pub path_id: u32,
}

/// Process-wide monotonic origin for [`ReceivedAt`] stamps.
static RECEIVE_EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// When a [`Route`] was received: whole seconds on the monotonic clock since a
/// process-wide epoch. Four bytes instead of a 16-byte `Instant`; every reader
/// consumes the age at whole-second resolution.
///
/// Stamps floor to the second, so [`Self::elapsed`] reports at least the true
/// age and less than one second more. An instant before the epoch stamps as
/// zero, and stamps saturate after `u32::MAX` seconds (about 136 years) of
/// uptime. The stamp is monotonic: it carries no wall-clock time, so a wall
/// clock step neither moves it nor freezes an old offset into it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ReceivedAt(u32);

impl ReceivedAt {
    /// Pin the epoch. The daemon calls this at startup so that no instant a
    /// session captures can predate it; later calls are no-ops.
    pub fn init_epoch() {
        LazyLock::force(&RECEIVE_EPOCH);
    }

    /// Stamp the current time.
    #[must_use]
    pub fn now() -> Self {
        Self::from_instant(Instant::now())
    }

    /// Stamp a previously captured monotonic instant.
    #[must_use]
    pub fn from_instant(at: Instant) -> Self {
        Self::from_offset(at.saturating_duration_since(*RECEIVE_EPOCH))
    }

    fn from_offset(since_epoch: Duration) -> Self {
        Self(u32::try_from(since_epoch.as_secs()).unwrap_or(u32::MAX))
    }

    fn age_at(self, now_since_epoch: Duration) -> Duration {
        now_since_epoch.saturating_sub(Duration::from_secs(u64::from(self.0)))
    }

    /// Time since the route was received, at whole-second fidelity.
    #[must_use]
    pub fn elapsed(self) -> Duration {
        self.age_at(RECEIVE_EPOCH.elapsed())
    }

    /// Approximate wall-clock receive time, projected back from `wall_now`
    /// by the monotonic age. It uses the caller's current wall clock, so a
    /// corrected clock is reflected immediately; it is not an exact UTC
    /// receipt time. `None` when the projection precedes the platform's
    /// representable range.
    #[must_use]
    pub fn approx_wall_time(self, wall_now: SystemTime) -> Option<SystemTime> {
        wall_now.checked_sub(self.elapsed())
    }
}

/// The interned per-session source context of a [`Route`]: the session's
/// [`AspaValidationContext`] and, for an interface-scoped (IPv6 link-local)
/// neighbor, its configured interface. Two bytes instead of the 12-byte
/// context plus a name, all constant per session: each route keeps the
/// identity of its own session's context, so routes retained across a
/// reconnect (GR or LLGR stale) are revalidated with the context they were
/// received under, and report the interface they were learned on, not the
/// new session's or the current neighbor inventory's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub struct AspaContextId(u16);

/// Append-only context table. Contexts are keyed by negotiated neighbor ASN,
/// configured local role and, for a scoped neighbor, its interface, so the
/// table grows only with distinct combinations seen by the process.
struct AspaContextTable {
    /// Ids of unscoped contexts.
    ids: FastMap<AspaValidationContext, u16>,
    /// Ids of scoped contexts, by interface; keyed by `Arc<str>` so a lookup
    /// borrows the caller's `&str` instead of allocating.
    scoped_ids: FastMap<Arc<str>, FastMap<AspaValidationContext, u16>>,
    /// The table has filled and the overflow was logged once.
    overflow_reported: bool,
    contexts: Vec<AspaValidationContext>,
    /// Interface of each context's scoped source neighbor, indexed like
    /// `contexts`.
    interfaces: Vec<Option<Arc<str>>>,
    /// Shared copy of `contexts` for readers; rebuilt after an insert.
    snapshot: Option<Arc<[AspaValidationContext]>>,
}

impl AspaContextTable {
    fn new() -> Self {
        let default = AspaValidationContext::default();
        Self {
            ids: std::iter::once((default, 0)).collect(),
            scoped_ids: FastMap::default(),
            overflow_reported: false,
            contexts: vec![default],
            interfaces: vec![None],
            snapshot: None,
        }
    }

    fn lookup(&self, context: AspaValidationContext, interface: Option<&str>) -> Option<u16> {
        match interface {
            None => self.ids.get(&context),
            Some(interface) => self.scoped_ids.get(interface)?.get(&context),
        }
        .copied()
    }

    // Append-only and never shrinks: the ceiling is 65,535 distinct
    // ASN/role/interface combinations per process. Reclaiming ids would need
    // per-context refcounts.
    fn intern(&mut self, context: AspaValidationContext, interface: Option<&str>) -> AspaContextId {
        if let Some(id) = self.lookup(context, interface) {
            return AspaContextId(id);
        }
        let id = match u16::try_from(self.contexts.len()) {
            Ok(id) if id < AspaContextId::UNRESOLVED.0 => id,
            _ => {
                if !self.overflow_reported {
                    self.overflow_reported = true;
                    tracing::warn!(
                        capacity = self.contexts.len(),
                        "route source context table is full: new sessions' routes keep \
                         their stored ASPA verdicts on revalidation, and routes from new \
                         IPv6 link-local neighbor sessions report no interface, so scoped \
                         selectors do not find them until the daemon restarts"
                    );
                }
                return AspaContextId::UNRESOLVED;
            }
        };
        self.contexts.push(context);
        let interface = interface.map(Arc::<str>::from);
        self.interfaces.push(interface.clone());
        match interface {
            None => {
                self.ids.insert(context, id);
            }
            Some(interface) => {
                self.scoped_ids
                    .entry(interface)
                    .or_default()
                    .insert(context, id);
            }
        }
        self.snapshot = None;
        AspaContextId(id)
    }
}

static ASPA_CONTEXTS: LazyLock<RwLock<AspaContextTable>> =
    LazyLock::new(|| RwLock::new(AspaContextTable::new()));

impl AspaContextId {
    /// The empty context of locally originated and synthetic routes.
    pub const DEFAULT: Self = Self(0);
    /// A context that did not fit the table. ASPA revalidation leaves such a
    /// route's stored verdict unchanged instead of guessing its context.
    pub const UNRESOLVED: Self = Self(u16::MAX);

    /// Intern `context`, returning its stable id. Returns
    /// [`Self::UNRESOLVED`] once the table is full.
    ///
    /// # Panics
    ///
    /// Panics if the table lock is poisoned.
    #[must_use]
    pub fn intern(context: AspaValidationContext) -> Self {
        Self::intern_scoped(context, None)
    }

    /// Intern `context` for a session bound to `interface` (an IPv6
    /// link-local neighbor), so its routes keep that interface as their
    /// source provenance. Returns [`Self::UNRESOLVED`] once the table is full.
    ///
    /// # Panics
    ///
    /// Panics if the table lock is poisoned.
    #[must_use]
    pub fn intern_scoped(context: AspaValidationContext, interface: Option<&str>) -> Self {
        let known = ASPA_CONTEXTS
            .read()
            .expect("ASPA context table poisoned")
            .lookup(context, interface);
        known.map_or_else(
            || {
                ASPA_CONTEXTS
                    .write()
                    .expect("ASPA context table poisoned")
                    .intern(context, interface)
            },
            Self,
        )
    }

    /// Interface of the scoped neighbor whose session interned this context;
    /// `None` for numbered neighbors, local routes and [`Self::UNRESOLVED`].
    ///
    /// # Panics
    ///
    /// Panics if the table lock is poisoned.
    #[must_use]
    pub fn peer_interface(self) -> Option<Arc<str>> {
        ASPA_CONTEXTS
            .read()
            .expect("ASPA context table poisoned")
            .interfaces
            .get(usize::from(self.0))
            .cloned()
            .flatten()
    }

    /// Snapshot of every interned context, indexed by id. Take one per
    /// revalidation pass or batch rather than locking per route.
    ///
    /// # Panics
    ///
    /// Panics if the table lock is poisoned.
    #[must_use]
    pub fn snapshot() -> AspaContexts {
        if let Some(snapshot) = &ASPA_CONTEXTS
            .read()
            .expect("ASPA context table poisoned")
            .snapshot
        {
            return AspaContexts(Arc::clone(snapshot));
        }
        let mut table = ASPA_CONTEXTS.write().expect("ASPA context table poisoned");
        let AspaContextTable {
            contexts, snapshot, ..
        } = &mut *table;
        AspaContexts(Arc::clone(
            snapshot.get_or_insert_with(|| Arc::from(contexts.as_slice())),
        ))
    }
}

/// Immutable view of the interned ASPA contexts; see [`AspaContextId::snapshot`].
#[derive(Debug, Clone)]
pub struct AspaContexts(Arc<[AspaValidationContext]>);

impl AspaContexts {
    /// The context behind `id`, or `None` for [`AspaContextId::UNRESOLVED`].
    #[must_use]
    pub fn get(&self, id: AspaContextId) -> Option<AspaValidationContext> {
        self.0.get(usize::from(id.0)).copied()
    }
}

// A replay can skip selection only if receive time and the ordinary GR
// flag are the only changes. Exhaustive patterns force a decision for new
// fields, including those used by validation, reflection and forwarding.
macro_rules! gr_replay {
    (@set status, $route:ident, $value:ident) => { $route.status.set_llgr_stale($value) };
    (@set is_llgr_stale, $route:ident, $value:ident) => { $route.is_llgr_stale = $value };
    ($ty:ident, $retention:ident $(.$llgr:ident())?, $($field:ident),+) => {
        impl $ty {
            pub(crate) fn is_llgr_stale(&self) -> bool {
                self.$retention$(.$llgr())?
            }

            pub(crate) fn set_llgr_stale(&mut self, value: bool) {
                gr_replay!(@set $retention, self, value);
            }

            pub(crate) fn gr_refreshed_by(&self, new: &Self) -> bool {
                let Self { is_stale, $retention, received_at: _, peer,
                    origin_type, peer_router_id, attributes, $($field),+ } = self;
                *is_stale && !self.is_llgr_stale() && !new.is_stale && *$retention == new.$retention
                    && *peer == new.peer && *origin_type == new.origin_type
                    && *peer_router_id == new.peer_router_id && *attributes == new.attributes
                    $(&& *$field == new.$field)+
            }
        }
    };
}

gr_replay!(
    Route,
    status.is_llgr_stale(),
    prefix,
    path_id,
    next_hop,
    link_local_next_hop,
    next_hop_scope,
    validation_state,
    aspa_state,
    received_as_path,
    aspa_context
);
gr_replay!(
    FlowSpecRoute,
    is_llgr_stale,
    rule,
    afi,
    rd,
    path_id,
    received_as_path
);
gr_replay!(
    EvpnRibRoute,
    is_llgr_stale,
    route,
    next_hop,
    link_local_next_hop
);
gr_replay!(
    VpnRibRoute,
    status.is_llgr_stale(),
    nlri,
    path_id,
    next_hop,
    link_local_next_hop,
    next_hop_scope
);
gr_replay!(
    LabeledRibRoute,
    is_llgr_stale,
    nlri,
    path_id,
    next_hop,
    link_local_next_hop,
    next_hop_scope
);
gr_replay!(
    BgpLsRibRoute,
    is_llgr_stale,
    family,
    nlri,
    path_id,
    next_hop
);
gr_replay!(RtcRibRoute, is_llgr_stale, nlri, path_id, next_hop);

/// Local LLGR retention, membership of `[[networks]]` and next-hop
/// reachability share the byte selection already reads. A known outage
/// outweighs LLGR (RFC 9494 §5). A received `LLGR_STALE` community contributes
/// to selection, not local retention.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(transparent)]
pub struct PathStatus(u8);

impl From<bool> for PathStatus {
    fn from(llgr_stale: bool) -> Self {
        Self(u8::from(llgr_stale) * Self::LLGR)
    }
}

impl PathStatus {
    // Bits 0..=2 are reserved for validation in the selection key.
    pub(crate) const DOWN: u8 = 1 << 5;
    pub(crate) const LISTED: u8 = 1 << 4;
    pub(crate) const LLGR: u8 = 1 << 3;

    /// Whether the local helper retained this path in LLGR.
    #[must_use]
    pub fn is_llgr_stale(self) -> bool {
        self.0 & Self::LLGR != 0
    }

    /// Change retention without losing a next-hop verdict.
    pub fn set_llgr_stale(&mut self, stale: bool) {
        self.set(Self::LLGR, stale);
    }

    /// False for an unknown, untracked or reachable next hop.
    #[must_use]
    pub fn next_hop_down(self) -> bool {
        self.0 & Self::DOWN != 0
    }

    /// Change the next-hop reachability rank without losing retention.
    pub fn set_next_hop_down(&mut self, down: bool) {
        self.set(Self::DOWN, down);
    }

    /// Whether this is a local route for a prefix in `[[networks]]`, either
    /// the configured route itself or an injected one beside it. The RIB keeps
    /// this up to date for its local routes; no received route has it.
    #[must_use]
    pub fn is_listed(self) -> bool {
        self.0 & Self::LISTED != 0
    }

    pub(crate) fn set_listed(&mut self, listed: bool) {
        self.set(Self::LISTED, listed);
    }

    fn set(&mut self, bit: u8, on: bool) {
        self.0 = (self.0 & !bit) | (u8::from(on) * bit);
    }

    #[inline]
    pub(crate) fn rank(self, tagged: Self) -> u8 {
        self.0 | tagged.0
    }
}

/// A single route stored in the Adj-RIB-In.
#[derive(Debug, Clone)]
pub struct Route {
    /// The destination prefix.
    pub prefix: Prefix,
    /// The next-hop address (IPv4 or IPv6 global).
    pub next_hop: IpAddr,
    /// IPv6 link-local next-hop carried alongside the global next-hop
    /// per RFC 4760 §3 / RFC 2545 §3. Populated when the received
    /// `MP_REACH_NLRI` had a 32-byte next-hop. Re-encoded by the MRT
    /// exporter and the BGP UPDATE encoder when present.
    pub link_local_next_hop: Option<Ipv6Addr>,
    /// Receiving interface for an IPv6 link-local primary next-hop or
    /// link-local companion, when the source session is interface-bound.
    /// Boxed so the common `None` case keeps clone-heavy `Route` values small.
    pub next_hop_scope: Option<Box<NextHopScope>>,
    /// The peer that advertised this route.
    pub peer: PeerId,
    /// BGP path attributes (ORIGIN, `AS_PATH`, communities, etc.).
    ///
    /// Wrapped in `Arc` for cheap cloning when routes are copied between
    /// Adj-RIB-In, Loc-RIB, and Adj-RIB-Out. [`AttrSet::edit`] is the
    /// copy-on-write mutation path (LLGR community injection); it keeps the
    /// cached selection summary in step with the attributes.
    pub attributes: Arc<AttrSet>,
    /// When this route was received (whole seconds, monotonic clock).
    pub received_at: ReceivedAt,
    /// How this route was learned (eBGP, iBGP, or locally originated).
    pub origin_type: RouteOrigin,
    /// BGP router-id of the peer that sent this route (for `ORIGINATOR_ID`).
    pub peer_router_id: Ipv4Addr,
    /// Whether this route is stale due to a peer graceful restart.
    pub is_stale: bool,
    /// Local LLGR retention and next-hop rank.
    pub status: PathStatus,
    /// Add-Path path identifier (RFC 7911). 0 = no Add-Path / default path.
    pub path_id: u32,
    /// RPKI origin validation state (RFC 6811). Default: `NotFound`.
    pub validation_state: RpkiValidation,
    /// ASPA path verification state. Default: `Unknown`.
    pub aspa_state: AspaValidation,
    /// Received `AS_PATH` when import policy changed the stored path.
    /// Shared across NLRI from the UPDATE, independently of attribute interning.
    /// `None` uses the stored path; `Some(None)` preserves an absent received
    /// attribute, and `Some(Some(path))` preserves a present (possibly empty) path.
    /// Selection and export continue to use [`Self::as_path`].
    pub received_as_path: Option<Arc<Option<AsPath>>>,
    /// Relationship context used to recompute `aspa_state` on ASPA cache
    /// updates. [`AspaContextId::DEFAULT`] (the empty context) for locally
    /// originated or non-BGP synthetic routes.
    pub aspa_context: AspaContextId,
}

/// Path ID of a local route that the configuration originates. It keeps such
/// a route apart from an injected one for the same prefix, so neither replaces
/// or removes the other. Injection refuses it.
pub const CONFIGURED_PATH_ID: u32 = u32::MAX;

/// One equal-cost next-hop in a multipath/ECMP install candidate.
///
/// Carries the global next-hop plus the IPv6 link-local next-hop and the
/// provenance (advertising peer + Add-Path id) rather than a bare `IpAddr`,
/// so IPv6 link-local forwarding works today and recursive next-hop
/// resolution can be added later without reshaping the RIB→FIB contract.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FibInstallNextHop {
    /// Global next-hop address (IPv4 or IPv6).
    pub next_hop: IpAddr,
    /// IPv6 link-local next-hop carried alongside the global one, if any.
    pub link_local_next_hop: Option<Ipv6Addr>,
    /// Receiving interface for a link-local primary next-hop or companion, if
    /// any. FIB projection uses it only for a link-local primary.
    pub next_hop_scope: Option<NextHopScope>,
    /// The peer that advertised the path this next-hop came from.
    pub peer: PeerId,
    /// Add-Path path id of the source path (0 = no Add-Path).
    pub path_id: u32,
    /// ADR-0068 multipath weight, `1..=256` (the Linux kernel weight, encoded as
    /// `rtnh_hops = weight - 1`). `1` for every next-hop means equal-cost — the
    /// ADR-0066 default. When `link_bandwidth_weighted` is on and the whole
    /// equal-cost group carries a Link Bandwidth Extended Community, weights are
    /// normalized over the group in proportion to bandwidth.
    pub weight: u16,
}

/// A prefix's FIB install candidate: the chosen best route plus the
/// equal-cost next-hop set to program (length 1 = single-path, today's
/// behavior). **Ordering contract** (FIB consumers may rely on it): `next_hops[0]`
/// is always the best route's next-hop; the remaining entries are equal-cost
/// siblings (see `best_path::multipath_equal`) ordered by
/// `(next_hop, peer, path_id)`. Deduped by next-hop and bounded by the per-table
/// `maximum_paths`.
/// (No `PartialEq`/`Eq`: `Route` carries an `Instant` and is not `Eq`;
/// compare the public fields in tests.)
#[derive(Debug, Clone)]
pub struct FibInstallCandidate {
    /// The selected best route (drives metadata: prefix, origin, etc.).
    pub best: Route,
    /// Equal-cost next-hops to install as ECMP, canonically ordered.
    pub next_hops: Vec<FibInstallNextHop>,
}

impl Route {
    /// Whether the configuration originates this route. Advertised rows carry
    /// an outbound path ID instead, so they never say so.
    #[must_use]
    pub fn is_configured(&self) -> bool {
        self.peer == PeerId::LOCAL && self.path_id == CONFIGURED_PATH_ID
    }

    /// When the route was received, for a BMP header written at `now`, or the
    /// Unix epoch (zero in that header) if it cannot be told.
    pub(crate) fn receive_time(&self, now: SystemTime) -> SystemTime {
        self.received_at
            .approx_wall_time(now)
            .unwrap_or(SystemTime::UNIX_EPOCH)
    }

    /// Interface of the scoped (IPv6 link-local) neighbor this route was
    /// learned from, as recorded by its receiving session. `None` for
    /// numbered neighbors and local routes. `peer` plus this interface
    /// identifies the source neighbor.
    #[must_use]
    pub fn peer_interface(&self) -> Option<Arc<str>> {
        self.aspa_context.peer_interface()
    }

    /// Stored attributes for an encoder that emits the next hop itself, from
    /// [`Route::next_hop`].
    ///
    /// Inbound IPv4 unicast storage, route injection and import policy keep a
    /// `NEXT_HOP` attribute, and import policy can add one to an MP-family
    /// route. `next_hop` is the effective post-policy next hop; MRT RIB
    /// entries, warm checkpoints and BMP Loc-RIB announcements emit it and
    /// skip the stored attribute.
    pub fn attributes_except_next_hop(&self) -> impl Iterator<Item = &PathAttribute> + Clone {
        self.attributes.except_next_hop()
    }

    /// Whether this route was learned via an eBGP session.
    #[must_use]
    pub fn is_ebgp(&self) -> bool {
        self.origin_type == RouteOrigin::Ebgp
    }

    /// Lowest usable Link Bandwidth in **bytes per second** (RFC 10005 §§3.2, 4).
    /// Both transitivity types and zero are accepted; negative and non-finite
    /// values are ignored by local receiver policy. The raw communities remain
    /// untouched for reflection.
    #[must_use]
    pub fn link_bandwidth(&self) -> Option<f32> {
        self.extended_communities()
            .iter()
            .filter_map(|c| c.as_link_bandwidth().map(|(_asn, bw)| bw))
            .filter(|bw| bw.is_finite() && *bw >= 0.0)
            .min_by(f32::total_cmp)
    }

    /// Extract the ORIGIN attribute value, defaulting to Incomplete.
    #[must_use]
    pub fn origin(&self) -> Origin {
        self.attributes.summary().origin
    }

    /// Extract the `AS_PATH` attribute, returning `None` if absent.
    #[must_use]
    pub fn as_path(&self) -> Option<&AsPath> {
        self.attributes.iter().find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
    }

    /// Path received before import policy, for initial and cache validation.
    #[must_use]
    pub fn validation_as_path(&self) -> Option<&AsPath> {
        match &self.received_as_path {
            Some(received) => received.as_ref().as_ref(),
            None => self.as_path(),
        }
    }

    /// Extract the `LOCAL_PREF` attribute value, defaulting to 100.
    #[must_use]
    pub fn local_pref(&self) -> u32 {
        self.attributes.summary().local_pref
    }

    /// Extract the explicit `LOCAL_PREF` attribute value, if present.
    #[must_use]
    pub fn local_pref_attr(&self) -> Option<u32> {
        self.attributes.iter().find_map(|a| match a {
            PathAttribute::LocalPref(lp) => Some(*lp),
            _ => None,
        })
    }

    /// Extract the MED attribute value, defaulting to 0.
    #[must_use]
    pub fn med(&self) -> u32 {
        self.attributes.summary().med
    }

    /// Extract the explicit MED attribute value, if present.
    #[must_use]
    pub fn med_attr(&self) -> Option<u32> {
        self.attributes.iter().find_map(|a| match a {
            PathAttribute::Med(m) => Some(*m),
            _ => None,
        })
    }

    /// Extract COMMUNITIES (RFC 1997) values, returning empty slice if absent.
    #[must_use]
    pub fn communities(&self) -> &[u32] {
        self.attributes
            .iter()
            .find_map(PathAttribute::communities)
            .unwrap_or(&[])
    }

    /// Extract EXTENDED COMMUNITIES (RFC 4360) values, returning empty slice if absent.
    #[must_use]
    pub fn extended_communities(&self) -> &[ExtendedCommunity] {
        self.attributes
            .iter()
            .find_map(PathAttribute::extended_communities)
            .unwrap_or(&[])
    }

    /// Extract LARGE COMMUNITIES (RFC 8092) values, returning empty slice if absent.
    #[must_use]
    pub fn large_communities(&self) -> &[LargeCommunity] {
        self.attributes
            .iter()
            .find_map(PathAttribute::large_communities)
            .unwrap_or(&[])
    }

    /// Extract `ORIGINATOR_ID` (RFC 4456) if present.
    #[must_use]
    pub fn originator_id(&self) -> Option<Ipv4Addr> {
        self.attributes.summary().originator_id
    }

    /// Extract `CLUSTER_LIST` (RFC 4456), returning empty slice if absent.
    #[must_use]
    pub fn cluster_list(&self) -> &[Ipv4Addr] {
        self.attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::ClusterList(ids) => Some(ids.as_slice()),
                _ => None,
            })
            .unwrap_or(&[])
    }
}

/// A `FlowSpec` route stored in the RIB (RFC 8955).
///
/// Parallel to [`Route`] but keyed by [`FlowSpecRule`] instead of [`Prefix`].
/// `FlowSpec` rules are variable-length TLV structures, so they cannot be `Copy`
/// and use separate storage in the RIB.
#[derive(Debug, Clone)]
pub struct FlowSpecRoute {
    /// The `FlowSpec` match rule (RFC 8955).
    pub rule: FlowSpecRule,
    /// Address family (IPv4 or IPv6).
    pub afi: Afi,
    /// Route Distinguisher of a VPN `FlowSpec` rule (RFC 8955 §8, SAFI 134);
    /// `None` for a global SAFI 133 rule. Part of the rule's identity.
    pub rd: Option<RouteDistinguisher>,
    /// The peer that advertised this route.
    pub peer: PeerId,
    /// BGP path attributes, shared by every rule of one UPDATE that import
    /// policy did not modify.
    pub attributes: Arc<AttrSet>,
    /// When this route was received (monotonic clock).
    pub received_at: Instant,
    /// How this route was learned (eBGP, iBGP, or local).
    pub origin_type: RouteOrigin,
    /// BGP router-id of the advertising peer.
    pub peer_router_id: Ipv4Addr,
    /// Whether this route is stale due to graceful restart.
    pub is_stale: bool,
    /// Whether this route is in LLGR stale phase (RFC 9494).
    pub is_llgr_stale: bool,
    /// Add-Path path identifier (RFC 7911). 0 = no Add-Path.
    pub path_id: u32,
    /// Received `AS_PATH` when import policy changed the stored path.
    /// Shared with the unicast routes from the same UPDATE.
    pub received_as_path: Option<Arc<Option<AsPath>>>,
}

/// Family-complete `FlowSpec` selection and advertised-state identity.
///
/// RFC 8955/8956 rules do not necessarily contain a destination prefix, so
/// their AFI cannot be recovered from the rule payload. Carry it explicitly at
/// every RIB and withdrawal boundary.
///
/// A VPN rule (RFC 8955 §8, SAFI 134) also carries its Route
/// Distinguisher: the same components in global scope and in each RD are
/// distinct keys.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowSpecKey {
    /// IPv4 or IPv6 `FlowSpec` address family.
    pub afi: Afi,
    /// Route Distinguisher of a SAFI 134 key; `None` for SAFI 133.
    pub rd: Option<RouteDistinguisher>,
    /// Structured `FlowSpec` NLRI.
    pub rule: FlowSpecRule,
}

impl FlowSpecKey {
    /// The key's AFI/SAFI: SAFI 134 when it carries an RD, otherwise 133.
    #[must_use]
    pub fn family(&self) -> (Afi, Safi) {
        flowspec_family(self.afi, self.rd.as_ref())
    }

    /// The Adj-RIB-In identity of this rule under `path_id`.
    #[must_use]
    pub fn route_key(&self, path_id: u32) -> FlowSpecRouteKey {
        FlowSpecRouteKey {
            afi: self.afi,
            rd: self.rd,
            rule: self.rule.clone(),
            path_id,
        }
    }
}

/// The `FlowSpec` AFI/SAFI of a rule scoped by `rd`.
#[must_use]
pub fn flowspec_family(afi: Afi, rd: Option<&RouteDistinguisher>) -> (Afi, Safi) {
    (
        afi,
        if rd.is_some() {
            Safi::FlowSpecVpn
        } else {
            Safi::FlowSpec
        },
    )
}

/// Whether the daemon ever asks a peer to refresh `family`. Received VPN
/// `FlowSpec` (SAFI 134) is discarded, so a refresh of it
/// would replay rules that are thrown away, and no `BoRR`/`EoRR` pair follows.
#[must_use]
pub fn requests_route_refresh(family: (Afi, Safi)) -> bool {
    family.1 != Safi::FlowSpecVpn
}

/// Family-complete Adj-RIB-In `FlowSpec` identity including Add-Path ID.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct FlowSpecRouteKey {
    /// IPv4 or IPv6 `FlowSpec` address family.
    pub afi: Afi,
    /// Route Distinguisher of a SAFI 134 key; `None` for SAFI 133.
    pub rd: Option<RouteDistinguisher>,
    /// Structured `FlowSpec` NLRI.
    pub rule: FlowSpecRule,
    /// Add-Path identifier, or zero without Add-Path.
    pub path_id: u32,
}

impl FlowSpecRouteKey {
    /// The key's AFI/SAFI: SAFI 134 when it carries an RD, otherwise 133.
    #[must_use]
    pub fn family(&self) -> (Afi, Safi) {
        flowspec_family(self.afi, self.rd.as_ref())
    }

    /// The selection / Adj-RIB-Out identity, without the Add-Path ID.
    #[must_use]
    pub fn selection_key(&self) -> FlowSpecKey {
        FlowSpecKey {
            afi: self.afi,
            rd: self.rd,
            rule: self.rule.clone(),
        }
    }
}

/// A single BGP-LS route stored by the ADR-0077 receive/API slice.
///
/// The route remains opaque: rustbgpd stores and exposes RFC 9552 identity and
/// TLV bytes without building a local LSDB or computing paths from BGP-LS data.
#[derive(Debug, Clone)]
pub struct BgpLsRibRoute {
    /// Base BGP-LS or BGP-LS VPN.
    pub family: BgpLsFamily,
    /// Full opaque NLRI, preserving unknown NLRI types and TLVs.
    pub nlri: BgpLsNlri,
    /// BGP-LS next-hop from `MP_REACH_NLRI`.
    pub next_hop: IpAddr,
    /// The peer that advertised this route.
    pub peer: PeerId,
    /// BGP path attributes.
    pub attributes: Arc<AttrSet>,
    /// When this route was received (monotonic clock).
    pub received_at: Instant,
    /// How this route was learned (eBGP, iBGP, or local).
    pub origin_type: RouteOrigin,
    /// BGP router-id of the advertising peer.
    pub peer_router_id: Ipv4Addr,
    /// Whether this route is stale due to graceful restart.
    pub is_stale: bool,
    /// Whether this route is in LLGR stale phase (RFC 9494).
    pub is_llgr_stale: bool,
    /// Add-Path path identifier. Zero means no Add-Path.
    pub path_id: u32,
}

impl BgpLsRibRoute {
    /// Whether this route was learned via an eBGP session.
    #[must_use]
    pub fn is_ebgp(&self) -> bool {
        self.origin_type == RouteOrigin::Ebgp
    }

    /// Identity key suitable for BGP-LS Adj-RIB-In, Loc-RIB, and Adj-RIB-Out maps.
    #[must_use]
    pub fn key(&self) -> BgpLsRouteKey {
        debug_assert_eq!(
            self.family.requires_route_distinguisher(),
            self.nlri.route_distinguisher.is_some(),
            "BGP-LS family and NLRI Route Distinguisher disagree"
        );
        BgpLsRouteKey {
            family: self.family,
            nlri: self.nlri.key(),
            path_id: self.path_id,
        }
    }

    /// Extract the `AS_PATH`, returning `None` if absent.
    #[must_use]
    pub fn as_path(&self) -> Option<&AsPath> {
        self.attributes.iter().find_map(|attr| match attr {
            PathAttribute::AsPath(path) => Some(path),
            _ => None,
        })
    }

    /// Extract the explicit `LOCAL_PREF`, if present.
    #[must_use]
    pub fn local_pref_attr(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attr| match attr {
            PathAttribute::LocalPref(value) => Some(*value),
            _ => None,
        })
    }

    /// Extract the explicit MED, if present.
    #[must_use]
    pub fn med_attr(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attr| match attr {
            PathAttribute::Med(value) => Some(*value),
            _ => None,
        })
    }

    /// Extract COMMUNITIES values, returning an empty slice if absent.
    #[must_use]
    pub fn communities(&self) -> &[u32] {
        self.attributes
            .iter()
            .find_map(PathAttribute::communities)
            .unwrap_or(&[])
    }

    /// Extract EXTENDED COMMUNITIES values, returning an empty slice if absent.
    #[must_use]
    pub fn extended_communities(&self) -> &[ExtendedCommunity] {
        self.attributes
            .iter()
            .find_map(PathAttribute::extended_communities)
            .unwrap_or(&[])
    }

    /// Extract LARGE COMMUNITIES values, returning an empty slice if absent.
    #[must_use]
    pub fn large_communities(&self) -> &[LargeCommunity] {
        self.attributes
            .iter()
            .find_map(PathAttribute::large_communities)
            .unwrap_or(&[])
    }
}

/// VPNv4/VPNv6 (RFC 4364 / RFC 4659) route identity for the RIB.
///
/// The wire [`VpnRouteKey`] carries the AFI-scoped Route Distinguisher plus IP
/// prefix (the family is implicit in the prefix). The MPLS label stack is route
/// *data*, not identity, so it is not part of the key. `path_id` carries the
/// RFC 7911 Add-Path path identifier (zero when Add-Path is not in use) — kept
/// as a RIB-layer wrapper so the wire route identity stays a pure RD + prefix.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VpnRibRouteKey {
    /// Wire route identity: Route Distinguisher + VPN IP prefix (V4/V6).
    pub nlri_key: VpnRouteKey,
    /// Add-Path path identifier. Zero means no Add-Path.
    pub path_id: u32,
}

impl VpnRibRouteKey {
    /// The wire AFI/SAFI pair for this key (`Ipv4`/`Ipv6` + `MplsVpn`),
    /// derived from the RD-scoped prefix family.
    #[must_use]
    pub fn afi_safi(&self) -> (Afi, Safi) {
        let afi = match self.nlri_key.prefix.family() {
            VpnAddressFamily::V4 => Afi::Ipv4,
            VpnAddressFamily::V6 => Afi::Ipv6,
        };
        (afi, Safi::MplsVpn)
    }
}

/// Local VPN announcement. The label and Prefix-SID are derived together
/// from the full SID, never supplied independently by the originator.
#[derive(Debug, Clone)]
pub struct LocalVpnRoute {
    pub key: VpnRouteKey,
    pub next_hop: Ipv6Addr,
    pub route_targets: Vec<ExtendedCommunity>,
    pub sid: Ipv6Addr,
    pub behavior: u16,
    pub structure: rustbgpd_wire::Srv6SidStructure,
}

impl TryFrom<LocalVpnRoute> for VpnRibRoute {
    type Error = crate::update::RibCommandError;

    fn try_from(local: LocalVpnRoute) -> Result<Self, Self::Error> {
        use rustbgpd_wire::VpnPrefix;
        let prefix = local.key.prefix;
        let canonical = match prefix {
            VpnPrefix::V4 { addr, len } => VpnPrefix::v4(addr, len),
            VpnPrefix::V6 { addr, len } => VpnPrefix::v6(addr, len),
        };
        if canonical.ok() != Some(prefix) {
            return Err(Self::Error::precondition_failed(
                "invalid or noncanonical VPN prefix",
            ));
        }
        if !matches!(
            (prefix.family(), local.behavior),
            (_, 20) | (VpnAddressFamily::V4, 19) | (VpnAddressFamily::V6, 18)
        ) {
            return Err(Self::Error::precondition_failed(
                "incompatible VPN SID behavior",
            ));
        }
        if [local.next_hop, local.sid].iter().any(|ip| {
            ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unicast_link_local()
                || ip.is_loopback()
                || ip.to_ipv4_mapped().is_some()
        }) {
            return Err(Self::Error::precondition_failed(
                "VPN next hop and SID must be global IPv6 unicast addresses",
            ));
        }
        if local.route_targets.is_empty()
            || local
                .route_targets
                .iter()
                .any(|rt| !rt.is_transitive() || rt.route_target().is_none())
        {
            return Err(Self::Error::precondition_failed(
                "expected transitive VPN route targets",
            ));
        }
        let (service, label) =
            PathAttribute::srv6_l3_service(local.sid, local.behavior, local.structure)
                .map_err(|e| Self::Error::precondition_failed(e.to_string()))?;
        Ok(Self {
            nlri: VpnNlri {
                labels: vec![label],
                route_distinguisher: local.key.route_distinguisher,
                prefix,
            },
            next_hop: local.next_hop.into(),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::LOCAL,
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: Vec::new(),
                }),
                PathAttribute::ExtendedCommunities(local.route_targets),
                service,
            ]),
            received_at: Instant::now(),
            origin_type: RouteOrigin::Local,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            is_stale: false,
            status: crate::route::PathStatus::default(),
            path_id: 0,
        })
    }
}

/// A single VPNv4/VPNv6 route, received or locally originated.
///
/// rustbgpd reflects VPN routes as a route reflector / controller feed: it
/// preserves the Route Distinguisher, MPLS label stack, and next-hop unchanged
/// and never installs an MPLS FIB entry or imports into a VRF (ADR-0077 §6).
#[derive(Debug, Clone)]
pub struct VpnRibRoute {
    /// Full NLRI: RD + prefix + MPLS label stack (preserved verbatim).
    pub nlri: VpnNlri,
    /// Global VPN next-hop from `MP_REACH_NLRI` (Route-Distinguisher-stripped).
    pub next_hop: IpAddr,
    /// IPv6 link-local next-hop carried alongside the global one (RFC 4659
    /// §3.2.1.1 48-byte two-address form), populated when the received
    /// `VPNv6` `MP_REACH_NLRI` had a 48-byte next-hop. Re-emitted only
    /// toward a peer on the same link (see `next_hop_scope`); `None` for
    /// `VPNv4` or single-address `VPNv6` next-hops.
    pub link_local_next_hop: Option<Ipv6Addr>,
    /// Receiving interface for `link_local_next_hop`, when the source session
    /// is interface-bound. Export forwards the link-local only to a session
    /// bound to the same interface (RFC 4659 §3.2.1.1).
    pub next_hop_scope: Option<Box<NextHopScope>>,
    /// The peer that advertised this route.
    pub peer: PeerId,
    /// BGP path attributes. Route Targets ride here as extended communities.
    pub attributes: Arc<AttrSet>,
    /// When this route was received (monotonic clock).
    pub received_at: Instant,
    /// How this route was learned (eBGP, iBGP, or local).
    pub origin_type: RouteOrigin,
    /// BGP router-id of the advertising peer.
    pub peer_router_id: Ipv4Addr,
    /// Whether this route is stale due to graceful restart.
    pub is_stale: bool,
    /// Local LLGR retention and next-hop rank.
    pub status: PathStatus,
    /// Add-Path path identifier. Zero means no Add-Path.
    pub path_id: u32,
}

impl VpnRibRoute {
    /// When the route was received, for a BMP header written at `now`, or the
    /// Unix epoch (zero in that header) if it cannot be told.
    pub(crate) fn receive_time(&self, now: SystemTime) -> SystemTime {
        now.checked_sub(self.received_at.elapsed())
            .unwrap_or(SystemTime::UNIX_EPOCH)
    }

    /// The VPN address family (V4/V6), derived from the NLRI prefix.
    #[must_use]
    pub fn family(&self) -> VpnAddressFamily {
        self.nlri.prefix.family()
    }

    /// The wire AFI/SAFI pair for this route (`Ipv4`/`Ipv6` + `MplsVpn`).
    #[must_use]
    pub fn afi_safi(&self) -> (Afi, Safi) {
        let afi = match self.family() {
            VpnAddressFamily::V4 => Afi::Ipv4,
            VpnAddressFamily::V6 => Afi::Ipv6,
        };
        (afi, Safi::MplsVpn)
    }

    /// Whether this route was learned via an eBGP session.
    #[must_use]
    pub fn is_ebgp(&self) -> bool {
        self.origin_type == RouteOrigin::Ebgp
    }

    /// Identity key suitable for VPN Adj-RIB-In, Loc-RIB, and Adj-RIB-Out maps.
    #[must_use]
    pub fn key(&self) -> VpnRibRouteKey {
        VpnRibRouteKey {
            nlri_key: self.nlri.key(),
            path_id: self.path_id,
        }
    }

    /// The inner IP prefix as an ordinary [`Prefix`], for honest export-policy
    /// prefix matching (ADR-0077) — unlike BGP-LS, a VPN route has a real
    /// prefix.
    #[must_use]
    pub fn inner_prefix(&self) -> Prefix {
        match self.nlri.prefix {
            rustbgpd_wire::VpnPrefix::V4 { addr, len } => {
                Prefix::V4(rustbgpd_wire::Ipv4Prefix::new(addr, len))
            }
            rustbgpd_wire::VpnPrefix::V6 { addr, len } => {
                Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(addr, len))
            }
        }
    }

    /// Extract the `AS_PATH`, returning `None` if absent.
    #[must_use]
    pub fn as_path(&self) -> Option<&AsPath> {
        self.attributes.iter().find_map(|attr| match attr {
            PathAttribute::AsPath(path) => Some(path),
            _ => None,
        })
    }

    /// Extract the explicit `LOCAL_PREF`, if present.
    #[must_use]
    pub fn local_pref_attr(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attr| match attr {
            PathAttribute::LocalPref(value) => Some(*value),
            _ => None,
        })
    }

    /// Extract the explicit MED, if present.
    #[must_use]
    pub fn med_attr(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attr| match attr {
            PathAttribute::Med(value) => Some(*value),
            _ => None,
        })
    }

    /// Extract COMMUNITIES values, returning an empty slice if absent.
    #[must_use]
    pub fn communities(&self) -> &[u32] {
        self.attributes
            .iter()
            .find_map(PathAttribute::communities)
            .unwrap_or(&[])
    }

    /// Extract EXTENDED COMMUNITIES values, returning an empty slice if absent.
    ///
    /// Route Targets (RFC 4360) are the load-bearing members here; they are
    /// preserved verbatim through reflection.
    #[must_use]
    pub fn extended_communities(&self) -> &[ExtendedCommunity] {
        self.attributes
            .iter()
            .find_map(PathAttribute::extended_communities)
            .unwrap_or(&[])
    }

    /// Extract LARGE COMMUNITIES values, returning an empty slice if absent.
    #[must_use]
    pub fn large_communities(&self) -> &[LargeCommunity] {
        self.attributes
            .iter()
            .find_map(PathAttribute::large_communities)
            .unwrap_or(&[])
    }
}

/// IPv4/IPv6 labeled-unicast (RFC 8277, SAFI 4) route identity for the RIB.
///
/// Route identity is the IP prefix plus Add-Path path-id; the MPLS label
/// stack is route *data*, not identity (RFC 8277 §2.3 implicit-replace is
/// per-prefix), matching the SAFI 128 VPN decision. The key deliberately
/// wraps the unicast [`Prefix`] in a labeled-specific struct so the labeled
/// table can never be confused with the unicast RIB maps (ADR-0077 §2).
/// `path_id` carries the RFC 7911 Add-Path path identifier (zero when
/// Add-Path is not in use).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct LabeledRibRouteKey {
    /// The IP prefix (route identity within SAFI 4).
    pub prefix: Prefix,
    /// Add-Path path identifier. Zero means no Add-Path.
    pub path_id: u32,
}

impl LabeledRibRouteKey {
    /// The wire AFI/SAFI pair for this key (`Ipv4`/`Ipv6` +
    /// `LabeledUnicast`), derived from the prefix family.
    #[must_use]
    pub const fn afi_safi(&self) -> (Afi, Safi) {
        let afi = match self.prefix {
            Prefix::V4(_) => Afi::Ipv4,
            Prefix::V6(_) => Afi::Ipv6,
        };
        (afi, Safi::LabeledUnicast)
    }
}

/// A single IPv4/IPv6 labeled-unicast route stored by the ADR-0077
/// route-reflector slice.
///
/// rustbgpd reflects labeled routes as a route reflector only: it preserves
/// the MPLS label stack and next-hop unchanged and never allocates,
/// rewrites, or programs labels (ADR-0077 §4/§6).
#[derive(Debug, Clone)]
pub struct LabeledRibRoute {
    /// Full NLRI: prefix + MPLS label stack (preserved verbatim).
    pub nlri: LabeledNlri,
    /// Global next-hop from `MP_REACH_NLRI`.
    pub next_hop: IpAddr,
    /// IPv6 link-local next-hop carried alongside the global one (RFC 8950 §4
    /// / RFC 2545 §3 two-address form), populated when the received labeled
    /// `MP_REACH_NLRI` had a 32-byte next-hop. Re-emitted only toward a peer
    /// on the same link (see `next_hop_scope`); `None` for IPv4 or
    /// single-address IPv6 next-hops.
    pub link_local_next_hop: Option<Ipv6Addr>,
    /// Receiving interface for `link_local_next_hop`, when the source session
    /// is interface-bound. Export forwards the link-local only to a session
    /// bound to the same interface (RFC 2545 §3).
    pub next_hop_scope: Option<Box<NextHopScope>>,
    /// The peer that advertised this route.
    pub peer: PeerId,
    /// BGP path attributes.
    pub attributes: Arc<AttrSet>,
    /// When this route was received (monotonic clock).
    pub received_at: Instant,
    /// How this route was learned (eBGP, iBGP, or local).
    pub origin_type: RouteOrigin,
    /// BGP router-id of the advertising peer.
    pub peer_router_id: Ipv4Addr,
    /// Whether this route is stale due to graceful restart.
    pub is_stale: bool,
    /// Whether this route is in LLGR stale phase (RFC 9494).
    pub is_llgr_stale: bool,
    /// Add-Path path identifier. Zero means no Add-Path.
    pub path_id: u32,
}

impl LabeledRibRoute {
    /// The wire AFI/SAFI pair for this route (`Ipv4`/`Ipv6` +
    /// `LabeledUnicast`).
    #[must_use]
    pub const fn afi_safi(&self) -> (Afi, Safi) {
        let afi = match self.nlri.prefix {
            Prefix::V4(_) => Afi::Ipv4,
            Prefix::V6(_) => Afi::Ipv6,
        };
        (afi, Safi::LabeledUnicast)
    }

    /// Whether this route was learned via an eBGP session.
    #[must_use]
    pub fn is_ebgp(&self) -> bool {
        self.origin_type == RouteOrigin::Ebgp
    }

    /// Identity key suitable for labeled Adj-RIB-In, Loc-RIB, and
    /// Adj-RIB-Out maps.
    #[must_use]
    pub const fn key(&self) -> LabeledRibRouteKey {
        LabeledRibRouteKey {
            prefix: self.nlri.key(),
            path_id: self.path_id,
        }
    }

    /// Extract COMMUNITIES values, returning an empty slice if absent.
    #[must_use]
    pub fn communities(&self) -> &[u32] {
        self.attributes
            .iter()
            .find_map(PathAttribute::communities)
            .unwrap_or(&[])
    }

    /// Extract the `AS_PATH`, returning `None` if absent.
    #[must_use]
    pub fn as_path(&self) -> Option<&AsPath> {
        self.attributes.iter().find_map(|attr| match attr {
            PathAttribute::AsPath(path) => Some(path),
            _ => None,
        })
    }

    /// Extract the explicit `LOCAL_PREF`, if present.
    #[must_use]
    pub fn local_pref_attr(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attr| match attr {
            PathAttribute::LocalPref(value) => Some(*value),
            _ => None,
        })
    }

    /// Extract the explicit MED, if present.
    #[must_use]
    pub fn med_attr(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attr| match attr {
            PathAttribute::Med(value) => Some(*value),
            _ => None,
        })
    }

    /// Extract EXTENDED COMMUNITIES values, returning an empty slice if absent.
    #[must_use]
    pub fn extended_communities(&self) -> &[ExtendedCommunity] {
        self.attributes
            .iter()
            .find_map(PathAttribute::extended_communities)
            .unwrap_or(&[])
    }

    /// Extract LARGE COMMUNITIES values, returning an empty slice if absent.
    #[must_use]
    pub fn large_communities(&self) -> &[LargeCommunity] {
        self.attributes
            .iter()
            .find_map(PathAttribute::large_communities)
            .unwrap_or(&[])
    }
}

/// RT-Constrain (RFC 4684) route identity for the RIB.
///
/// The wire [`RtcNlri`] is the full route identity — a 0–96-bit prefix over
/// origin AS + Route Target. `path_id` is reserved for a future
/// Add-Path-enabled slice and is always zero until negotiation grows that
/// capability.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RtcRibRouteKey {
    /// Wire route identity: the RT membership NLRI itself.
    pub nlri: RtcNlri,
    /// Add-Path path identifier. Zero means no Add-Path.
    pub path_id: u32,
}

impl RtcRibRouteKey {
    /// The wire AFI/SAFI pair for RT-Constrain. RFC 4684 defines the family
    /// only for AFI 1, so this is a constant.
    #[must_use]
    pub const fn afi_safi() -> (Afi, Safi) {
        (Afi::Ipv4, Safi::RtConstrain)
    }
}

/// A single RT-Constrain route stored by the RTC route-reflector slice.
///
/// RT membership NLRI reflect between clients like any other family
/// (RFC 4684 §3.2); the membership information additionally drives the
/// VPNv4/VPNv6 outbound filter in a later slice.
#[derive(Debug, Clone)]
pub struct RtcRibRoute {
    /// The RT membership NLRI (full route identity).
    pub nlri: RtcNlri,
    /// Next-hop from `MP_REACH_NLRI`.
    pub next_hop: IpAddr,
    /// The peer that advertised this route.
    pub peer: PeerId,
    /// BGP path attributes.
    pub attributes: Arc<AttrSet>,
    /// When this route was received (monotonic clock).
    pub received_at: Instant,
    /// How this route was learned (eBGP, iBGP, or local).
    pub origin_type: RouteOrigin,
    /// BGP router-id of the advertising peer.
    pub peer_router_id: Ipv4Addr,
    /// Whether this route is stale due to graceful restart.
    pub is_stale: bool,
    /// Whether this route is in LLGR stale phase (RFC 9494).
    pub is_llgr_stale: bool,
    /// Add-Path path identifier. Zero means no Add-Path.
    pub path_id: u32,
}

impl RtcRibRoute {
    /// The wire AFI/SAFI pair for this route: always `(Ipv4, RtConstrain)`.
    #[must_use]
    pub const fn afi_safi(&self) -> (Afi, Safi) {
        RtcRibRouteKey::afi_safi()
    }

    /// Whether this route was learned via an eBGP session.
    #[must_use]
    pub fn is_ebgp(&self) -> bool {
        self.origin_type == RouteOrigin::Ebgp
    }

    /// Identity key suitable for RTC Adj-RIB-In, Loc-RIB, and Adj-RIB-Out maps.
    #[must_use]
    pub fn key(&self) -> RtcRibRouteKey {
        RtcRibRouteKey {
            nlri: self.nlri,
            path_id: self.path_id,
        }
    }

    /// Extract the `AS_PATH`, returning `None` if absent.
    #[must_use]
    pub fn as_path(&self) -> Option<&AsPath> {
        self.attributes.iter().find_map(|attr| match attr {
            PathAttribute::AsPath(path) => Some(path),
            _ => None,
        })
    }

    /// Extract the explicit `LOCAL_PREF`, if present.
    #[must_use]
    pub fn local_pref_attr(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attr| match attr {
            PathAttribute::LocalPref(value) => Some(*value),
            _ => None,
        })
    }

    /// Extract the explicit MED, if present.
    #[must_use]
    pub fn med_attr(&self) -> Option<u32> {
        self.attributes.iter().find_map(|attr| match attr {
            PathAttribute::Med(value) => Some(*value),
            _ => None,
        })
    }

    /// Extract COMMUNITIES values, returning an empty slice if absent.
    #[must_use]
    pub fn communities(&self) -> &[u32] {
        self.attributes
            .iter()
            .find_map(PathAttribute::communities)
            .unwrap_or(&[])
    }

    /// Extract EXTENDED COMMUNITIES values, returning an empty slice if absent.
    #[must_use]
    pub fn extended_communities(&self) -> &[ExtendedCommunity] {
        self.attributes
            .iter()
            .find_map(PathAttribute::extended_communities)
            .unwrap_or(&[])
    }

    /// Extract LARGE COMMUNITIES values, returning an empty slice if absent.
    #[must_use]
    pub fn large_communities(&self) -> &[LargeCommunity] {
        self.attributes
            .iter()
            .find_map(PathAttribute::large_communities)
            .unwrap_or(&[])
    }
}

impl FlowSpecRoute {
    /// Path received before import policy, for initial and revalidation.
    #[must_use]
    pub fn validation_as_path(&self) -> Option<&AsPath> {
        match &self.received_as_path {
            Some(received) => received.as_ref().as_ref(),
            None => self.as_path(),
        }
    }

    /// Selection / Adj-RIB-Out identity, preserving AFI even when the rule has
    /// no destination-prefix component.
    #[must_use]
    pub fn selection_key(&self) -> FlowSpecKey {
        FlowSpecKey {
            afi: self.afi,
            rd: self.rd,
            rule: self.rule.clone(),
        }
    }

    /// Adj-RIB-In identity including Add-Path ID.
    #[must_use]
    pub fn key(&self) -> FlowSpecRouteKey {
        FlowSpecRouteKey {
            afi: self.afi,
            rd: self.rd,
            rule: self.rule.clone(),
            path_id: self.path_id,
        }
    }

    /// The route's AFI/SAFI: SAFI 134 when it carries an RD, otherwise 133.
    #[must_use]
    pub fn family(&self) -> (Afi, Safi) {
        flowspec_family(self.afi, self.rd.as_ref())
    }

    /// Whether a peer that holds `self` would be sent the same UPDATE for
    /// `other`. Ordinary GR status and receive-only fields don't change
    /// the UPDATE. The session builds
    /// the reflection attributes (`ORIGINATOR_ID`) from `origin_type` and
    /// `peer_router_id`, not from `attributes` alone. The destructuring makes
    /// a new field a decision here instead of an omission.
    pub(crate) fn same_advertisement(&self, other: &Self) -> bool {
        let Self {
            rule,
            afi,
            rd,
            peer,
            attributes,
            received_at: _,
            origin_type,
            peer_router_id,
            is_stale: _,
            is_llgr_stale,
            path_id,
            received_as_path: _,
        } = self;
        *peer == other.peer
            && *path_id == other.path_id
            && *origin_type == other.origin_type
            && *peer_router_id == other.peer_router_id
            && *is_llgr_stale == other.is_llgr_stale
            && *afi == other.afi
            && *rd == other.rd
            && *attributes == other.attributes
            && *rule == other.rule
    }

    /// Extract the ORIGIN attribute value, defaulting to `Incomplete`.
    #[must_use]
    pub fn origin(&self) -> Origin {
        self.attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::Origin(o) => Some(*o),
                _ => None,
            })
            .unwrap_or(Origin::Incomplete)
    }

    /// Extract the `AS_PATH` attribute, returning `None` if absent.
    #[must_use]
    pub fn as_path(&self) -> Option<&AsPath> {
        self.attributes.iter().find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
    }

    /// Extract the `LOCAL_PREF` attribute value, defaulting to 100.
    #[must_use]
    pub fn local_pref(&self) -> u32 {
        self.attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::LocalPref(lp) => Some(*lp),
                _ => None,
            })
            .unwrap_or(100)
    }

    /// Extract the explicit `LOCAL_PREF` attribute value, if present.
    #[must_use]
    pub fn local_pref_attr(&self) -> Option<u32> {
        self.attributes.iter().find_map(|a| match a {
            PathAttribute::LocalPref(lp) => Some(*lp),
            _ => None,
        })
    }

    /// Extract the MED attribute value, defaulting to 0.
    #[must_use]
    pub fn med(&self) -> u32 {
        self.attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::Med(m) => Some(*m),
                _ => None,
            })
            .unwrap_or(0)
    }

    /// Extract the explicit MED attribute value, if present.
    #[must_use]
    pub fn med_attr(&self) -> Option<u32> {
        self.attributes.iter().find_map(|a| match a {
            PathAttribute::Med(m) => Some(*m),
            _ => None,
        })
    }

    /// Extract COMMUNITIES (RFC 1997) values, returning empty slice if absent.
    #[must_use]
    pub fn communities(&self) -> &[u32] {
        self.attributes
            .iter()
            .find_map(PathAttribute::communities)
            .unwrap_or(&[])
    }

    /// Extract EXTENDED COMMUNITIES (RFC 4360) values, returning empty slice if absent.
    #[must_use]
    pub fn extended_communities(&self) -> &[ExtendedCommunity] {
        self.attributes
            .iter()
            .find_map(PathAttribute::extended_communities)
            .unwrap_or(&[])
    }

    /// Extract LARGE COMMUNITIES (RFC 8092) values, returning empty slice if absent.
    #[must_use]
    pub fn large_communities(&self) -> &[LargeCommunity] {
        self.attributes
            .iter()
            .find_map(PathAttribute::large_communities)
            .unwrap_or(&[])
    }

    /// Extract `ORIGINATOR_ID` (RFC 4456) if present.
    #[must_use]
    pub fn originator_id(&self) -> Option<Ipv4Addr> {
        self.attributes.iter().find_map(|a| match a {
            PathAttribute::OriginatorId(id) => Some(*id),
            _ => None,
        })
    }

    /// Extract `CLUSTER_LIST` (RFC 4456), returning empty slice if absent.
    #[must_use]
    pub fn cluster_list(&self) -> &[Ipv4Addr] {
        self.attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::ClusterList(ids) => Some(ids.as_slice()),
                _ => None,
            })
            .unwrap_or(&[])
    }

    /// Whether this route was learned via an eBGP session.
    #[must_use]
    pub fn is_ebgp(&self) -> bool {
        self.origin_type == RouteOrigin::Ebgp
    }
}

/// A single EVPN route stored in the Adj-RIB-In (RFC 7432).
///
/// Parallel to [`Route`] and [`FlowSpecRoute`] but keyed by [`EvpnRouteKey`]
/// instead of a prefix. EVPN routes are typed — each variant carries the
/// full wire payload so the RR can round-trip it to other peers.
#[derive(Debug, Clone)]
pub struct EvpnRibRoute {
    /// The EVPN route (Types 1-6 with full payload). The single source of
    /// truth for route identity — call [`Self::key`] to derive the
    /// `EvpnRouteKey`. There is no cached key field: a stored copy
    /// would create a sync surface that future route types would have to keep aligned for no benefit
    /// since `EvpnRoute::key()` is O(1) and allocation-free.
    pub route: EvpnRoute,
    /// The VTEP loopback IP (next-hop), carried separately for policy / display.
    pub next_hop: IpAddr,
    /// IPv6 link-local next-hop, a unicast-IPv6 construct (RFC 4760 §3 /
    /// RFC 2545 §3): EVPN `MP_REACH_NLRI` next hops decode as 4 or 16
    /// bytes only, so no wire form sets this for an EVPN route — the
    /// field rides the shared route shape and stays `None`. Kept for
    /// re-advertisement and MRT export of the unicast families that do
    /// carry one.
    pub link_local_next_hop: Option<Ipv6Addr>,
    /// The peer that advertised this route.
    pub peer: PeerId,
    /// BGP path attributes (ORIGIN, `AS_PATH`, extended communities, etc.).
    pub attributes: Arc<AttrSet>,
    /// When this route was received (monotonic clock).
    pub received_at: Instant,
    /// How this route was learned (eBGP, iBGP, or local).
    pub origin_type: RouteOrigin,
    /// BGP router-id of the advertising peer (for `ORIGINATOR_ID`).
    pub peer_router_id: Ipv4Addr,
    /// Whether this route is stale due to graceful restart.
    pub is_stale: bool,
    /// Whether this route is in LLGR stale phase (RFC 9494).
    pub is_llgr_stale: bool,
}

impl EvpnRibRoute {
    /// Identity key derived from the underlying `EvpnRoute`. Suitable as
    /// a `HashMap` key in any of the three EVPN RIB tables.
    /// `EvpnRouteKey` is `Copy`, so this is essentially free.
    #[must_use]
    pub fn key(&self) -> EvpnRouteKey {
        self.route.key()
    }

    /// Extract the ORIGIN attribute value, defaulting to `Incomplete`.
    #[must_use]
    pub fn origin(&self) -> Origin {
        self.attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::Origin(o) => Some(*o),
                _ => None,
            })
            .unwrap_or(Origin::Incomplete)
    }

    /// Extract the `AS_PATH` attribute, returning `None` if absent.
    #[must_use]
    pub fn as_path(&self) -> Option<&AsPath> {
        self.attributes.iter().find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p),
            _ => None,
        })
    }

    /// Extract the `LOCAL_PREF` attribute value, defaulting to 100.
    #[must_use]
    pub fn local_pref(&self) -> u32 {
        self.attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::LocalPref(lp) => Some(*lp),
                _ => None,
            })
            .unwrap_or(100)
    }

    /// Extract the explicit `LOCAL_PREF` attribute value, if present.
    #[must_use]
    pub fn local_pref_attr(&self) -> Option<u32> {
        self.attributes.iter().find_map(|a| match a {
            PathAttribute::LocalPref(lp) => Some(*lp),
            _ => None,
        })
    }

    /// Extract the MED attribute value, defaulting to 0.
    #[must_use]
    pub fn med(&self) -> u32 {
        self.attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::Med(m) => Some(*m),
                _ => None,
            })
            .unwrap_or(0)
    }

    /// Extract the explicit MED attribute value, if present.
    #[must_use]
    pub fn med_attr(&self) -> Option<u32> {
        self.attributes.iter().find_map(|a| match a {
            PathAttribute::Med(m) => Some(*m),
            _ => None,
        })
    }

    /// Extract COMMUNITIES (RFC 1997) values, returning empty slice if absent.
    #[must_use]
    pub fn communities(&self) -> &[u32] {
        self.attributes
            .iter()
            .find_map(PathAttribute::communities)
            .unwrap_or(&[])
    }

    /// Extract EXTENDED COMMUNITIES (RFC 4360) values.
    #[must_use]
    pub fn extended_communities(&self) -> &[ExtendedCommunity] {
        self.attributes
            .iter()
            .find_map(PathAttribute::extended_communities)
            .unwrap_or(&[])
    }

    /// Extract LARGE COMMUNITIES (RFC 8092) values.
    #[must_use]
    pub fn large_communities(&self) -> &[LargeCommunity] {
        self.attributes
            .iter()
            .find_map(PathAttribute::large_communities)
            .unwrap_or(&[])
    }

    /// Extract `ORIGINATOR_ID` (RFC 4456) if present.
    #[must_use]
    pub fn originator_id(&self) -> Option<Ipv4Addr> {
        self.attributes.iter().find_map(|a| match a {
            PathAttribute::OriginatorId(id) => Some(*id),
            _ => None,
        })
    }

    /// Extract `CLUSTER_LIST` (RFC 4456), returning empty slice if absent.
    #[must_use]
    pub fn cluster_list(&self) -> &[Ipv4Addr] {
        self.attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::ClusterList(ids) => Some(ids.as_slice()),
                _ => None,
            })
            .unwrap_or(&[])
    }

    /// Whether this route was learned via an eBGP session.
    #[must_use]
    pub fn is_ebgp(&self) -> bool {
        self.origin_type == RouteOrigin::Ebgp
    }

    /// EVPN wire route type (1..=6).
    #[must_use]
    pub fn route_type(&self) -> u8 {
        self.route.route_type()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{IpAddr, Ipv4Addr};
    use std::time::Instant;

    use std::collections::HashMap;

    use rustbgpd_wire::{
        Afi, MplsLabelEntry, PathAttribute, RouteDistinguisher, Safi, VpnAddressFamily, VpnNlri,
        VpnPrefix,
        bgpls::{BgpLsNlri, decode_bgpls_nlri, decode_bgpls_vpn_nlri},
    };

    use super::*;

    /// Per-copy fields shrank: `aspa_context` from a 12-byte context to a
    /// 2-byte id, `received_at` from a 16-byte `Instant` to a 4-byte stamp,
    /// and `peer` from a 17-byte address to an 8-byte handle. Every RIB layer
    /// stores full `Route` bodies, so this is paid per path.
    #[test]
    fn route_layout_is_104_bytes() {
        assert_eq!(size_of::<ReceivedAt>(), 4);
        assert_eq!(size_of::<AspaContextId>(), 2);
        assert_eq!(size_of::<crate::PeerId>(), 8);
        assert_eq!(size_of::<Route>(), 104);
    }

    #[test]
    fn received_at_floors_to_whole_seconds_and_saturates() {
        let stamp = |ms: u64| ReceivedAt::from_offset(Duration::from_millis(ms)).0;
        assert_eq!(stamp(0), 0);
        assert_eq!(stamp(999), 0);
        assert_eq!(stamp(1_000), 1);
        assert_eq!(stamp(1_999), 1);
        let max = Duration::from_secs(u64::from(u32::MAX));
        assert_eq!(ReceivedAt::from_offset(max).0, u32::MAX);
        assert_eq!(
            ReceivedAt::from_offset(max + Duration::from_secs(1)).0,
            u32::MAX
        );

        // Age is measured from the floored stamp: at least the true age,
        // under one second more, and never negative.
        let at = ReceivedAt(5);
        assert_eq!(at.age_at(Duration::from_secs(5)), Duration::ZERO);
        assert_eq!(
            at.age_at(Duration::from_millis(5_999)),
            Duration::from_millis(999)
        );
        assert_eq!(at.age_at(Duration::from_secs(4)), Duration::ZERO);
    }

    #[test]
    fn received_at_preserves_long_ages_across_the_stamp_limit() {
        let limit = u64::from(u32::MAX);
        for seconds in [0, 50 * 86400, 500 * 86400, 5000 * 86400, limit - 1, limit] {
            let received = Duration::from_secs(seconds);
            let stamp = ReceivedAt::from_offset(received);
            let later = received + Duration::from_secs(2);
            assert_eq!(stamp.age_at(later), Duration::from_secs(2));
            assert_eq!(ReceivedAt::from_offset(Duration::ZERO).age_at(later), later);
        }
    }

    #[test]
    fn received_at_tracks_the_monotonic_clock() {
        ReceivedAt::init_epoch();
        let before_epoch = RECEIVE_EPOCH.checked_sub(Duration::from_secs(1));
        if let Some(before_epoch) = before_epoch {
            assert_eq!(ReceivedAt::from_instant(before_epoch).0, 0);
        }

        let at = Instant::now()
            .checked_sub(Duration::from_millis(1_500))
            .map_or(*RECEIVE_EPOCH, |at| at.max(*RECEIVE_EPOCH));
        let stamp = ReceivedAt::from_instant(at);
        let true_age = at.elapsed();
        let age = stamp.elapsed();
        assert!(age >= true_age, "{age:?} < {true_age:?}");
        assert!(age < at.elapsed() + Duration::from_secs(1));
    }

    /// The stamp holds no wall-clock time: the operator/MRT projection uses
    /// the wall clock at read time, so a clock step shows up immediately
    /// instead of an offset fixed at startup.
    #[test]
    fn received_at_wall_projection_follows_the_current_wall_clock() {
        let stamp = ReceivedAt::now();
        let wall = SystemTime::UNIX_EPOCH + Duration::from_secs(1_800_000_123);
        let stepped = wall + Duration::from_secs(3_601);
        let before = stamp.approx_wall_time(wall).unwrap();
        let after = stamp.approx_wall_time(stepped).unwrap();
        let shift = after.duration_since(before).unwrap();
        assert!(shift <= Duration::from_secs(3_601));
        assert!(shift > Duration::from_secs(3_599));
        assert!(before <= wall);
    }

    #[test]
    fn aspa_context_ids_are_stable_and_resolve() {
        let customer = AspaValidationContext {
            neighbor_asn: Some(4_200_000_101),
            local_role: Some(rustbgpd_wire::BgpRole::Customer),
            first_as_check_exempt: false,
        };
        let provider = AspaValidationContext {
            local_role: Some(rustbgpd_wire::BgpRole::Provider),
            ..customer
        };
        let a = AspaContextId::intern(customer);
        let b = AspaContextId::intern(provider);
        assert_ne!(a, b);
        assert_eq!(AspaContextId::intern(customer), a);
        assert_eq!(
            AspaContextId::intern(AspaValidationContext::default()),
            AspaContextId::DEFAULT
        );
        let contexts = AspaContextId::snapshot();
        assert_eq!(contexts.get(a), Some(customer));
        assert_eq!(contexts.get(b), Some(provider));
        assert_eq!(
            contexts.get(AspaContextId::DEFAULT),
            Some(AspaValidationContext::default())
        );
        assert_eq!(contexts.get(AspaContextId::UNRESOLVED), None);
    }

    /// The interface is part of the interned identity: a scoped session's
    /// routes report its interface, the same context on another interface
    /// or unscoped gets a different id, and the ASPA context still resolves.
    #[test]
    fn scoped_context_ids_record_the_source_interface() {
        let context = AspaValidationContext {
            neighbor_asn: Some(4_200_000_201),
            local_role: None,
            first_as_check_exempt: false,
        };
        let unscoped = AspaContextId::intern(context);
        let eth0 = AspaContextId::intern_scoped(context, Some("eth0"));
        let eth1 = AspaContextId::intern_scoped(context, Some("eth1"));
        assert_ne!(unscoped, eth0);
        assert_ne!(eth0, eth1);
        assert_eq!(AspaContextId::intern_scoped(context, Some("eth0")), eth0);
        assert_eq!(unscoped.peer_interface(), None);
        assert_eq!(eth0.peer_interface().as_deref(), Some("eth0"));
        assert_eq!(eth1.peer_interface().as_deref(), Some("eth1"));
        assert_eq!(AspaContextId::DEFAULT.peer_interface(), None);
        assert_eq!(AspaContextId::UNRESOLVED.peer_interface(), None);
        let contexts = AspaContextId::snapshot();
        assert_eq!(contexts.get(eth0), Some(context));
        assert_eq!(contexts.get(eth1), Some(context));
    }

    #[test]
    fn aspa_context_table_reports_overflow_as_unresolved() {
        let mut table = AspaContextTable::new();
        let ctx = |asn: u32| AspaValidationContext {
            neighbor_asn: Some(asn),
            local_role: None,
            first_as_check_exempt: false,
        };
        for asn in 1..u32::from(u16::MAX) {
            assert_eq!(table.intern(ctx(asn), None).0, u16::try_from(asn).unwrap());
        }
        assert_eq!(table.intern(ctx(u32::MAX), None), AspaContextId::UNRESOLVED);
        assert_eq!(
            table.intern(ctx(7), None).0,
            7,
            "existing ids still resolve"
        );
        assert_eq!(table.contexts.len(), usize::from(u16::MAX));
        assert!(table.overflow_reported, "the first refusal is logged once");
    }

    fn bgpls_route(family: BgpLsFamily, nlri: BgpLsNlri) -> BgpLsRibRoute {
        BgpLsRibRoute {
            family,
            nlri,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
            received_at: Instant::now(),
            origin_type: RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            is_stale: false,
            is_llgr_stale: false,
            path_id: 0,
        }
    }

    fn base_bgpls_nlri() -> BgpLsNlri {
        decode_bgpls_nlri(&[0xfd, 0xe8, 0, 3, 0xaa, 0xbb, 0xcc])
            .expect("fixture BGP-LS NLRI decodes")
            .pop()
            .expect("fixture contains one NLRI")
    }

    fn vpn_bgpls_nlri() -> BgpLsNlri {
        decode_bgpls_vpn_nlri(&[
            0xfd, 0xe8, 0, 11, // 8-byte RD + 3-byte opaque payload
            0, 0, 0xfd, 0xe8, 0, 0, 0, 1, 0xaa, 0xbb, 0xcc,
        ])
        .expect("fixture BGP-LS VPN NLRI decodes")
        .pop()
        .expect("fixture contains one NLRI")
    }

    #[test]
    #[should_panic(expected = "BGP-LS family and NLRI Route Distinguisher disagree")]
    fn bgpls_key_rejects_base_family_with_vpn_nlri_in_debug_builds() {
        let _ = bgpls_route(BgpLsFamily::LinkState, vpn_bgpls_nlri()).key();
    }

    #[test]
    #[should_panic(expected = "BGP-LS family and NLRI Route Distinguisher disagree")]
    fn bgpls_key_rejects_vpn_family_without_rd_in_debug_builds() {
        let _ = bgpls_route(BgpLsFamily::LinkStateVpn, base_bgpls_nlri()).key();
    }

    fn vpn_v4_nlri(addr: [u8; 4], len: u8, label: u32) -> VpnNlri {
        VpnNlri {
            labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
            route_distinguisher: RouteDistinguisher::new([0, 0, 0, 0, 0, 0, 0, 1]),
            prefix: VpnPrefix::v4(Ipv4Addr::from(addr), len).unwrap(),
        }
    }

    fn vpn_v6_nlri(addr: [u8; 16], len: u8, label: u32) -> VpnNlri {
        VpnNlri {
            labels: vec![MplsLabelEntry::try_new(label, 0, true).unwrap()],
            route_distinguisher: RouteDistinguisher::new([0, 0, 0, 0, 0, 0, 0, 1]),
            prefix: VpnPrefix::v6(std::net::Ipv6Addr::from(addr), len).unwrap(),
        }
    }

    fn make_vpn_route(nlri: VpnNlri, path_id: u32) -> VpnRibRoute {
        VpnRibRoute {
            nlri,
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
            received_at: Instant::now(),
            origin_type: RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            is_stale: false,
            status: crate::route::PathStatus::default(),
            path_id,
        }
    }

    #[test]
    fn vpn_route_key_round_trips_through_map() {
        let route = make_vpn_route(vpn_v4_nlri([10, 0, 1, 0], 24, 100), 0);
        let key = route.key();

        let mut map: HashMap<VpnRibRouteKey, VpnRibRoute> = HashMap::new();
        map.insert(key.clone(), route.clone());

        let stored = map.get(&key).expect("route retrievable by its own key");
        assert_eq!(stored.nlri, route.nlri);
        assert_eq!(key.nlri_key, route.nlri.key());
        assert_eq!(key.path_id, 0);
    }

    #[test]
    fn vpn_same_rd_prefix_different_path_id_are_distinct_keys() {
        let nlri = vpn_v4_nlri([203, 0, 113, 0], 24, 100);
        let a = make_vpn_route(nlri.clone(), 1);
        let b = make_vpn_route(nlri, 2);

        assert_eq!(
            a.key().nlri_key,
            b.key().nlri_key,
            "same RD + prefix means identical wire NLRI key"
        );
        assert_ne!(
            a.key(),
            b.key(),
            "differing path_id makes the RIB key distinct"
        );

        let mut map: HashMap<VpnRibRouteKey, VpnRibRoute> = HashMap::new();
        map.insert(a.key(), a);
        map.insert(b.key(), b);
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn vpn_label_stack_is_not_part_of_the_key() {
        // Labels are route data, not identity: relabel keeps the same key.
        let a = make_vpn_route(vpn_v4_nlri([198, 51, 100, 0], 24, 100), 0);
        let b = make_vpn_route(vpn_v4_nlri([198, 51, 100, 0], 24, 200), 0);

        assert_eq!(a.key(), b.key());
        assert_ne!(a.nlri, b.nlri);
    }

    #[test]
    fn vpn_family_matches_prefix() {
        let v4 = make_vpn_route(vpn_v4_nlri([10, 0, 0, 0], 8, 100), 0);
        let v6 = make_vpn_route(
            vpn_v6_nlri(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                48,
                100,
            ),
            0,
        );

        assert_eq!(v4.family(), VpnAddressFamily::V4);
        assert_eq!(v6.family(), VpnAddressFamily::V6);
    }

    #[test]
    fn vpn_afi_safi_maps_family_to_wire_pair() {
        let v4 = make_vpn_route(vpn_v4_nlri([10, 0, 0, 0], 8, 100), 0);
        let v6 = make_vpn_route(
            vpn_v6_nlri(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                48,
                100,
            ),
            0,
        );

        assert_eq!(v4.afi_safi(), (Afi::Ipv4, Safi::MplsVpn));
        assert_eq!(v6.afi_safi(), (Afi::Ipv6, Safi::MplsVpn));
    }

    fn make_rtc_route(local_admin: u32, path_id: u32) -> RtcRibRoute {
        // 2-octet-AS RT:65001:<local_admin>, origin AS 65001, full /96.
        let rt = 0x0002_FDE9_0000_0000_u64 | u64::from(local_admin);
        RtcRibRoute {
            nlri: RtcNlri::new(65001, rt, 96).unwrap(),
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 2))),
            attributes: AttrSet::new(vec![PathAttribute::Origin(Origin::Igp)]),
            received_at: Instant::now(),
            origin_type: RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(192, 0, 2, 2),
            is_stale: false,
            is_llgr_stale: false,
            path_id,
        }
    }

    #[test]
    fn rtc_route_key_round_trips_through_map() {
        let route = make_rtc_route(100, 0);
        let key = route.key();

        let mut map: HashMap<RtcRibRouteKey, RtcRibRoute> = HashMap::new();
        map.insert(key.clone(), route.clone());

        let stored = map.get(&key).expect("route retrievable by its own key");
        assert_eq!(stored.nlri, route.nlri);
        assert_eq!(key.nlri, route.nlri);
        assert_eq!(key.path_id, 0);
    }

    #[test]
    fn rtc_same_nlri_different_path_id_are_distinct_keys() {
        let a = make_rtc_route(100, 1);
        let b = make_rtc_route(100, 2);

        assert_eq!(a.key().nlri, b.key().nlri, "same wire NLRI identity");
        assert_ne!(
            a.key(),
            b.key(),
            "differing path_id makes the RIB key distinct"
        );

        let mut map: HashMap<RtcRibRouteKey, RtcRibRoute> = HashMap::new();
        map.insert(a.key(), a);
        map.insert(b.key(), b);
        assert_eq!(map.len(), 2);
    }

    #[test]
    fn rtc_afi_safi_is_constant_ipv4_rt_constrain() {
        assert_eq!(RtcRibRouteKey::afi_safi(), (Afi::Ipv4, Safi::RtConstrain));
        assert_eq!(
            make_rtc_route(100, 0).afi_safi(),
            (Afi::Ipv4, Safi::RtConstrain)
        );
    }

    #[test]
    fn flowspec_same_advertisement_ignores_the_received_path_and_ordinary_restart() {
        let mut route = crate::test_support::make_flowspec_route(Ipv4Addr::new(198, 51, 100, 1));
        let mut with_received = route.clone();
        with_received.received_as_path = Some(Arc::new(Some(rustbgpd_wire::AsPath {
            segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![65001])],
        })));
        assert!(
            with_received.same_advertisement(&route),
            "receive-only provenance is not part of the advertised UPDATE"
        );
        with_received.is_stale = true;
        assert!(with_received.same_advertisement(&route), "ordinary restart");
        with_received.is_llgr_stale = true;
        assert!(!with_received.same_advertisement(&route), "long-lived");
        with_received.is_llgr_stale = false;
        route.attributes = AttrSet::new(vec![PathAttribute::AsPath(rustbgpd_wire::AsPath {
            segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![65002])],
        })]);
        assert!(!with_received.same_advertisement(&route));
    }
}
