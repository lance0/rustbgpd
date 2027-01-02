//! Transport-layer configuration types.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU8;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

use rustbgpd_fsm::PeerConfig;
use rustbgpd_wire::{Afi, Safi};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

/// Authentication secret owned by the transport runtime.
///
/// The wrapper deliberately exposes only borrowed plaintext access. Its inner
/// wrapper allocation is zeroized when that runtime copy is dropped; schema,
/// parser, API, and kernel copies have separate lifetimes.
#[derive(Clone)]
pub struct TransportAuthSecret(Zeroizing<String>);

/// Constant-time equality. Comparison cost depends only on the longer
/// input's length — no early return on the first mismatching byte and no
/// length-based short-circuit — so config-diff paths can't be turned into
/// a byte-by-byte timing oracle if one side is ever attacker-influenced.
impl PartialEq for TransportAuthSecret {
    fn eq(&self, other: &Self) -> bool {
        constant_time_eq(self.0.as_bytes(), other.0.as_bytes())
    }
}

impl Eq for TransportAuthSecret {}

fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    let max_len = a.len().max(b.len());
    let mut diff = a.len() ^ b.len();
    for idx in 0..max_len {
        let lhs = a.get(idx).copied().unwrap_or(0);
        let rhs = b.get(idx).copied().unwrap_or(0);
        diff |= usize::from(lhs ^ rhs);
    }
    diff == 0
}

impl From<String> for TransportAuthSecret {
    fn from(secret: String) -> Self {
        Self(Zeroizing::new(secret))
    }
}

impl From<&str> for TransportAuthSecret {
    fn from(secret: &str) -> Self {
        Self::from(secret.to_owned())
    }
}

impl AsRef<str> for TransportAuthSecret {
    fn as_ref(&self) -> &str {
        self.0.as_str()
    }
}

impl fmt::Debug for TransportAuthSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("<redacted>")
    }
}

impl Zeroize for TransportAuthSecret {
    fn zeroize(&mut self) {
        self.0.zeroize();
    }
}

impl ZeroizeOnDrop for TransportAuthSecret {}

/// Monotonic identity for one immutable TCP-AO desired inventory.
///
/// Generation one is the socket inventory installed at daemon startup. Live
/// ordered rotation publishes later generations only after every
/// configured owner has passed preflight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct TcpAoRotationGeneration(u64);

impl TcpAoRotationGeneration {
    /// Startup inventory generation.
    pub const STARTUP: Self = Self(1);

    /// Construct a checked generation from an operator/runtime value.
    #[must_use]
    pub const fn new(value: u64) -> Option<Self> {
        if value == 0 { None } else { Some(Self(value)) }
    }

    /// Raw generation value used by API projections.
    #[must_use]
    pub const fn as_u64(self) -> u64 {
        self.0
    }

    /// Next desired generation. Saturation is fail-closed: callers can detect
    /// that no distinct successor exists instead of wrapping to startup.
    #[must_use]
    pub const fn next(self) -> Option<Self> {
        match self.0.checked_add(1) {
            Some(value) => Some(Self(value)),
            None => None,
        }
    }
}

/// Operator-visible phase of the ordered TCP-AO rotation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpAoRotationPhase {
    /// Desired and applied inventories are equal; no mutation is pending.
    Idle,
    /// A successor inventory is being installed without selecting or deleting
    /// any MKT.
    AddOnly,
    /// The add-only attempt failed. Old usable MKTs remain installed; the
    /// generation must be retried or the daemon restarted.
    AddOnlyFailed,
    /// An already-installed successor is being selected as local `RNext`.
    /// Linux `Current` remains exclusively peer-driven.
    Selecting,
    /// Selection is applied, but the peer has not yet proved bidirectional
    /// successor use. A later SIGHUP observes the same immutable candidate.
    AwaitingPeer,
    /// Selection, observation, or metadata commit failed. No global rollback
    /// is attempted; kernel MKTs remain installed and the identical
    /// generation is retryable.
    SelectionFailed,
    /// Deprecated, unselected MKTs are being removed from the listener and
    /// every affected connected session.
    Deleting,
    /// Deletion stopped after the listener or a session may have mutated.
    /// The identical generation is retryable unless the detailed error reports
    /// failed exact-prior-inventory restoration; a retry must then re-prove the
    /// exact current inventory before another mutation, or restart if that
    /// inventory remains partial or cannot be proven. Affected connected
    /// streams are discarded rather than reused with an ambiguous inventory.
    DeleteFailed,
}

/// Internal mutation shape for one immutable TCP-AO generation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpAoRotationOperation {
    /// Install additional MKTs without changing selection metadata.
    AddOnly,
    /// Select an already-installed successor, observe peer use, then commit
    /// declaration-only deprecation metadata.
    Selection,
    /// Delete only deprecated, unselected MKTs after successor observation.
    Delete,
}

impl TcpAoRotationPhase {
    /// Stable wire/CLI spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Idle => "idle",
            Self::AddOnly => "add_only",
            Self::AddOnlyFailed => "add_only_failed",
            Self::Selecting => "selecting",
            Self::AwaitingPeer => "awaiting_peer",
            Self::SelectionFailed => "selection_failed",
            Self::Deleting => "deleting",
            Self::DeleteFailed => "delete_failed",
        }
    }
}

/// Secret-free, truthful desired/applied TCP-AO rotation state.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpAoRotationStatus {
    /// Immutable inventory requested by the current/retryable rollout.
    pub desired: TcpAoRotationGeneration,
    /// Inventory completely applied to this owner/session.
    pub applied: TcpAoRotationGeneration,
    /// Current rollout phase.
    pub phase: TcpAoRotationPhase,
    /// Secret-free actionable failure detail.
    pub last_error: Option<String>,
}

/// One configured selector/keyring in an established session's desired
/// accepted-socket inventory. Covering owners remain separate so overlapping
/// dynamic ranges are reconciled as their complete union.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpAoRotationOwner {
    /// Explicit configuration owner kind; host-length dynamic ranges remain
    /// distinct from static exact owners.
    pub owner: crate::listener::TcpAoListenerOwnerKind,
    /// Configured listener selector network.
    pub peer: IpAddr,
    /// Configured listener selector prefix length.
    pub prefix_len: u8,
    /// Complete ordered desired keyring for this owner.
    pub keyring: TcpAoKeyring,
}

/// Immutable per-session projection of a global inventory generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpAoSessionGeneration {
    /// Global immutable inventory identity.
    pub generation: TcpAoRotationGeneration,
    /// Exact selected-owner keyring retained in the session transport config.
    /// Static peers use it for active-open; accepted dynamic peers use their
    /// explicit most-specific direct owner.
    pub active_keyring: Option<TcpAoKeyring>,
    /// Full owned union used by protected accepted sockets.
    pub accepted_owners: Arc<[TcpAoRotationOwner]>,
}

/// Immutable current-to-survivor projection for one deletion generation.
///
/// Both inventories are required because removed key material is deliberately
/// absent from long-lived redacted session metadata. The current inventory is
/// retained only in the bounded command that proves and applies deletion.
#[derive(Debug, Clone)]
pub struct TcpAoSessionDeletion {
    /// Global immutable survivor-inventory identity.
    pub generation: TcpAoRotationGeneration,
    /// Exact applied inventory before deletion.
    pub current: TcpAoSessionGeneration,
    /// Exact strict survivor inventory after deletion.
    pub desired: TcpAoSessionGeneration,
}

/// Immutable per-session projection for successor selection and the later
/// observation-gated metadata deprecation generation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TcpAoSessionSelection {
    /// Global immutable inventory identity.
    pub generation: TcpAoRotationGeneration,
    /// Exact selected-owner keyring retained in the session transport config.
    /// Static peers use it for active-open; accepted dynamic peers use their
    /// explicit most-specific direct owner.
    pub active_keyring: Option<TcpAoKeyring>,
    /// Full covering-owner union required on protected accepted sockets.
    pub accepted_owners: Arc<[TcpAoRotationOwner]>,
    /// Explicit selection owner, resolved as static exact then dynamic LPM.
    pub accepted_selected_owner: Option<crate::listener::TcpAoSelectedOwner>,
}

impl Default for TcpAoRotationStatus {
    fn default() -> Self {
        Self {
            desired: TcpAoRotationGeneration::STARTUP,
            applied: TcpAoRotationGeneration::STARTUP,
            phase: TcpAoRotationPhase::Idle,
            last_error: None,
        }
    }
}

/// Maximum TCP-AO Master Key Tuples that may be installed on and inspected
/// from one listener socket.
///
/// Linux reports the complete inherited MKT inventory for an accepted socket.
/// Bounding the listener inventory to the inspection ceiling keeps the
/// fail-closed accepted-socket reconciliation reachable for every valid
/// configuration.
pub const TCP_AO_MAX_INSPECT_KEYS: usize = 4096;

/// Response to a crossed inbound max-prefix bound (ADR-0108 amendment).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MaxPrefixAction {
    /// Tear the session down with Cease/1 and latch the peer (the historical
    /// behavior, optionally followed by one timed restart).
    #[default]
    Shutdown,
    /// Withhold net-new prefixes beyond the bound while the session stays
    /// Established; nothing already accepted is withdrawn.
    Block,
    /// Warn once per crossing and keep accepting.
    Warning,
}

impl MaxPrefixAction {
    /// Stable configuration and API spelling.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Shutdown => "shutdown",
            Self::Block => "block",
            Self::Warning => "warning",
        }
    }

    /// Parse the configuration spelling; `None` for anything else.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "shutdown" => Some(Self::Shutdown),
            "block" => Some(Self::Block),
            "warning" => Some(Self::Warning),
            _ => None,
        }
    }
}

/// A non-unicast family with its own accepted-route bound,
/// `max_prefixes_<label>`. The order is the enforcement order after the
/// unicast bounds and the index into [`FamilyPrefixLimits`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrefixLimitFamily {
    /// VPN-IPv4 (AFI 1, SAFI 128).
    L3vpnIpv4,
    /// VPN-IPv6 (AFI 2, SAFI 128).
    L3vpnIpv6,
    /// IPv4 labeled unicast (AFI 1, SAFI 4).
    Ipv4LabeledUnicast,
    /// IPv6 labeled unicast (AFI 2, SAFI 4).
    Ipv6LabeledUnicast,
    /// EVPN (AFI 25, SAFI 70).
    L2vpnEvpn,
    /// IPv4 `FlowSpec` (AFI 1, SAFI 133).
    Ipv4Flowspec,
    /// IPv6 `FlowSpec` (AFI 2, SAFI 133).
    Ipv6Flowspec,
    /// RT-Constrain (AFI 1, SAFI 132).
    Rtc,
    /// BGP-LS (AFI 16388, SAFI 71).
    LinkState,
    /// BGP-LS VPN (AFI 16388, SAFI 72).
    LinkStateVpn,
}

impl PrefixLimitFamily {
    /// Every family, in enforcement and index order.
    pub const ALL: [Self; 10] = [
        Self::L3vpnIpv4,
        Self::L3vpnIpv6,
        Self::Ipv4LabeledUnicast,
        Self::Ipv6LabeledUnicast,
        Self::L2vpnEvpn,
        Self::Ipv4Flowspec,
        Self::Ipv6Flowspec,
        Self::Rtc,
        Self::LinkState,
        Self::LinkStateVpn,
    ];

    /// Wire AFI/SAFI, carried in the RFC 4486 Cease/1 data.
    #[must_use]
    pub const fn afi_safi(self) -> (Afi, Safi) {
        match self {
            Self::L3vpnIpv4 => (Afi::Ipv4, Safi::MplsVpn),
            Self::L3vpnIpv6 => (Afi::Ipv6, Safi::MplsVpn),
            Self::Ipv4LabeledUnicast => (Afi::Ipv4, Safi::LabeledUnicast),
            Self::Ipv6LabeledUnicast => (Afi::Ipv6, Safi::LabeledUnicast),
            Self::L2vpnEvpn => (Afi::L2Vpn, Safi::Evpn),
            Self::Ipv4Flowspec => (Afi::Ipv4, Safi::FlowSpec),
            Self::Ipv6Flowspec => (Afi::Ipv6, Safi::FlowSpec),
            Self::Rtc => (Afi::Ipv4, Safi::RtConstrain),
            Self::LinkState => (Afi::BgpLs, Safi::BgpLs),
            Self::LinkStateVpn => (Afi::BgpLs, Safi::BgpLsVpn),
        }
    }

    /// Canonical family label: the config key suffix and the max-prefix
    /// metric `scope` value.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::L3vpnIpv4 => "l3vpn_ipv4_unicast",
            Self::L3vpnIpv6 => "l3vpn_ipv6_unicast",
            Self::Ipv4LabeledUnicast => "ipv4_labeled_unicast",
            Self::Ipv6LabeledUnicast => "ipv6_labeled_unicast",
            Self::L2vpnEvpn => "l2vpn_evpn",
            Self::Ipv4Flowspec => "ipv4_flowspec",
            Self::Ipv6Flowspec => "ipv6_flowspec",
            Self::Rtc => "rtc",
            Self::LinkState => "linkstate",
            Self::LinkStateVpn => "linkstate_vpn",
        }
    }
}

/// Accepted-route bounds for the non-unicast families, indexed by
/// [`PrefixLimitFamily`]; `None` = unlimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct FamilyPrefixLimits(pub [Option<u32>; PrefixLimitFamily::ALL.len()]);

impl FamilyPrefixLimits {
    /// The configured bound for one family.
    #[must_use]
    pub const fn get(&self, family: PrefixLimitFamily) -> Option<u32> {
        self.0[family as usize]
    }

    /// Whether any family has a bound.
    #[must_use]
    pub fn any(&self) -> bool {
        self.0.iter().any(Option::is_some)
    }
}

/// Private AS removal mode for eBGP outbound `AS_PATH` manipulation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RemovePrivateAs {
    /// No removal (default).
    #[default]
    Disabled,
    /// Remove all private ASNs only if the entire path is private.
    Remove,
    /// Unconditionally remove all private ASNs from every segment.
    All,
    /// Replace each private ASN with the local ASN.
    Replace,
}

/// TCP-AO MAC/KDF algorithm names accepted by Linux's TCP-AO UAPI.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpAoAlgorithm {
    HmacSha1,
    HmacSha256,
    CmacAes128,
}

impl TcpAoAlgorithm {
    /// Return the Linux UAPI algorithm name.
    #[must_use]
    pub const fn linux_name(self) -> &'static str {
        match self {
            Self::HmacSha1 => "hmac(sha1)",
            Self::HmacSha256 => "hmac(sha256)",
            Self::CmacAes128 => "cmac(aes128)",
        }
    }

    /// Parse a Linux UAPI algorithm name.
    #[must_use]
    pub fn from_linux_name(name: &str) -> Option<Self> {
        match name {
            "hmac(sha1)" => Some(Self::HmacSha1),
            "hmac(sha256)" => Some(Self::HmacSha256),
            "cmac(aes128)" => Some(Self::CmacAes128),
            _ => None,
        }
    }

    /// Every supported algorithm, so validation surfaces and their tests
    /// enumerate exactly the set `from_linux_name` accepts.
    pub const ALL: [Self; 3] = [Self::HmacSha1, Self::HmacSha256, Self::CmacAes128];
}

/// TCP-AO configuration for one MKT in a peer or listener-selector keyring.
#[derive(Clone, PartialEq, Eq)]
pub struct TcpAoConfig {
    /// TCP-AO Master Key Tuple secret.
    pub key: TransportAuthSecret,
    /// Sender `KeyID` (`sndid` in Linux's TCP-AO UAPI).
    pub send_id: u8,
    /// Receiver `KeyID` (`rcvid` in Linux's TCP-AO UAPI).
    pub recv_id: u8,
    /// TCP-AO MAC/KDF algorithm.
    pub algorithm: TcpAoAlgorithm,
    /// Local metadata that prefers this key for startup transmission.
    pub preferred: bool,
    /// Local metadata that excludes this key from automatic startup selection.
    /// The MKT is still installed and may remain usable when peer-selected.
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

/// Ordered TCP-AO keyring for one peer or listener selector.
#[derive(Clone, PartialEq, Eq)]
pub struct TcpAoKeyring(pub Vec<TcpAoConfig>);

impl TcpAoKeyring {
    /// Preferred key, or the first declared non-deprecated key.
    #[must_use]
    pub fn selected(&self) -> Option<&TcpAoConfig> {
        self.0
            .iter()
            .find(|key| key.preferred)
            .or_else(|| self.0.iter().find(|key| !key.deprecated))
    }

    pub fn iter(&self) -> std::slice::Iter<'_, TcpAoConfig> {
        self.0.iter()
    }

    /// Selected key first, followed by every remaining key in declaration
    /// order. This is the fail-closed active-open installation order.
    #[must_use]
    pub fn startup_order(&self) -> Vec<&TcpAoConfig> {
        let Some(selected) = self.selected() else {
            return Vec::new();
        };
        std::iter::once(selected)
            .chain(self.iter().filter(|key| !std::ptr::eq(*key, selected)))
            .collect()
    }
}

impl<'a> IntoIterator for &'a TcpAoKeyring {
    type Item = &'a TcpAoConfig;
    type IntoIter = std::slice::Iter<'a, TcpAoConfig>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl fmt::Debug for TcpAoKeyring {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_tuple("TcpAoKeyring").field(&self.0).finish()
    }
}

impl From<TcpAoConfig> for TcpAoKeyring {
    fn from(key: TcpAoConfig) -> Self {
        Self(vec![key])
    }
}

/// Committed local forwarding responsibilities, sampled once per outgoing OPEN.
pub trait LocalForwardingState: fmt::Debug + Send + Sync {
    /// Families whose forwarding state this speaker installs in a dataplane.
    fn kernel_families(&self) -> Vec<(Afi, Safi)>;

    /// An OPEN is about to go out that lets the peer keep our routes for
    /// `retention` after a close: the restart time plus the longest
    /// Long-Lived Stale Time in it.
    fn advertise_retention(&self, _retention: Duration) {}
}

/// A configured snapshot or a live committed forwarding-state authority.
#[derive(Clone, Debug)]
pub enum ForwardingStateSource {
    /// Fixed responsibilities for a standalone transport configuration.
    Configured(Vec<(Afi, Safi)>),
    /// Authority shared by existing sessions and future collision candidates.
    Live(Arc<dyn LocalForwardingState>),
}

impl PartialEq for ForwardingStateSource {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Configured(a), Self::Configured(b)) => a == b,
            (Self::Live(a), Self::Live(b)) => Arc::ptr_eq(a, b),
            _ => false,
        }
    }
}

impl Eq for ForwardingStateSource {}

impl ForwardingStateSource {
    pub(crate) fn kernel_families(&self) -> Vec<(Afi, Safi)> {
        match self {
            Self::Configured(families) => families.clone(),
            Self::Live(source) => source.kernel_families(),
        }
    }

    pub(crate) fn advertise_retention(&self, retention: Duration) {
        if let Self::Live(source) = self {
            source.advertise_retention(retention);
        }
    }
}

/// Lifetime counters of one configured or dynamic neighbor (`PeerKey`),
/// shared by every session the peer manager runs for it: the initial
/// session, inbound replacements and promoted collision candidates.
///
/// Sessions add to it where they add to the Prometheus counters, so every
/// operator-facing `NeighborState` counter (`flap_count`, `notifications_*`,
/// `updates_*`, `otc_routes_blocked`, `import_policy_routes_*`, and through
/// the RIB `export_policy_routes_*`) survives a session reset and a
/// replacement session. The peer manager drops the block when the neighbor
/// is deleted.
/// It is runtime state, not configuration: two configs compare equal on it.
#[derive(Clone, Debug, Default)]
pub struct NeighborCounters(Arc<NeighborCounterBlock>);

#[derive(Debug, Default)]
struct NeighborCounterBlock {
    flaps: AtomicU64,
    notifications_received: AtomicU64,
    notifications_sent: AtomicU64,
    updates_received: AtomicU64,
    updates_sent: AtomicU64,
    otc_routes_blocked: AtomicU64,
    import_policy_routes_permitted: AtomicU64,
    import_policy_routes_denied: AtomicU64,
    /// The RIB adds this neighbor's export-policy evaluations here; every
    /// session stages it for the RIB before `PeerUp`.
    export_policy: rustbgpd_rib::ExportPolicyCounters,
}

impl NeighborCounters {
    /// Add `other`'s counts to this block: a reconnect found to be the same
    /// neighbor continues the counters it was given fresh.
    pub fn absorb(&self, other: &Self) {
        if Arc::ptr_eq(&self.0, &other.0) {
            return;
        }
        for (into, from) in [
            (&self.0.flaps, &other.0.flaps),
            (
                &self.0.notifications_received,
                &other.0.notifications_received,
            ),
            (&self.0.notifications_sent, &other.0.notifications_sent),
            (&self.0.updates_received, &other.0.updates_received),
            (&self.0.updates_sent, &other.0.updates_sent),
            (&self.0.otc_routes_blocked, &other.0.otc_routes_blocked),
            (
                &self.0.import_policy_routes_permitted,
                &other.0.import_policy_routes_permitted,
            ),
            (
                &self.0.import_policy_routes_denied,
                &other.0.import_policy_routes_denied,
            ),
        ] {
            into.fetch_add(from.load(Ordering::Relaxed), Ordering::Relaxed);
        }
        self.0.export_policy.add(other.0.export_policy.snapshot());
    }

    /// Transitions out of Established.
    #[must_use]
    pub fn flaps(&self) -> u64 {
        self.0.flaps.load(Ordering::Relaxed)
    }

    /// NOTIFICATION messages received, all codes.
    #[must_use]
    pub fn notifications_received(&self) -> u64 {
        self.0.notifications_received.load(Ordering::Relaxed)
    }

    /// NOTIFICATION messages sent, all codes.
    #[must_use]
    pub fn notifications_sent(&self) -> u64 {
        self.0.notifications_sent.load(Ordering::Relaxed)
    }

    /// Count one transition out of Established.
    pub fn record_flap(&self) {
        self.0.flaps.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one NOTIFICATION received.
    pub fn record_notification_received(&self) {
        self.0
            .notifications_received
            .fetch_add(1, Ordering::Relaxed);
    }

    /// Count one NOTIFICATION sent.
    pub fn record_notification_sent(&self) {
        self.0.notifications_sent.fetch_add(1, Ordering::Relaxed);
    }

    /// UPDATE messages received, End-of-RIB included.
    #[must_use]
    pub fn updates_received(&self) -> u64 {
        self.0.updates_received.load(Ordering::Relaxed)
    }

    /// UPDATE messages sent, End-of-RIB included.
    #[must_use]
    pub fn updates_sent(&self) -> u64 {
        self.0.updates_sent.load(Ordering::Relaxed)
    }

    /// Unicast announcements blocked by RFC 9234 OTC rules.
    #[must_use]
    pub fn otc_routes_blocked(&self) -> u64 {
        self.0.otc_routes_blocked.load(Ordering::Relaxed)
    }

    /// Import policy evaluations that permitted a route.
    #[must_use]
    pub fn import_policy_routes_permitted(&self) -> u64 {
        self.0
            .import_policy_routes_permitted
            .load(Ordering::Relaxed)
    }

    /// Import policy evaluations that denied a route.
    #[must_use]
    pub fn import_policy_routes_denied(&self) -> u64 {
        self.0.import_policy_routes_denied.load(Ordering::Relaxed)
    }

    /// Count one UPDATE received.
    pub fn record_update_received(&self) {
        self.0.updates_received.fetch_add(1, Ordering::Relaxed);
    }

    /// Count one UPDATE sent.
    pub fn record_update_sent(&self) {
        self.0.updates_sent.fetch_add(1, Ordering::Relaxed);
    }

    /// Count `count` announcements blocked by OTC rules.
    pub fn record_otc_routes_blocked(&self, count: u64) {
        self.0
            .otc_routes_blocked
            .fetch_add(count, Ordering::Relaxed);
    }

    /// Count one UPDATE's import policy evaluations.
    pub fn record_import_policy_routes(&self, permitted: u64, denied: u64) {
        self.0
            .import_policy_routes_permitted
            .fetch_add(permitted, Ordering::Relaxed);
        self.0
            .import_policy_routes_denied
            .fetch_add(denied, Ordering::Relaxed);
    }

    /// The export-policy totals the RIB counts into for this neighbor.
    #[must_use]
    pub fn export_policy(&self) -> &rustbgpd_rib::ExportPolicyCounters {
        &self.0.export_policy
    }

    /// Whether both handles share one block.
    #[must_use]
    pub fn same_block(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }
}

impl PartialEq for NeighborCounters {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for NeighborCounters {}

/// A session's neighbor identity in the RIB, shared by every session of the
/// neighbor (a collision's two candidates and each replacement).
///
/// The peer manager assigns a configured neighbor its allocated handle
/// before any session starts. A dynamic neighbor's slot starts empty and its
/// session allocates the handle the first time it talks to the RIB, which is
/// only after its OPEN validates; a slot that resumes a retained handle
/// takes that handle at the same point instead, when the OPEN comes from the
/// same AS. A standalone session (tests,
/// benches) that nobody assigned uses the pinned handle of its address.
/// It is runtime state, not configuration: two configs compare equal on it.
#[derive(Clone, Debug, Default)]
pub struct RibPeerSlot {
    cell: Arc<std::sync::OnceLock<rustbgpd_rib::PeerId>>,
    allocate: bool,
    resume: Option<(rustbgpd_rib::PeerId, u32)>,
    /// The RIB may hold stale routes under the handle to resume, until a
    /// session of this slot establishes.
    stale_routes: Arc<std::sync::atomic::AtomicBool>,
}

impl RibPeerSlot {
    /// A slot holding the peer manager's handle for the neighbor.
    #[must_use]
    pub fn assigned(peer: rustbgpd_rib::PeerId) -> Self {
        Self {
            cell: Arc::new(std::sync::OnceLock::from(peer)),
            ..Self::default()
        }
    }

    /// An empty slot whose session allocates a new handle on first use.
    #[must_use]
    pub fn allocate_after_open() -> Self {
        Self {
            allocate: true,
            ..Self::default()
        }
    }

    /// An empty slot whose session takes `peer`, a retained dynamic
    /// neighbor's handle, on first use when its OPEN comes from `peer_asn`;
    /// an OPEN from another AS is another speaker and gets a new handle.
    /// Until its OPEN validates the session names no RIB peer, as with
    /// [`Self::allocate_after_open`]. `stale_routes`: the RIB may hold routes
    /// under that handle for graceful restart, so the session withdraws each
    /// one whose new version it refuses.
    #[must_use]
    pub fn resume_after_open(
        peer: rustbgpd_rib::PeerId,
        peer_asn: u32,
        stale_routes: bool,
    ) -> Self {
        Self {
            allocate: true,
            resume: Some((peer, peer_asn)),
            stale_routes: Arc::new(stale_routes.into()),
            ..Self::default()
        }
    }

    /// Whether the RIB may hold stale routes for the session that establishes
    /// now as `peer`: it resumed the retained handle. Answers `true` once,
    /// since what a later session of this slot finds is what this one left.
    pub(crate) fn take_stale_routes(&self, peer: rustbgpd_rib::PeerId) -> bool {
        self.stale_routes
            .swap(false, std::sync::atomic::Ordering::Relaxed)
            && self.resume.is_some_and(|(retained, _)| retained == peer)
    }

    /// Whether `other` is a clone of this slot.
    #[doc(hidden)]
    #[must_use]
    pub fn is_same(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.cell, &other.cell)
    }

    /// The handle, once assigned or allocated.
    #[must_use]
    pub fn get(&self) -> Option<rustbgpd_rib::PeerId> {
        self.cell.get().copied()
    }

    /// The handle a reader outside the session uses for a neighbor at
    /// `addr`, without allocating: the assigned or allocated handle,
    /// [`PeerId::UNASSIGNED`](rustbgpd_rib::PeerId::UNASSIGNED) while a
    /// dynamic neighbor has none, and the address's pinned handle for an
    /// unassigned standalone slot, as its session would use.
    #[must_use]
    pub fn current(&self, addr: std::net::IpAddr) -> rustbgpd_rib::PeerId {
        match self.get() {
            Some(peer) => peer,
            None if self.allocate => rustbgpd_rib::PeerId::UNASSIGNED,
            None => rustbgpd_rib::PeerId::from_addr(addr),
        }
    }

    /// The handle, allocating (or, for an unassigned standalone slot,
    /// pinning, or for a resuming slot whose AS is `peer_asn`, taking its
    /// retained handle) it for `endpoint` on first use. The session calls
    /// this once its OPEN from `peer_asn` validates.
    #[doc(hidden)]
    pub fn resolve(
        &self,
        endpoint: impl FnOnce() -> rustbgpd_rib::PeerEndpoint,
        peer_asn: u32,
    ) -> rustbgpd_rib::PeerId {
        *self.cell.get_or_init(|| {
            let endpoint = endpoint();
            if let Some((peer, _)) = self.resume.filter(|&(_, asn)| asn == peer_asn) {
                peer
            } else if self.allocate {
                rustbgpd_rib::PeerId::allocate(endpoint)
            } else {
                rustbgpd_rib::PeerId::from_addr(endpoint.addr)
            }
        })
    }
}

impl PartialEq for RibPeerSlot {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for RibPeerSlot {}

/// Diagnostic retention for one BGP establishment. Both stores change together.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DiagnosticSettings {
    /// Record import decisions.
    pub explain_enabled: bool,
    /// Maximum import decisions per session.
    pub explain_cache_size: usize,
    /// Retain rejected routes.
    pub reject_retention_enabled: bool,
    /// Maximum rejected routes per session.
    pub reject_retention_capacity: usize,
}

/// A subscription starts with the transport's construction settings. A later
/// publication supersedes them at Established, including on a cloned transport
/// used for an inbound replacement. Standalone transports have no publisher.
#[derive(Clone, Debug, Default)]
pub struct DiagnosticUpdates(Option<tokio::sync::watch::Receiver<DiagnosticSettings>>);

impl DiagnosticUpdates {
    /// Follow committed reloads without waking the session on every change.
    #[must_use]
    pub fn subscribe(settings: &tokio::sync::watch::Sender<DiagnosticSettings>) -> Self {
        Self(Some(settings.subscribe()))
    }

    pub(crate) fn take_changed(&mut self) -> Option<DiagnosticSettings> {
        let latest = self.0.as_mut()?.borrow_and_update();
        latest.has_changed().then_some(*latest)
    }
}

// The subscription is runtime state, not a change to the peer configuration.
impl PartialEq for DiagnosticUpdates {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for DiagnosticUpdates {}

/// Optional session settings of one neighbor. `None` is the default behavior,
/// also where the operator writes the default value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SessionOptions {
    /// How often each of our AS numbers may appear in a received `AS_PATH`.
    /// Default: not at all.
    pub allow_own_as: Option<u8>,
    /// Put our AS in place of the neighbor's in the `AS_PATH` of exported
    /// routes. eBGP only, and not for a route-server client.
    pub as_override: Option<bool>,
    /// TCP port to dial, when it is not 179. `remote_addr` holds it too.
    pub remote_port: Option<u16>,
    /// Wait for the neighbor's connection and never dial it. The session's
    /// `PeerConfig::passive` holds it too.
    pub passive: Option<bool>,
    /// Seconds before another dial, when it is not 5. The session's
    /// `PeerConfig::connect_retry_secs` holds it too.
    pub connect_retry_time: Option<u16>,
}

/// Transport-layer configuration for a single BGP peer.
#[derive(Clone, Debug, PartialEq, Eq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "flat per-peer transport config; each bool is an independent BGP feature toggle, not a state enum"
)]
pub struct TransportConfig {
    /// FSM-level peer configuration (ASN, hold time, router ID, etc.).
    pub peer: PeerConfig,
    /// TCP address of the remote peer (typically port 179).
    pub remote_addr: SocketAddr,
    /// Exact local source for active opens. `None` leaves source selection to
    /// the kernel for legacy wildcard-listener deployments.
    pub local_address: Option<IpAddr>,
    /// Optional settings that most neighbors leave at their defaults.
    pub session_options: SessionOptions,
    /// Configured interface for IPv6 link-local / unnumbered peers.
    pub peer_interface: Option<String>,
    /// VRF the neighbor belongs to, `None` for the global table.
    pub vrf: Option<Arc<str>>,
    /// Linux VRF device that active opens are bound to. Set exactly when
    /// `vrf` is: the connection is then routed in that VRF's table.
    pub vrf_device: Option<Arc<str>>,
    /// An interface-only neighbor's learned endpoint (ADR-0142): the
    /// `peer` metric and log label names `peer_interface`, not the address.
    pub interface_only: bool,
    /// Canonical range selected at accept; retained across matcher changes.
    pub accepted_dynamic_range: Option<rustbgpd_rib::update::AcceptedDynamicRange>,
    /// Captured owner and pre-owned recovery target; absent for legacy embedders.
    pub dampening_admission: Option<rustbgpd_rib::dampening::DampeningAdmission>,
    /// Resolved interface index for scoped IPv6 link-local peers.
    pub peer_scope_id: Option<u32>,
    /// Timeout for outbound TCP connect attempts.
    pub connect_timeout: Duration,
    /// Maximum number of prefixes accepted from this peer before Cease/1.
    pub max_prefixes: Option<u32>,
    /// Maximum unique IPv4-unicast prefixes accepted before Cease/1.
    /// Enforced independently of `max_prefixes` (ADR-0108).
    pub max_prefixes_ipv4: Option<u32>,
    /// Maximum unique IPv6-unicast prefixes accepted before Cease/1.
    /// Enforced independently of `max_prefixes` (ADR-0108).
    pub max_prefixes_ipv6: Option<u32>,
    /// Maximum unique IPv4-unicast prefixes the peer may announce, counted
    /// before import policy (accepted and rejected alike), before Cease/1.
    /// Enforced independently of the accepted-route bounds (ADR-0108
    /// amendment). Rejected identities are tracked only while this is set.
    pub max_prefixes_received_ipv4: Option<u32>,
    /// IPv6-unicast sibling of `max_prefixes_received_ipv4`.
    pub max_prefixes_received_ipv6: Option<u32>,
    /// Unique accepted routes per non-unicast family before the configured
    /// action (`max_prefixes_<family>`), enforced independently of every
    /// other bound.
    pub max_prefixes_family: FamilyPrefixLimits,
    /// What a crossed inbound max-prefix bound does (ADR-0108 amendment).
    pub max_prefix_action: MaxPrefixAction,
    /// Optional warning threshold as a percentage of each finite bound
    /// (1..=100). Crossing it emits one warning per crossing without any
    /// teardown; `None` warns only at the bound under `MaxPrefixAction::Warning`.
    pub max_prefix_warning_percent: Option<u8>,
    /// Optional peer-group name used for policy matching and operator visibility.
    pub peer_group: Option<String>,
    /// TCP MD5 authentication password (RFC 2385).
    pub md5_password: Option<TransportAuthSecret>,
    /// TCP-AO authentication key (RFC 5925).
    pub tcp_ao: Option<TcpAoKeyring>,
    /// TCP maximum segment size clamp (`TCP_MAXSEG`) installed on the
    /// active-open socket before connect.
    pub tcp_mss: Option<u16>,
    /// Maximum GTSM peer distance in IP hops. `None` disables GTSM;
    /// `Some(1)` requires an inbound TTL/Hop Limit of exactly 255.
    pub ttl_security_hops: Option<NonZeroU8>,
    /// Explicit IPv6 next-hop for eBGP advertisements. Used when the TCP
    /// session is IPv4 but IPv6 routes need a valid next-hop in
    /// `MP_REACH_NLRI`. If `None`, the local IPv6 socket address is used
    /// (if available); otherwise IPv6 routes are suppressed.
    pub local_ipv6_nexthop: Option<Ipv6Addr>,
    /// Time to retain stale routes after peer restart (seconds). RFC 4724.
    pub gr_stale_routes_time: u64,
    /// Local upper bound on the peer-advertised RFC 4724 Restart Time used
    /// for initial disconnected stale-route retention.
    pub gr_peer_restart_time_max: u16,
    /// Planned-restart End-of-RIB grace window (seconds, 0 = off). Read by
    /// the daemon when a marker-backed restart starts; the session itself
    /// does not use it.
    pub gr_eor_grace_time: u16,
    /// Long-lived stale routes time (RFC 9494, seconds). 0 = disabled.
    pub llgr_stale_time: u32,
    /// Local restarting-speaker GR window. When set, outbound OPEN messages
    /// advertise `restart_state = true` until this deadline.
    pub gr_restart_until: Option<Instant>,
    /// Local forwarding responsibility for GR/LLGR F bits. `None` preserves
    /// the conservative FSM default (F=0); a configured authority sets F=1
    /// only for families without a local dataplane role, independently of R.
    pub local_forwarding_state: Option<ForwardingStateSource>,
    /// Whether this neighbor is a route reflector client (RFC 4456).
    pub route_reflector_client: bool,
    /// No other neighbor was possible when this session task was created. Its
    /// export stays private for the life of the task, reconnects included,
    /// even after another neighbor joins.
    pub sole_neighbor: bool,
    /// Optimal Route Reflection vantage point (RFC 9107): an IP address
    /// identifying this client's IGP location as a BGP-LS topology node.
    /// Only meaningful when `route_reflector_client` is set.
    pub orr_vantage: Option<IpAddr>,
    /// Whether this eBGP neighbor is a transparent route-server client.
    pub route_server_client: bool,
    /// Explicitly permit non-transitive Extended Communities across a plain
    /// eBGP boundary. iBGP and transparent route-server-client sessions
    /// preserve them regardless of this setting. Default: `false`.
    pub send_non_transitive_extended_communities: bool,
    /// RFC 7947 §2.3.2 per-client best-path for a route-server client.
    /// The RIB stages the highest-ranked path permitted by export policy
    /// and the local role’s OTC egress rule. Requires `route_server_client`.
    /// Families with negotiated Add-Path send use Add-Path.
    pub per_client_best: bool,
    /// ADR-0107 strict-peer `NEXT_HOP` ownership enforcement for a
    /// route-server client (RFC 7948 §4.8). When `true`, an inbound
    /// unicast announcement is accepted only when its decoded wire next
    /// hop is the advertising session's own address; a link-local
    /// companion of a global next hop is dropped. Non-conforming
    /// announcements are rejected before import policy runs (fail-closed,
    /// treat-as-withdraw for accepted replacements). Requires
    /// `route_server_client`. Operator knob:
    /// `next_hop_ownership = "strict_peer"`.
    pub next_hop_ownership_strict_peer: bool,
    /// RFC 1997 `NO_EXPORT`/`NO_EXPORT_SUBCONFED` egress enforcement:
    /// when `true` and this peer is eBGP, the RIB suppresses source
    /// routes carrying either community at export staging. Resolved in
    /// config with default `!route_server_client` (plain eBGP/iBGP
    /// peers honor RFC 1997; route-server clients are transparent).
    /// `false` toward a route-server client also relays a `NO_ADVERTISE`
    /// that another client sent.
    pub interpret_rfc1997: bool,
    /// Accept RFC 8097 origin-validation-state extended communities
    /// (`0x43/0x00`) from an external BGP peer. Default: `false`; ordinary
    /// eBGP sessions drop every such value before import policy.
    /// Route-server clients always preserve them (RFC 7947 §2.2.4).
    pub accept_origin_validation_state: bool,
    /// RFC 7947 §2.3.2 route-server control communities: when `true`,
    /// the RIB interprets member-set control communities
    /// (`0:PEER`/`RS:PEER`/`0:RS` and the RFC 8195 large forms
    /// `RS:{0,1,101,102,103}:PEER`) at export staging toward this peer
    /// — per-target announce suppression, prepend, and outbound scrub.
    /// Resolved in config with default `false` (opt-in). Enabled
    /// sessions are disqualified from update-group sharing — at large
    /// fanout that is per-peer Adj-RIB-Out + encode for the session.
    pub rs_control_communities: bool,
    /// Private AS removal mode for eBGP outbound `AS_PATH`.
    pub remove_private_as: RemovePrivateAs,
    /// Canonical inbound attribute type codes discarded after safety checks.
    pub discard_path_attributes: std::sync::Arc<[u8]>,
    /// Maximum number of AS numbers accepted in a received `AS_PATH`;
    /// prepends and individual `AS_SET` members each count. An over-ceiling
    /// path carrying reachable NLRI is RFC 7606 treat-as-withdraw; without
    /// reachable NLRI, RFC 7606 section 5.2 requires a session reset. `0`
    /// disables the ceiling.
    pub max_as_path_length: u16,
    /// Local cluster ID for route reflection. `Some` means this speaker is a
    /// route reflector; used for `CLUSTER_LIST` prepend and loop detection.
    pub cluster_id: Option<Ipv4Addr>,
    /// Committed changes to the construction settings below.
    pub diagnostic_updates: DiagnosticUpdates,
    /// Whether the per-session import-decision cache is populated
    /// (ADR-0073). **Defaults to `false`** — import explainability is
    /// opt-in, because its retention cost multiplies by session count.
    /// When `false`, the inbound UPDATE path skips building and storing
    /// any decision snapshot and the session allocates no cache.
    /// Operator knob: `[policy.explain] enabled`.
    pub explain_enabled: bool,
    /// Import-decision cache capacity **per session** (ADR-0073). Bounds
    /// the number of `(AFI, SAFI, prefix, path_id)` import decisions
    /// retained for `PolicyService.ExplainImportPolicy`. Only allocated
    /// when `explain_enabled`. Operator knob:
    /// `[policy.explain] cache_size`.
    pub explain_cache_size: usize,
    /// Whether rejected inbound routes are retained with their reject
    /// reason for the looking-glass filtered-route surface (LAN-472).
    /// Operator knob: `[policy.reject_retention] enabled`.
    pub reject_retention_enabled: bool,
    /// Per-session rejected-route retention capacity (LAN-472). Bounds
    /// the number of `(AFI, SAFI, prefix, path_id)` rejections retained
    /// for `PolicyService.ListRejectedRoutes`. Operator knob:
    /// `[policy.reject_retention] capacity`.
    pub reject_retention_capacity: usize,
    /// RFC 9324 local re-evaluation (`[rpki] local_revalidation`): retain
    /// the pre-policy unicast input of validation-dependent import decisions
    /// so a VRP or ASPA change is re-evaluated without Route Refresh.
    pub local_revalidation: bool,
    /// Retain every IPv4/IPv6 unicast route given to import policy, accepted
    /// or rejected, for this session. Each family keeps at most its
    /// received-prefix limit, or 2,097,152 routes without one. With Add-Path
    /// receive that limit is multiplied by the per-prefix path limit, and an
    /// unlimited path count allows at least 2,097,152 routes. A kept route
    /// costs about 210 bytes besides its attributes, so an unlimited family
    /// can reach about 420 MiB per session; set a received-prefix limit.
    /// Operator knob: `[[neighbors]] retain_pre_policy`.
    pub retain_pre_policy: bool,
    /// Emit RFC 8671 post-policy Adj-RIB-Out BMP route monitoring for
    /// every outbound UPDATE. Set when at least one BMP collector
    /// monitors `rib_out_post`; kept off otherwise so the lossy BMP
    /// event channel is not doubled for collectors that never see the
    /// rib-out stream.
    pub bmp_rib_out: bool,
    /// Mirror inbound raw UPDATEs for pre-policy BMP. Set from the
    /// configured collectors so a collector monitoring only post-policy
    /// Adj-RIB-In does not cause raw UPDATE mirroring.
    pub bmp_rib_in_pre: bool,
    /// Send the per-peer post-policy table-dump context (AS4 and
    /// Add-Path receive framing) and enable the RIB post-policy BMP feed.
    pub bmp_rib_in_post: bool,
    /// Slow-peer detection backlog threshold, as a percentage of the
    /// writer's outbound bulk-buffer capacity (1–100). The peer is a
    /// slow-peer candidate while its buffered outbound frames stay at
    /// or above this fraction. Operator knob: `slow_peer_threshold_pct`.
    pub slow_peer_threshold_pct: u8,
    /// How long (seconds) the backlog must stay above the threshold
    /// before the peer is flagged slow. `0` disables detection.
    /// Operator knob: `slow_peer_duration`.
    pub slow_peer_duration: u32,
    /// Move a flagged-slow peer onto the per-peer (ungrouped) update
    /// path so it stops holding back its update-group's shared encode;
    /// it regroups when the flag clears. Operator knob:
    /// `slow_peer_isolation`. Default off — detection alone is purely
    /// observational.
    pub slow_peer_isolation: bool,
    /// Fast external failover: the peer manager forwards confirmed
    /// interface-down events to this session (which still checks that the
    /// interface carries its connection). Read by the manager at event time,
    /// so a change applies without a session reset. Operator knob:
    /// `fast_external_failover`. Default on.
    pub fast_external_failover: bool,
    /// Read handle on the daemon's link-state snapshot (fast external
    /// failover). Runtime state: two configs compare equal on it.
    pub link_state: crate::link::LinkStateFeed,
    /// The neighbor's lifetime counter block. [`TransportConfig::new`]
    /// starts a standalone one; the peer manager installs the block it owns
    /// for the neighbor before spawning any session.
    pub neighbor_counters: NeighborCounters,
    /// The neighbor's RIB identity. [`TransportConfig::new`] leaves it
    /// unassigned; the peer manager installs the neighbor's slot before
    /// spawning any session.
    pub rib_peer: RibPeerSlot,
    /// Initial predecessor for this session's RIB registration publication.
    /// Its `PeerUp` names that session so the RIB retires it at once. Before
    /// starting a replacement or activating a promoted candidate, the peer
    /// manager can inherit the joined actor's final registration through
    /// [`crate::PeerHandle::inherit_rib_registration`]. `None` for a first session.
    pub supersedes_session: Option<u64>,
    /// The neighbor connects so often that the peer manager stopped reporting
    /// its connections: this accepted connection's own lines are debug until
    /// it reaches Established. Set for one session, never on the neighbor's
    /// retained configuration.
    pub quiet_connection: bool,
}

/// Default slow-peer backlog threshold: half the writer's outbound
/// bulk-buffer capacity.
pub const DEFAULT_SLOW_PEER_THRESHOLD_PCT: u8 = 50;

/// Default slow-peer persistence duration (seconds) before the flag is
/// raised.
pub const DEFAULT_SLOW_PEER_DURATION_SECS: u32 = 30;
/// Default ceiling on the number of AS numbers accepted in a received
/// `AS_PATH`.
pub const DEFAULT_MAX_AS_PATH_LENGTH: u16 = 750;

impl TransportConfig {
    /// The interface name of a scoped IPv6 link-local peer.
    #[must_use]
    pub fn link_local_interface(&self) -> Option<&str> {
        match self.remote_addr {
            SocketAddr::V6(addr) if addr.ip().is_unicast_link_local() => {
                self.peer_interface.as_deref()
            }
            _ => None,
        }
    }

    /// Advice for an iBGP neighbor that refuses or drops a connection from
    /// `source`, an address the system picked because none is configured. A
    /// router that peers with this daemon's loopback answers nothing else.
    pub(crate) fn source_hint(&self, source: IpAddr) -> Option<String> {
        (self.local_address.is_none()
            && self.link_local_interface().is_none()
            && !self.peer.remote_asn_external
            && self.peer.remote_asn == self.peer.local_asn)
            .then(|| {
                format!(
                    "; connected from {source} because local_address is not set: if the \
                     neighbor expects another address, such as a loopback, set local_address"
                )
            })
    }

    /// Point a scoped link-local peer at interface index `ifindex`: the
    /// active-open destination and the scope used for inbound matching and
    /// next-hop provenance. No effect for any other peer.
    pub fn set_link_local_scope(&mut self, ifindex: u32) {
        if self.link_local_interface().is_none() {
            return;
        }
        if let SocketAddr::V6(addr) = &mut self.remote_addr {
            addr.set_scope_id(ifindex);
        }
        self.peer_scope_id = Some(ifindex);
        self.link_state.capture_bfd_permit();
    }

    /// Re-resolve the interface by name. A static peer follows a new index;
    /// a learned address belongs only to the port where it was discovered.
    /// Returns whether the index changed.
    ///
    /// # Errors
    /// Returns the name when unresolved, no longer on the learned index,
    /// or not yet permitted by strict BFD.
    pub fn refresh_link_local_scope(&mut self) -> Result<bool, String> {
        let Some(name) = self.link_local_interface() else {
            return Ok(false);
        };
        let Some(ifindex) = self
            .link_state
            .resolve_interface(name)
            .filter(|&index| !self.interface_only || self.peer_scope_id == Some(index))
            .filter(|&index| self.link_state.bfd_permits_scope(index))
        else {
            return Err(name.to_owned());
        };
        let changed = self.peer_scope_id != Some(ifindex);
        self.set_link_local_scope(ifindex);
        Ok(changed)
    }

    /// The neighbor's canonical `peer` metric and log label: its address,
    /// scoped to its interface for a link-local neighbor, or
    /// `interface:<name>` for an interface-only one, which stays the same
    /// when its peer's address changes.
    #[must_use]
    pub fn peer_label(&self) -> String {
        match (&self.peer_interface, self.interface_only) {
            (Some(interface), true) => rustbgpd_telemetry::interface_peer_label(interface),
            (interface, _) => rustbgpd_telemetry::scoped_peer_label(
                self.remote_addr.ip(),
                interface.as_deref(),
                self.vrf.as_deref(),
            ),
        }
    }

    /// Default TCP connect timeout (30 seconds).
    const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(30);

    /// Create a new transport config with default connect timeout.
    #[must_use]
    pub fn new(peer: PeerConfig, remote_addr: SocketAddr) -> Self {
        Self {
            peer,
            remote_addr,
            local_address: None,
            session_options: SessionOptions::default(),
            peer_interface: None,
            vrf: None,
            vrf_device: None,
            interface_only: false,
            accepted_dynamic_range: None,
            dampening_admission: None,
            peer_scope_id: None,
            connect_timeout: Self::DEFAULT_CONNECT_TIMEOUT,
            max_prefixes: None,
            max_prefixes_ipv4: None,
            max_prefixes_ipv6: None,
            max_prefixes_received_ipv4: None,
            max_prefixes_received_ipv6: None,
            max_prefixes_family: FamilyPrefixLimits::default(),
            max_prefix_action: MaxPrefixAction::Shutdown,
            max_prefix_warning_percent: None,
            peer_group: None,
            md5_password: None,
            tcp_mss: None,
            tcp_ao: None,
            ttl_security_hops: None,
            local_ipv6_nexthop: None,
            gr_stale_routes_time: 360,
            gr_peer_restart_time_max: 4095,
            gr_eor_grace_time: 0,
            llgr_stale_time: 0,
            gr_restart_until: None,
            local_forwarding_state: None,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            route_server_client: false,
            send_non_transitive_extended_communities: false,
            per_client_best: false,
            next_hop_ownership_strict_peer: false,
            interpret_rfc1997: true,
            accept_origin_validation_state: false,
            rs_control_communities: false,
            remove_private_as: RemovePrivateAs::Disabled,
            discard_path_attributes: std::sync::Arc::from([]),
            max_as_path_length: DEFAULT_MAX_AS_PATH_LENGTH,
            cluster_id: None,
            diagnostic_updates: DiagnosticUpdates::default(),
            explain_enabled: false,
            explain_cache_size: crate::session::import_decision_cache::DEFAULT_EXPLAIN_CACHE_SIZE,
            reject_retention_enabled: true,
            reject_retention_capacity:
                crate::session::rejected_routes::DEFAULT_REJECT_RETENTION_CAPACITY,
            local_revalidation: false,
            retain_pre_policy: false,
            bmp_rib_out: false,
            bmp_rib_in_pre: true,
            bmp_rib_in_post: false,
            slow_peer_threshold_pct: DEFAULT_SLOW_PEER_THRESHOLD_PCT,
            slow_peer_duration: DEFAULT_SLOW_PEER_DURATION_SECS,
            slow_peer_isolation: false,
            fast_external_failover: true,
            link_state: crate::link::LinkStateFeed::default(),
            neighbor_counters: NeighborCounters::default(),
            rib_peer: RibPeerSlot::default(),
            supersedes_session: None,
            quiet_connection: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The stale routes belong to the retained handle: a session from another
    /// AS has a new one, and a session after the first has its own past.
    #[test]
    fn a_resumed_slot_reports_stale_routes_once_and_only_to_the_same_as() {
        let endpoint = || rustbgpd_rib::PeerEndpoint::new("192.0.2.1".parse().unwrap(), None, None);
        let retained = rustbgpd_rib::PeerId::allocate(endpoint());
        for (asn, stale_routes, expected) in [
            (65002, true, true),
            (65002, false, false),
            (65099, true, false),
        ] {
            let slot = RibPeerSlot::resume_after_open(retained, 65002, stale_routes);
            let peer = slot.resolve(endpoint, asn);
            assert_eq!(slot.clone().take_stale_routes(peer), expected);
            assert!(!slot.take_stale_routes(peer), "only the first session");
        }
    }

    #[test]
    fn transport_auth_secret_clones_independently_redacts_and_zeroizes() {
        fn assert_zeroize_on_drop<T: ZeroizeOnDrop>() {}

        assert_zeroize_on_drop::<TransportAuthSecret>();
        let mut secret = TransportAuthSecret::from("transport-secret-sentinel");
        let retained_clone = secret.clone();

        assert_eq!(format!("{secret:?}"), "<redacted>");
        assert!(!format!("{secret:?}").contains("transport-secret-sentinel"));
        secret.zeroize();
        assert_eq!(secret.as_ref().len(), 0);
        assert_eq!(retained_clone.as_ref(), "transport-secret-sentinel");
    }

    #[test]
    fn transport_auth_secret_eq_matches_value_semantics() {
        let a = TransportAuthSecret::from("secret");
        assert_eq!(a, TransportAuthSecret::from("secret"));
        assert_ne!(a, TransportAuthSecret::from("secreT"));
        // Length differences (prefix and empty) must also compare unequal.
        assert_ne!(a, TransportAuthSecret::from("secret-longer"));
        assert_ne!(a, TransportAuthSecret::from(""));
        assert_eq!(TransportAuthSecret::from(""), TransportAuthSecret::from(""));
    }

    /// ADR-0073: import explain is opt-in, and `TransportConfig::new`
    /// is the construction path embedders use directly — it never sees
    /// the daemon's `[policy.explain]` resolution, so its own default
    /// has to carry the decision. Pinned separately from the config
    /// schema default for exactly that reason: one flipping back
    /// without the other silently diverges embedders from the daemon.
    #[test]
    fn transport_config_new_leaves_import_explain_disabled() {
        let peer = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
        let config = TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());

        assert!(
            !config.explain_enabled,
            "TransportConfig::new must default import explain off"
        );
    }

    #[test]
    fn transport_config_debug_redacts_md5_password() {
        let peer = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
        let mut config = TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());
        config.md5_password = Some("md5-secret-sentinel".into());

        let rendered = format!("{config:?}");

        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("md5-secret-sentinel"));
    }

    #[test]
    fn tcp_ao_rotation_generation_is_nonzero_monotonic_and_checked() {
        assert!(TcpAoRotationGeneration::new(0).is_none());
        assert_eq!(TcpAoRotationGeneration::STARTUP.as_u64(), 1);
        assert_eq!(TcpAoRotationGeneration::STARTUP.next().unwrap().as_u64(), 2);
        assert!(
            TcpAoRotationGeneration::new(u64::MAX)
                .unwrap()
                .next()
                .is_none()
        );
    }

    #[test]
    fn tcp_ao_config_debug_redacts_key() {
        let config = TcpAoConfig {
            key: "secret".into(),
            send_id: 1,
            recv_id: 1,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred: false,
            deprecated: false,
        };

        let rendered = format!("{config:?}");

        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("secret"));
    }

    #[test]
    fn interface_scope_applies_only_to_a_link_local_peer() {
        for (remote, scope_id) in [("10.0.0.2:179", None), ("[fe80::2]:179", Some(4))] {
            let peer = PeerConfig::new(65_001, 65_002, Ipv4Addr::new(10, 0, 0, 1));
            let mut config = TransportConfig::new(peer, remote.parse().unwrap());
            config.peer_interface = Some("eth0".into());
            config.set_link_local_scope(4);
            assert_eq!(config.peer_scope_id, scope_id, "{remote}");
            if let SocketAddr::V6(addr) = config.remote_addr {
                assert_eq!(addr.scope_id(), 4, "the dialed address needs the scope");
            }
        }
    }

    #[test]
    fn tcp_ao_keyring_selection_is_preferred_then_first_nondeprecated() {
        let key = |send_id, preferred, deprecated| TcpAoConfig {
            key: format!("secret-{send_id}").into(),
            send_id,
            recv_id: send_id + 10,
            algorithm: TcpAoAlgorithm::HmacSha256,
            preferred,
            deprecated,
        };
        let fallback = TcpAoKeyring(vec![
            key(1, false, true),
            key(2, false, false),
            key(3, false, false),
        ]);
        assert_eq!(fallback.selected().unwrap().send_id, 2);
        let preferred = TcpAoKeyring(vec![key(1, false, false), key(2, true, false)]);
        assert_eq!(preferred.selected().unwrap().send_id, 2);
        assert_eq!(
            preferred
                .startup_order()
                .iter()
                .map(|key| key.send_id)
                .collect::<Vec<_>>(),
            [2, 1]
        );
    }
}
