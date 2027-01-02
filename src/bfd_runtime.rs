//! Asynchronous BFD actor (ADR-0067): single-hop (RFC 5881) and multihop
//! (RFC 5883) sessions.
//!
//! Owns the UDP sockets, the real per-session timers, and transmit jitter, and
//! drives the pure [`rustbgpd_bfd::Session`] state machine. It is a **pure
//! session-runner**: it reconciles a desired session set owned and published by
//! `PeerManager` (a `watch` channel) and never derives lifecycle from BGP
//! itself. It publishes status via a `watch` channel + Prometheus metrics, a
//! lossy [`BfdRuntimeEvent`] broadcast for the operator event stream, and a
//! per-peer coalescing [`BfdStateChange`] channel (bounded by the session
//! count; latest state wins, a real transition is never masked by an ack) that
//! `PeerManager` consumes for RFC 5882 BGP coupling.
//!
//! Design: a single actor task `select!`s over the shared per-AF receive
//! sockets (UDP/3784 single-hop, UDP/4784 multihop — each opened only when a
//! session of that mode and family exists) and a min-deadline timer heap
//! covering every session's transmit and detection timers. The receive path
//! validates the RFC 5881 TTL/Hop-Limit-255 requirement via `recvmsg`
//! ancillary data (single-hop only — RFC 5883 packets have transited routers)
//! and the source-port range (49152..=65535, RFC 5881 §4 / RFC 5883 §5),
//! decodes, demultiplexes to the session by Your Discriminator (RFC 5880
//! §6.8.6; source address only for the zero-discriminator bootstrap), refuses a
//! packet whose encapsulation mode differs from the session's, and executes
//! the resulting [`rustbgpd_bfd::Action`]s. Both modes transmit with TTL /
//! Hop Limit 255; multihop can bind the configured per-family active source.

use std::net::{IpAddr, SocketAddr, SocketAddrV6};

use crate::config::{BfdConfig, Config};

/// Resolved parameters for one BFD session (one per BFD-enabled neighbor).
///
/// This is one entry of the **desired session set** that `PeerManager` owns and
/// publishes to the actor once BGP coupling is active (ADR-0067 step 4). The
/// actor is a pure session-runner: it reconciles this set onto its sockets and
/// timers and never derives lifecycle from BGP itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BfdSessionParams {
    /// Identifies the configured session across reloads.
    pub revision: u64,
    /// Peer IP address (the BGP neighbor).
    pub peer: IpAddr,
    /// This session's exact `peer` metric value: `addr%if` for an IPv6
    /// link-local neighbor, otherwise the bare address. The runtime labels
    /// and reaps its series with it, so a retired session never writes to
    /// a replacement on another interface.
    pub(crate) peer_label: String,
    /// The neighbor's interface, reported as the session's `peer_interface`;
    /// empty for an unscoped neighbor. Never parsed from `peer_label`, which
    /// names only the interface for an interface-only neighbor.
    pub(crate) peer_interface: String,
    /// Linux interface index for an IPv6 link-local peer. Global IPv4/IPv6
    /// sessions are deliberately unscoped (`None`). This stays inside the
    /// daemon runtime and is not part of the public BFD status identity.
    pub(crate) scope_id: Option<u32>,
    /// Concrete control-packet destination derived together with `scope_id`.
    /// Keeping this in the preflighted runtime value makes a missing scope
    /// impossible to discover as a best-effort transmit failure later.
    pub(crate) destination: SocketAddr,
    /// Desired minimum transmit interval (microseconds).
    pub desired_min_tx_us: u32,
    /// Required minimum receive interval (microseconds).
    pub required_min_rx_us: u32,
    /// Detection multiplier.
    pub detect_mult: u8,
    /// RFC 5882 strict mode (consumed by the BGP-coupling slice; carried here so
    /// the surface can report it).
    pub strict: bool,
    /// Whether the session should actively run. `false` (e.g. a disabled
    /// neighbor) is reconciled the same as an absent entry — the actor drains
    /// the session to `AdminDown` and drops it.
    pub enabled: bool,
    /// RFC 5883 multihop encapsulation (UDP/4784, no receive TTL check).
    pub multihop: bool,
    /// Configured per-family active-open source for multihop transmit.
    pub source: Option<IpAddr>,
}

/// The desired BFD session set the actor reconciles toward. Owned and published
/// by `PeerManager` (level-triggered via a `watch` channel once coupling is
/// active); at startup it is derived from config via [`BfdRuntimeConfig::from_config`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BfdRuntimeConfig {
    /// One entry per BFD-enabled neighbor.
    pub sessions: Vec<BfdSessionParams>,
}

/// Checked BFD startup derivation failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BfdRuntimeConfigError(String);

impl std::fmt::Display for BfdRuntimeConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for BfdRuntimeConfigError {}

/// A BFD session state change delivered to `PeerManager` (ADR-0067 step 4) over
/// the per-peer coalescing channel from [`state_change_channel`] — distinct
/// from the lossy [`BfdRuntimeEvent`] broadcast that feeds the operator event
/// stream, because a missed Down would leave BGP up.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BfdStateChange {
    /// Scoped sessions alone can retire on a link reassignment.
    pub(crate) scope_permit: Option<rustbgpd_transport::link::BfdPermit>,
    /// Configured session identity; stale notifications cannot affect replacements.
    pub revision: u64,
    /// Peer IP address.
    pub peer: IpAddr,
    /// New session state.
    pub state: rustbgpd_bfd::SessionState,
    /// Local diagnostic accompanying the transition.
    pub diagnostic: rustbgpd_bfd::Diagnostic,
    /// Whether this Down was caused by the remote signaling `AdminDown` (RFC
    /// 5882 §4.1/§4.2). The BGP coupling uses it to keep BGP up (and release a
    /// withheld strict session) when the peer merely disabled BFD
    /// administratively, rather than tearing BGP down.
    pub remote_admin_down: bool,
    /// The local state this change moved from, or `None` for a **level
    /// re-report** (an "ack") emitted on reconcile rather than a real state
    /// *transition*. The coupling treats an ack as non-failing: it may release
    /// a withheld session when BFD now permits BGP, and for a strict peer a
    /// non-permitting ack may revoke admission and stop an unfinished
    /// handshake, but it never tears an Established session down. This
    /// re-confirms an unchanged session's current state to
    /// `PeerManager` when no new transition will arrive (startup registration,
    /// repeated enable, or session-task crash replacement), so a strict
    /// withhold can be released without trusting cached state or deadlocking.
    /// An actual disable→re-enable advances the revision and restarts BFD at
    /// the new revision, so a strict peer waits for a fresh handshake.
    ///
    /// `Some(old)` is carried even when `old == state`: the remote going
    /// into `AdminDown` is a coupling-relevant transition without a
    /// local state change (RFC 5882 §4.1/§4.2).
    pub previous: Option<rustbgpd_bfd::SessionState>,
}

impl BfdStateChange {
    /// BFD permits BGP: the session is `Up`, or the remote signaled
    /// `AdminDown` (RFC 5882 §4.1 — administratively disabled, not failing, so
    /// the adjacency MUST be allowed in both strict and non-strict mode).
    #[must_use]
    pub fn permits_bgp(&self) -> bool {
        self.state == rustbgpd_bfd::SessionState::Up || self.remote_admin_down
    }

    /// Whether this change is a genuine **down** that must tear BGP down.
    ///
    /// A remote `AdminDown` is a disable, not a failure. Strict mode acts on
    /// any real transition into `Down`/`AdminDown`, including a session that
    /// never reached `Up` (e.g. an `Init` handshake timeout). Non-strict mode
    /// follows RFC 5882 §4.2's "transitions from Up to Down": an `Init`→`Down`
    /// handshake timeout is not a teardown. A level ack (`previous == None`)
    /// never tears BGP down.
    #[must_use]
    pub fn is_genuine_down(&self, strict: bool) -> bool {
        matches!(
            self.state,
            rustbgpd_bfd::SessionState::Down | rustbgpd_bfd::SessionState::AdminDown
        ) && !self.remote_admin_down
            && self
                .previous
                .is_some_and(|previous| strict || previous == rustbgpd_bfd::SessionState::Up)
    }
}

/// A retry may pass through Init without restoring BGP's permit. Keep the
/// origin of an undelivered loss until `Up`, remote `AdminDown` or a new
/// revision resolves it, and deliver it as the pending change's edge.
struct PendingBfdChange {
    latest: BfdStateChange,
    loss_from: Option<rustbgpd_bfd::SessionState>,
}

impl PendingBfdChange {
    fn merge(mut latest: BfdStateChange, previous: Option<Self>) -> Self {
        let old = previous.filter(|old| old.latest.revision == latest.revision);
        if latest.previous.is_none() {
            return old
                .filter(|old| old.latest.previous.is_some())
                .unwrap_or(Self {
                    latest,
                    loss_from: None,
                });
        }
        let loss_from = if latest.permits_bgp() {
            None
        } else if latest.is_genuine_down(false) {
            latest.previous
        } else {
            // An Init timeout matters only to strict peers. Keep it across
            // retries, but never downgrade a loss that affects both modes.
            old.and_then(|old| old.loss_from)
                .or_else(|| latest.previous.filter(|_| latest.is_genuine_down(true)))
        };
        if loss_from.is_some() {
            // Deliver the unresolved loss even when the retry has reached
            // Init: like Down, Init does not permit BGP, and the consumer reads
            // the level only through `permits_bgp`/`is_genuine_down`.
            if latest.state == rustbgpd_bfd::SessionState::Init {
                latest.state = rustbgpd_bfd::SessionState::Down;
            }
            latest.previous = loss_from;
        }
        Self { latest, loss_from }
    }
}

/// Each peer's pending change; every key has exactly one wake token queued.
/// `None` marks a token whose change [`BfdStateChangeReceiver::try_take_if`]
/// took: the slot is kept so the peer's next change reuses that token.
type PendingChanges =
    std::sync::Arc<std::sync::Mutex<std::collections::HashMap<IpAddr, Option<PendingBfdChange>>>>;

/// Create the BFD → `PeerManager` state-change channel.
///
/// The channel coalesces per peer: at most one pending [`BfdStateChange`] per
/// peer, latest state wins. So a burst (e.g. a session flapped by a packet
/// flood faster than `PeerManager` drains) is bounded by the session count
/// instead of growing without limit — and the coupling only ever needs the
/// *current* per-peer level, not the intermediate flaps (a flap that resolved
/// before the consumer looked is one BGP flap avoided). One rule keeps the
/// merge lossless where it matters: a pending real transition
/// (`previous = Some`) is never masked by a later reconcile ack for the same
/// revision — the merged change keeps the edge and the previous state it
/// carries, so a genuine Down still tears BGP down. An ack for a fresh revision
/// replaces the retired session's edge instead of inheriting it.
#[must_use]
pub fn state_change_channel() -> (BfdStateChangeSender, BfdStateChangeReceiver) {
    let pending = std::sync::Arc::new(std::sync::Mutex::new(std::collections::HashMap::new()));
    // Unbounded but bounded by state: the sender queues a wake token only
    // when it inserts a new map key, and only a receive removes one, so the
    // token count equals the map's key count: at most one per address (one
    // per BFD session: configuration refuses BFD on neighbors that share an
    // address) however fast it flaps.
    let (wake_tx, wake_rx) = tokio::sync::mpsc::unbounded_channel();
    (
        BfdStateChangeSender {
            pending: std::sync::Arc::clone(&pending),
            wake: wake_tx,
        },
        BfdStateChangeReceiver {
            pending,
            wake: wake_rx,
        },
    )
}

/// Sending half of [`state_change_channel`].
#[derive(Clone)]
pub struct BfdStateChangeSender {
    /// At most one pending change per peer (latest wins, see the merge rule).
    pending: PendingChanges,
    /// One wake token per key of `pending` — so this queue is bounded by the
    /// session count, never by the burst rate.
    wake: tokio::sync::mpsc::UnboundedSender<IpAddr>,
}

impl BfdStateChangeSender {
    /// Preserve a pending real transition in an owned reload acknowledgement.
    pub(crate) fn pending_state(&self, peer: IpAddr) -> Option<BfdStateChange> {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&peer)
            .and_then(Option::as_ref)
            .map(|pending| pending.latest.clone())
    }

    /// Keep the latest level and any unresolved failure from the same revision.
    pub fn send(&self, change: BfdStateChange) {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        match pending.entry(change.peer) {
            std::collections::hash_map::Entry::Occupied(mut slot) => {
                let previous = slot.get_mut().take();
                slot.insert(Some(PendingBfdChange::merge(change, previous)));
                // No new wake token: one is already queued for this peer.
            }
            std::collections::hash_map::Entry::Vacant(slot) => {
                let peer = change.peer;
                slot.insert(Some(PendingBfdChange::merge(change, None)));
                // Receiver gone (daemon shutting down): drop silently, like the
                // old mpsc send.
                let _ = self.wake.send(peer);
            }
        }
    }
}

/// Receiving half of [`state_change_channel`].
pub struct BfdStateChangeReceiver {
    pending: PendingChanges,
    wake: tokio::sync::mpsc::UnboundedReceiver<IpAddr>,
}

impl BfdStateChangeReceiver {
    /// A pending level can supersede a retry. Never hold the channel lock
    /// while sending to transport.
    pub(crate) fn has_pending_where(
        &self,
        peer: IpAddr,
        predicate: impl FnOnce(&BfdStateChange) -> bool,
    ) -> bool {
        self.pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .get(&peer)
            .and_then(Option::as_ref)
            .is_some_and(|p| predicate(&p.latest))
    }

    /// Receive the next (coalesced) state change, or `None` once every sender
    /// is dropped and the queue is drained — the same close semantics as
    /// `mpsc::UnboundedReceiver::recv`.
    pub async fn recv(&mut self) -> Option<BfdStateChange> {
        loop {
            let peer = self.wake.recv().await?;
            let change = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&peer)
                .flatten();
            // Skip the token of a taken change. Its key always exists (one
            // wake token per key), but loop rather than unwrap so an
            // imbalance degrades to a skipped token instead of a panic.
            if let Some(pending) = change {
                return Some(pending.latest);
            }
        }
    }

    /// The next queued change, without waiting. `None` when nothing is
    /// queued, or the channel is closed and drained.
    pub(crate) fn try_recv(&mut self) -> Option<BfdStateChange> {
        loop {
            let peer = self.wake.try_recv().ok()?;
            let change = self
                .pending
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .remove(&peer)
                .flatten();
            if let Some(pending) = change {
                return Some(pending.latest);
            }
        }
    }

    /// Take one queued change `wanted` accepts and leave every other one
    /// queued. The taken change's wake token stays behind with an empty
    /// slot: the peer's next change reuses it, and `recv` and `try_recv` skip
    /// it while the slot is empty.
    pub(crate) fn try_take_if(
        &self,
        wanted: impl Fn(&BfdStateChange) -> bool,
    ) -> Option<BfdStateChange> {
        let mut pending = self
            .pending
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        pending
            .values_mut()
            .find(|change| {
                change
                    .as_ref()
                    .is_some_and(|pending| wanted(&pending.latest))
            })?
            .take()
            .map(|pending| pending.latest)
    }
}

impl BfdRuntimeConfig {
    /// Whether the actor should run at all.
    #[must_use]
    #[cfg(test)]
    pub fn enabled(&self) -> bool {
        !self.sessions.is_empty()
    }

    /// Whether any configured single-hop session targets an IPv4 peer.
    /// Sockets are opened only for (mode, family) pairs with at least one
    /// session, so a family that is absent on the host (e.g.
    /// `ipv6.disable=1`) cannot fail startup unless a session actually needs
    /// it, and a multihop-only daemon never binds the single-hop port.
    #[must_use]
    pub fn needs_ipv4(&self) -> bool {
        self.sessions
            .iter()
            .any(|s| s.peer.is_ipv4() && !s.multihop)
    }

    /// Whether any configured single-hop session targets an IPv6 peer. See
    /// [`Self::needs_ipv4`].
    #[must_use]
    pub fn needs_ipv6(&self) -> bool {
        self.sessions
            .iter()
            .any(|s| s.peer.is_ipv6() && !s.multihop)
    }

    /// Whether any configured multihop (RFC 5883) session targets an IPv4
    /// peer. See [`Self::needs_ipv4`].
    #[must_use]
    pub fn needs_multihop_ipv4(&self) -> bool {
        self.sessions.iter().any(|s| s.peer.is_ipv4() && s.multihop)
    }

    /// Whether any configured multihop (RFC 5883) session targets an IPv6
    /// peer. See [`Self::needs_ipv4`].
    #[must_use]
    pub fn needs_multihop_ipv6(&self) -> bool {
        self.sessions.iter().any(|s| s.peer.is_ipv6() && s.multihop)
    }

    fn multihop_source(&self, v6: bool) -> Option<IpAddr> {
        self.sessions
            .iter()
            .find(|session| session.multihop && session.peer.is_ipv6() == v6)
            .and_then(|session| session.source)
    }

    fn validate_destinations(&self) -> Result<(), BfdRuntimeConfigError> {
        for session in &self.sessions {
            let expected = bfd_destination(session.peer, session.scope_id, session.multihop)?;
            if session.destination != expected {
                return Err(BfdRuntimeConfigError(format!(
                    "BFD peer {} has inconsistent runtime destination {} (expected {expected})",
                    session.peer, session.destination
                )));
            }
        }
        Ok(())
    }

    /// Resolve the BFD session set from the daemon config: every static
    /// neighbor whose own `bfd` (or inherited peer-group `bfd`) names a defined
    /// profile. Config validation has already checked the profile references.
    pub fn from_config(config: &Config) -> Result<BfdRuntimeConfig, BfdRuntimeConfigError> {
        Self::from_reload_mode(config, config, &std::collections::HashMap::new(), true)
    }

    /// Retain accepted interface scopes for unchanged sessions. An unrelated
    /// reload must not depend on a transient interface lookup or replace a
    /// session merely because its interface was recreated with another index.
    pub(crate) fn from_reload(
        config: &Config,
        accepted_config: &Config,
        accepted: &std::collections::HashMap<IpAddr, BfdSessionParams>,
    ) -> Result<BfdRuntimeConfig, BfdRuntimeConfigError> {
        Self::from_reload_mode(config, accepted_config, accepted, false)
    }

    fn from_reload_mode(
        config: &Config,
        accepted_config: &Config,
        accepted: &std::collections::HashMap<IpAddr, BfdSessionParams>,
        startup: bool,
    ) -> Result<BfdRuntimeConfig, BfdRuntimeConfigError> {
        let accepted_interfaces: std::collections::HashMap<_, _> = accepted_config
            .neighbors
            .iter()
            .filter_map(|neighbor| {
                let peer = neighbor.address.parse::<IpAddr>().ok()?;
                accepted
                    .contains_key(&peer)
                    .then_some((peer, neighbor.interface.as_deref()))
            })
            .collect();
        let mut sessions = Vec::new();
        for neighbor in &config.neighbors {
            let group = neighbor
                .peer_group
                .as_ref()
                .and_then(|name| config.peer_groups.get(name));
            let Some(bfd) = resolve_bfd(neighbor, group) else {
                continue;
            };
            // Reload uses the live administrative overlay, not the file default.
            let admin_down = startup && neighbor.effective_admin_down(group);
            let peer = neighbor.address.parse::<IpAddr>().map_err(|error| {
                BfdRuntimeConfigError(format!(
                    "neighbor {:?}: failed to derive configured BFD session address: {error}",
                    neighbor.address
                ))
            })?;
            let profile = config
                .bfd_profiles
                .iter()
                .find(|p| p.name == bfd.profile)
                .ok_or_else(|| {
                    BfdRuntimeConfigError(format!(
                        "neighbor {:?}: configured BFD profile {:?} is missing",
                        neighbor.address, bfd.profile
                    ))
                })?;
            let source = bfd
                .multihop
                .then(|| config.active_source_for(peer))
                .flatten();
            let scope_id = if is_ipv6_link_local(peer) {
                let interface = neighbor.interface.as_deref().ok_or_else(|| {
                    BfdRuntimeConfigError(format!(
                        "neighbor {:?}: IPv6 link-local BFD requires a configured interface",
                        neighbor.address
                    ))
                })?;
                let retained = accepted
                    .get(&peer)
                    .filter(|prior| {
                        accepted_interfaces.get(&peer) == Some(&Some(interface))
                        && prior.desired_min_tx_us == profile.min_tx_interval.saturating_mul(1000)
                        && prior.required_min_rx_us == profile.min_rx_interval.saturating_mul(1000)
                        && u32::from(prior.detect_mult) == profile.multiplier
                        && prior.multihop == bfd.multihop
                        // Strict is BGP admission metadata, not BFD session identity.
                        && prior.source == source
                    })
                    .and_then(|prior| prior.scope_id);
                Some(match retained {
                    Some(scope) => scope,
                    None => match nix::net::if_::if_nametoindex(interface) {
                        Ok(scope) => scope,
                        // No interface of that name yet: wait for the link
                        // monitor. Validation refused names no link can have.
                        Err(nix::errno::Errno::ENODEV) if startup => WAITING_INTERFACE_SCOPE,
                        Err(error) => {
                            return Err(BfdRuntimeConfigError(format!(
                                "neighbor {:?} interface {:?}: failed to resolve IPv6 link-local BFD scope: {error}",
                                neighbor.address, interface
                            )));
                        }
                    },
                })
            } else {
                None
            };
            let destination = bfd_destination(peer, scope_id, bfd.multihop)?;
            sessions.push(BfdSessionParams {
                revision: 0,
                peer,
                peer_label: rustbgpd_api::peer_types::PeerKey::new(
                    peer,
                    neighbor.interface.clone(),
                    neighbor.vrf(),
                )
                .label(),
                peer_interface: neighbor.interface.clone().unwrap_or_default(),
                scope_id,
                destination,
                desired_min_tx_us: profile.min_tx_interval.saturating_mul(1000),
                required_min_rx_us: profile.min_rx_interval.saturating_mul(1000),
                // Validation rejects multiplier > 255 / interval > u32::MAX/1000,
                // so these conversions are exact (the fallbacks never fire).
                detect_mult: u8::try_from(profile.multiplier).unwrap_or(u8::MAX),
                strict: bfd.strict,
                // A placeholder scope waits for the interface without
                // running a session; the link monitor fills it in.
                enabled: scope_id != Some(WAITING_INTERFACE_SCOPE) && !admin_down,
                multihop: bfd.multihop,
                source,
            });
        }
        Ok(BfdRuntimeConfig { sessions })
    }
}

/// The single-hop BFD session an interface-only neighbor's binding runs, from
/// its own or its peer group's `bfd` (ADR-0142 "Lifecycle"): the learned
/// address scoped to the binding's interface index. `None` when the neighbor
/// configures no enabled BFD. Configuration validation rejects multihop here.
pub(crate) fn bound_session_params(
    config: &Config,
    neighbor: &crate::config::Neighbor,
    interface: &str,
    address: std::net::Ipv6Addr,
    ifindex: u32,
) -> Result<Option<BfdSessionParams>, BfdRuntimeConfigError> {
    let group = neighbor
        .peer_group
        .as_ref()
        .and_then(|name| config.peer_groups.get(name));
    let Some(bfd) = resolve_bfd(neighbor, group) else {
        return Ok(None);
    };
    let profile = config
        .bfd_profiles
        .iter()
        .find(|p| p.name == bfd.profile)
        .ok_or_else(|| {
            BfdRuntimeConfigError(format!(
                "interface-only neighbor on {interface:?}: configured BFD profile {:?} is missing",
                bfd.profile
            ))
        })?;
    let peer = IpAddr::V6(address);
    Ok(Some(BfdSessionParams {
        revision: 0,
        peer,
        // The neighbor's `peer` value, which names its interface at every
        // learned endpoint.
        peer_label: rustbgpd_telemetry::interface_peer_label(interface),
        peer_interface: interface.to_owned(),
        scope_id: Some(ifindex),
        destination: bfd_destination(peer, Some(ifindex), false)?,
        desired_min_tx_us: profile.min_tx_interval.saturating_mul(1000),
        required_min_rx_us: profile.min_rx_interval.saturating_mul(1000),
        detect_mult: u8::try_from(profile.multiplier).unwrap_or(u8::MAX),
        strict: bfd.strict,
        enabled: true,
        multihop: false,
        source: None,
    }))
}

/// The single-hop BFD session a session accepted through `range` runs to its
/// source address `peer`, from the range's own `bfd` block (a range never
/// inherits its peer group's). `None` when the range runs no BFD.
/// Configuration validation rejects strict and multihop here.
pub(crate) fn dynamic_session_params(
    config: &Config,
    range: &crate::config::DynamicNeighborConfig,
    peer: IpAddr,
) -> Result<Option<BfdSessionParams>, BfdRuntimeConfigError> {
    let Some(bfd) = range.bfd.as_ref().filter(|bfd| bfd.enabled) else {
        return Ok(None);
    };
    let profile = config
        .bfd_profiles
        .iter()
        .find(|p| p.name == bfd.profile)
        .ok_or_else(|| {
            BfdRuntimeConfigError(format!(
                "dynamic range {:?}: configured BFD profile {:?} is missing",
                range.prefix, bfd.profile
            ))
        })?;
    Ok(Some(BfdSessionParams {
        revision: 0,
        peer,
        // A dynamic peer's `peer` value is its bare address.
        peer_label: peer.to_string(),
        peer_interface: String::new(),
        scope_id: None,
        destination: bfd_destination(peer, None, false)?,
        desired_min_tx_us: profile.min_tx_interval.saturating_mul(1000),
        required_min_rx_us: profile.min_rx_interval.saturating_mul(1000),
        detect_mult: u8::try_from(profile.multiplier).unwrap_or(u8::MAX),
        strict: false,
        enabled: true,
        multihop: false,
        source: None,
    }))
}

/// One placeholder session per `[[dynamic_neighbors]]` range that runs BFD,
/// at the range's network address. Never published: it only names the
/// single-hop socket family the range's future sessions need, so the socket
/// is opened by startup or a reload, never by an accepted connection.
pub(crate) fn dynamic_range_socket_probes(
    config: &Config,
) -> Result<Vec<BfdSessionParams>, BfdRuntimeConfigError> {
    let mut probes = Vec::new();
    for range in &config.dynamic_neighbors {
        let Some((addr, _)) = crate::config::effective_prefix_str(&range.prefix) else {
            continue;
        };
        // Link-local sources are never accepted through a range.
        if is_ipv6_link_local(addr) {
            continue;
        }
        if let Some(probe) = dynamic_session_params(config, range, addr)? {
            probes.push(probe);
        }
    }
    Ok(probes)
}

fn is_ipv6_link_local(peer: IpAddr) -> bool {
    matches!(peer, IpAddr::V6(v6) if {
        let octets = v6.octets();
        octets[0] == 0xfe && (octets[1] & 0xc0) == 0x80
    })
}

/// UDP destination port: 3784 single-hop (RFC 5881 §4), 4784 multihop (RFC
/// 5883 §5).
fn bfd_control_port(multihop: bool) -> u16 {
    if multihop { 4784 } else { 3784 }
}

pub(crate) fn bfd_destination(
    peer: IpAddr,
    scope_id: Option<u32>,
    multihop: bool,
) -> Result<SocketAddr, BfdRuntimeConfigError> {
    if multihop && is_ipv6_link_local(peer) {
        return Err(BfdRuntimeConfigError(format!(
            "BFD peer {peer} is IPv6 link-local; multihop BFD (RFC 5883) needs a global peer address"
        )));
    }
    let port = bfd_control_port(multihop);
    match (peer, scope_id) {
        (IpAddr::V6(v6), Some(scope_id)) if is_ipv6_link_local(peer) && scope_id != 0 => {
            Ok(SocketAddr::V6(SocketAddrV6::new(v6, port, 0, scope_id)))
        }
        (IpAddr::V6(_), None) if is_ipv6_link_local(peer) => Err(BfdRuntimeConfigError(format!(
            "BFD peer {peer} is IPv6 link-local but has no interface scope"
        ))),
        (IpAddr::V6(_), Some(0)) if is_ipv6_link_local(peer) => Err(BfdRuntimeConfigError(
            format!("BFD peer {peer} has invalid zero interface scope"),
        )),
        (_, Some(scope_id)) => Err(BfdRuntimeConfigError(format!(
            "global BFD peer {peer} unexpectedly carries interface scope {scope_id}"
        ))),
        (_, None) => Ok(SocketAddr::new(peer, port)),
    }
}

/// Scope placeholder for a startup session whose interface does not exist yet.
pub(crate) const WAITING_INTERFACE_SCOPE: u32 = u32::MAX;

impl BfdSessionParams {
    /// True while a valid configured interface name has not appeared yet.
    pub(crate) fn waits_for_interface(&self) -> bool {
        self.scope_id == Some(WAITING_INTERFACE_SCOPE)
    }
}

/// A neighbor's effective BFD config: its own, else its peer-group's.
fn resolve_bfd<'a>(
    neighbor: &'a crate::config::Neighbor,
    group: Option<&'a crate::config::PeerGroupConfig>,
) -> Option<&'a BfdConfig> {
    neighbor
        .bfd
        .as_ref()
        .or_else(|| group?.bfd.as_ref())
        .filter(|bfd| bfd.enabled)
}

/// Operator-visible state for one BFD session.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BfdStatus {
    /// Peer IP address.
    pub peer: IpAddr,
    /// Interface of a scoped (IPv6 link-local) peer; empty for a numbered one.
    pub peer_interface: String,
    /// Current session state.
    pub state: rustbgpd_bfd::SessionState,
    /// Local diagnostic for the last state change.
    pub diagnostic: rustbgpd_bfd::Diagnostic,
    /// Whether the session is configured strict (RFC 5882).
    pub strict: bool,
    /// Whether the peer's most recently received control packet signaled
    /// `AdminDown`. The local state remains [`rustbgpd_bfd::SessionState::Down`]
    /// in that case, so this cause bit is required to explain why RFC 5882
    /// permits BGP while BFD is locally Down.
    pub remote_admin_down: bool,
    /// Whether the session uses RFC 5883 multihop encapsulation.
    pub multihop: bool,
}

/// A BFD session state transition, broadcast for the operator event stream
/// (ADR-0067 step 3b). The daemon bridges this into the unified
/// `EventService.WatchEvents` stream; the actor itself stays decoupled from the
/// gRPC proto (mirrors `fib_runtime`'s `FibRuntimeEvent`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BfdRuntimeEvent {
    /// Peer IP address.
    pub peer: IpAddr,
    /// Interface of a scoped (IPv6 link-local) peer; empty for a numbered one.
    pub peer_interface: String,
    /// State before the transition.
    pub old_state: rustbgpd_bfd::SessionState,
    /// State after the transition.
    pub new_state: rustbgpd_bfd::SessionState,
    /// Local diagnostic accompanying the transition.
    pub diagnostic: rustbgpd_bfd::Diagnostic,
    /// Transition time in Unix epoch milliseconds.
    pub timestamp_unix_ms: i64,
}

#[cfg(all(test, target_os = "linux"))]
pub use linux::spawn_prepared;
#[cfg(all(test, target_os = "linux"))]
pub(crate) use linux::unit::binding_replies;
#[cfg(target_os = "linux")]
// These are crate-internal daemon wiring types; their names are not all
// referenced directly in this binary crate.
#[expect(unused_imports, reason = "crate-internal daemon wiring re-exports")]
pub use linux::{
    BfdReloadCommand, BfdRuntimeHandle, PreparedRuntime, prepare_reload, prepare_runtime,
    spawn_prepared_with_reload,
};

/// RFC 5880 §6.8.6 demultiplexing decision (pure, testable): pick the session a
/// received packet belongs to. A non-zero Your Discriminator selects the session
/// by *our* local discriminator (which the peer echoes back in that field); a
/// zero Your Discriminator falls back to the source address, valid only for the
/// initial bootstrap packet before the peer has learned our discriminator (RFC
/// 5881 §5 warns against identifying an established single-hop session by source
/// address). Returns the peer key, or `None` if no session matches.
///
/// Gated to Linux (where the actor runs) plus test builds.
#[cfg(any(test, target_os = "linux"))]
fn demux_target(
    by_discriminator: &std::collections::HashMap<u32, std::net::IpAddr>,
    src: std::net::IpAddr,
    your_discriminator: u32,
    have_session_for_src: bool,
) -> Option<std::net::IpAddr> {
    if your_discriminator != 0 {
        by_discriminator.get(&your_discriminator).copied()
    } else if have_session_for_src {
        Some(src)
    } else {
        None
    }
}

/// One draw from the OS CSPRNG for a local discriminator. A v4 UUID carries
/// 122 bits from `getrandom`; its first four bytes are all random.
#[cfg(any(test, target_os = "linux"))]
fn random_discriminator() -> u32 {
    let bytes = uuid::Uuid::new_v4().into_bytes();
    u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])
}

/// Whether a received packet changed the operator-visible BFD snapshot.
///
/// A remote `AdminDown` that arrives while the session is already `Down`
/// changes only the cause, so comparing the local RFC 5880 state alone would
/// leave the status watch stale even though the BGP coupling observed the new
/// cause.
#[cfg(any(test, target_os = "linux"))]
fn operator_status_changed(
    before_state: rustbgpd_bfd::SessionState,
    before_remote_admin_down: bool,
    after_state: rustbgpd_bfd::SessionState,
    after_remote_admin_down: bool,
) -> bool {
    before_state != after_state || before_remote_admin_down != after_remote_admin_down
}

#[cfg(target_os = "linux")]
mod linux {
    use std::cmp::Reverse;
    use std::collections::{BTreeMap, BinaryHeap, HashMap, HashSet};
    use std::io::IoSliceMut;
    use std::net::{IpAddr, SocketAddr};
    use std::os::fd::AsRawFd;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;

    use nix::sys::socket::{ControlMessageOwned, MsgFlags, recvmsg};
    use rustbgpd_bfd::{
        Action, ControlPacket, Diagnostic, DiscriminatorAllocator, Event, Session, SessionConfig,
        SessionState, TimerKind,
    };
    use rustbgpd_telemetry::BgpMetrics;
    use rustbgpd_transport::LinkStateFeed;
    use socket2::{Domain, Protocol, Socket, Type};
    use tokio::io::Interest;
    use tokio::net::UdpSocket;
    use tokio::sync::{broadcast, mpsc, oneshot, watch};
    use tokio::time::Instant;
    use tokio_util::sync::CancellationToken;
    use tracing::{debug, error, info, warn};

    use super::{
        BfdRuntimeConfig, BfdRuntimeEvent, BfdSessionParams, BfdStateChange, BfdStateChangeSender,
        BfdStatus, demux_target, operator_status_changed, random_discriminator,
    };

    /// BFD single-hop control port (RFC 5881 §4).
    const BFD_CONTROL_PORT: u16 = 3784;
    /// BFD multihop control port (RFC 5883 §5).
    const BFD_MULTIHOP_CONTROL_PORT: u16 = 4784;
    const SHUTDOWN_TIMEOUT: Duration = Duration::from_secs(2);
    /// See [`BfdRuntimeHandle::repeat_final_admin_down`].
    const FINAL_ADMIN_DOWN_COPIES: u32 = 3;
    const FINAL_ADMIN_DOWN_GAP: Duration = Duration::from_millis(20);
    /// Max datagrams pulled off one receive socket per actor turn. Bounds the
    /// work a packet flood can pin the actor to before the `select!` loop gets
    /// back to the shutdown / desired-set / timer arms; leftover datagrams keep
    /// the socket ready, so the next turn resumes reading immediately.
    const RECV_BUDGET: usize = 64;

    /// Join handle for daemon shutdown.
    pub struct BfdRuntimeHandle {
        shutdown: CancellationToken,
        repeat_admin_down: Arc<AtomicBool>,
        task: tokio::task::JoinHandle<()>,
    }

    impl BfdRuntimeHandle {
        /// Send the final `AdminDown` three times. After a prepared restart
        /// one lost packet would let the peer take the silence for a failed
        /// path and drop the routes it keeps for us. RFC 5880 §6.8.16 wants a
        /// whole detection time of them, which a restart does not have; this
        /// adds 40 ms to the stop. The actor drains as soon as the peer
        /// manager is gone, so call this before.
        pub fn repeat_final_admin_down(&self) {
            self.repeat_admin_down.store(true, Ordering::Release);
        }

        /// Signal the actor to drain (emit `AdminDown`) and stop.
        pub async fn shutdown(self) {
            self.shutdown.cancel();
            match tokio::time::timeout(SHUTDOWN_TIMEOUT, self.task).await {
                Ok(Ok(())) => {}
                Ok(Err(e)) => error!(error = %e, "BFD actor task panicked on shutdown"),
                Err(_) => warn!("BFD actor shutdown timed out"),
            }
        }
    }

    /// The receive + transmit socket pair for one address family and one
    /// encapsulation mode. Opening them before spawning the task makes socket
    /// acquisition part of daemon startup instead of an eventually logged
    /// background failure.
    struct FamilySockets {
        rx: UdpSocket,
        tx: UdpSocket,
    }

    impl FamilySockets {
        /// Single-hop pair: receive on UDP/3784 (RFC 5881 §4).
        fn open(v6: bool) -> std::io::Result<Self> {
            Self::open_on(v6, BFD_CONTROL_PORT, None)
        }

        /// Multihop pair: receive on UDP/4784 (RFC 5883 §5). The transmit
        /// socket transmits at TTL 255 like the single-hop one.
        fn open_multihop(v6: bool, source: Option<IpAddr>) -> std::io::Result<Self> {
            Self::open_on(v6, BFD_MULTIHOP_CONTROL_PORT, source)
        }

        fn open_on(v6: bool, port: u16, source: Option<IpAddr>) -> std::io::Result<Self> {
            Ok(Self {
                rx: UdpSocket::from_std(rx_socket(v6, port)?)?,
                tx: UdpSocket::from_std(tx_socket(v6, source)?)?,
            })
        }
    }

    /// Sockets owned by one BFD actor, per address family. A family with no
    /// configured session is never opened (`None`), so a host without that
    /// family (e.g. `ipv6.disable=1`) cannot fail startup unless a session
    /// actually needs it.
    struct RuntimeSockets {
        v4: Option<FamilySockets>,
        v6: Option<FamilySockets>,
    }

    /// BFD sockets acquired during fail-fast startup and retained, inactive,
    /// until the daemon reaches the existing BFD activation point. Each
    /// encapsulation mode has its own per-family set; a mode with no
    /// configured session opens nothing.
    #[derive(Default)]
    pub struct PreparedRuntime {
        single_hop: Option<RuntimeSockets>,
        multihop: Option<RuntimeSockets>,
    }

    /// Open sockets for exactly the families that have configured sessions.
    /// A family that has sessions and cannot open its sockets fails startup
    /// with the family named; a family with zero sessions is skipped entirely.
    fn prepare_runtime_sockets(
        needs_v4: bool,
        needs_v6: bool,
        opener: impl Fn(bool) -> std::io::Result<FamilySockets>,
    ) -> std::io::Result<Option<RuntimeSockets>> {
        if !needs_v4 && !needs_v6 {
            return Ok(None);
        }
        let open = |v6: bool| {
            let family = if v6 { "IPv6" } else { "IPv4" };
            opener(v6).map_err(|error| {
                std::io::Error::new(
                    error.kind(),
                    format!("BFD {family} socket startup failed: {error}"),
                )
            })
        };
        Ok(Some(RuntimeSockets {
            v4: needs_v4.then(|| open(false)).transpose()?,
            v6: needs_v6.then(|| open(true)).transpose()?,
        }))
    }

    /// Open the required family sockets without spawning the BFD actor.
    pub fn prepare_runtime(config: &BfdRuntimeConfig) -> std::io::Result<Option<PreparedRuntime>> {
        config.validate_destinations().map_err(|error| {
            std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid BFD runtime configuration: {error}"),
            )
        })?;
        let single_hop = prepare_runtime_sockets(
            config.needs_ipv4(),
            config.needs_ipv6(),
            FamilySockets::open,
        )?;
        let multihop = prepare_runtime_sockets(
            config.needs_multihop_ipv4(),
            config.needs_multihop_ipv6(),
            |v6| FamilySockets::open_multihop(v6, config.multihop_source(v6)),
        )
        .map_err(|error| std::io::Error::new(error.kind(), format!("multihop {error}")))?;
        if single_hop.is_none() && multihop.is_none() {
            return Ok(None);
        }
        Ok(Some(PreparedRuntime {
            single_hop,
            multihop,
        }))
    }

    /// Reserved socket additions and desired membership, applied in one actor turn.
    pub struct BfdReloadCommand {
        pub prepared: Option<PreparedRuntime>,
        pub desired: BfdRuntimeConfig,
        pub reply: oneshot::Sender<Vec<BfdStateChange>>,
    }

    /// Reserve only socket families not already owned by the running actor.
    pub fn prepare_reload(
        desired: &BfdRuntimeConfig,
        opened: &BfdRuntimeConfig,
    ) -> std::io::Result<Option<PreparedRuntime>> {
        let missing = BfdRuntimeConfig {
            sessions: desired
                .sessions
                .iter()
                .filter(|session| {
                    !opened.sessions.iter().any(|old| {
                        old.peer.is_ipv6() == session.peer.is_ipv6()
                            && old.multihop == session.multihop
                    })
                })
                .cloned()
                .collect(),
        };
        prepare_runtime(&missing)
    }

    /// Activate an already prepared BFD runtime. Socket acquisition cannot
    /// fail here; `None` means no BFD family was configured at startup.
    #[cfg(test)]
    pub fn spawn_prepared(
        prepared: Option<PreparedRuntime>,
        desired_rx: watch::Receiver<BfdRuntimeConfig>,
        metrics: BgpMetrics,
        status_tx: watch::Sender<Vec<BfdStatus>>,
        event_tx: broadcast::Sender<BfdRuntimeEvent>,
        state_change_tx: BfdStateChangeSender,
        shutdown: CancellationToken,
    ) -> Option<BfdRuntimeHandle> {
        let prepared = prepared?;
        let (_reload_tx, reload_rx) = mpsc::channel(1);
        Some(spawn_prepared_with_reload(
            Some(prepared),
            desired_rx,
            metrics,
            status_tx,
            event_tx,
            state_change_tx,
            shutdown,
            reload_rx,
            LinkStateFeed::default(),
        ))
    }

    /// Start even without sockets so the first BFD member can be enabled by reload.
    #[allow(
        clippy::too_many_arguments,
        reason = "startup channels are owned by the single BFD actor"
    )]
    pub fn spawn_prepared_with_reload(
        prepared: Option<PreparedRuntime>,
        desired_rx: watch::Receiver<BfdRuntimeConfig>,
        metrics: BgpMetrics,
        status_tx: watch::Sender<Vec<BfdStatus>>,
        event_tx: broadcast::Sender<BfdRuntimeEvent>,
        state_change_tx: BfdStateChangeSender,
        shutdown: CancellationToken,
        reload_rx: mpsc::Receiver<BfdReloadCommand>,
        links: LinkStateFeed,
    ) -> BfdRuntimeHandle {
        let prepared = prepared.unwrap_or_default();
        let task_shutdown = shutdown.clone();
        let repeat_admin_down = Arc::new(AtomicBool::new(false));
        let task_repeat = Arc::clone(&repeat_admin_down);
        let task = tokio::spawn(async move {
            run(
                prepared,
                desired_rx,
                reload_rx,
                &metrics,
                &status_tx,
                &event_tx,
                &state_change_tx,
                &task_shutdown,
                &task_repeat,
                links,
            )
            .await;
        });
        BfdRuntimeHandle {
            shutdown,
            repeat_admin_down,
            task,
        }
    }

    /// One running session plus its provenance.
    struct Entry {
        revision: u64,
        scope_owner: Option<std::sync::Arc<()>>,
        session: Session,
        peer: IpAddr,
        /// See [`BfdSessionParams::peer_label`].
        peer_label: String,
        /// See [`BfdSessionParams::peer_interface`].
        peer_interface: String,
        /// Required receive/transmit interface for an IPv6 link-local peer.
        /// Global IPv4/IPv6 sessions remain unscoped.
        scope_id: Option<u32>,
        destination: SocketAddr,
        strict: bool,
        /// RFC 5883 multihop encapsulation: selects the UDP/4784 socket pair
        /// and rejects packets that arrive through the other mode's socket.
        multihop: bool,
        last_tx: Option<Instant>,
        last_poll: Option<Instant>,
        /// Our local discriminator for this session (RFC 5880 §6.8.1) — held so
        /// it can be released back to the allocator and removed from the
        /// `by_discriminator` demux index when the session is torn down.
        local_discriminator: u32,
        /// Local diagnostic from the most recent state change — surfaced in
        /// `BfdStatus` so the operator surface (PR3) shows *why* a session is
        /// in its current state (detection timeout, `AdminDown`, ...).
        last_diagnostic: Diagnostic,
        /// Last transmit interval armed for this session (`None` once the
        /// FSM stops the Tx timer), retained across `admin_down_and_remove`
        /// to schedule the RFC 5880 §6.8.16 `AdminDown` linger without
        /// exposing session internals.
        tx_interval_us: Option<u64>,
        /// Local `DetectMult` advertised for this session, used to derive the
        /// remote's detection window for the linger.
        detect_mult: u8,
        /// `DesiredMinTx` carried by the last packet this actor successfully
        /// transmitted for the session, used to size the `AdminDown` linger
        /// from what the remote actually last saw.
        last_tx_desired_min_tx_us: Option<u32>,
        /// The remote's Required Min RX interval as of that same last
        /// successfully transmitted packet (RFC 5880 §6.8.4).
        last_tx_remote_min_rx_us: Option<u32>,
        /// Per-timer epoch; bumped on (re)arm/stop so stale heap entries are
        /// recognized and skipped when they pop.
        epochs: HashMap<TimerKind, u64>,
    }

    impl Entry {
        fn scope_permit(&self) -> Option<rustbgpd_transport::link::BfdPermit> {
            self.scope_owner
                .as_ref()
                .map(rustbgpd_transport::link::BfdPermit::new)
        }

        fn retire(&mut self) -> Vec<Action> {
            // Revoke even dequeued Up reports and already queued starts
            // before changing the FSM, not when publishing its actions.
            self.scope_owner = None;
            self.session.administratively_down()
        }

        fn retire_reassigned(&mut self) -> Vec<Action> {
            let mut stop = self.retire();
            stop.retain(|action| !matches!(action, Action::SendPacket(_)));
            stop
        }
    }

    #[derive(PartialEq, Eq)]
    enum SendOutcome {
        Sent,
        Dropped,
        Reassigned,
    }

    /// A removed session's repeated `AdminDown` transmission (RFC 5880
    /// §6.8.16). It reuses the actor timer heap and sends the captured packet
    /// until `end_at`, then is dropped.
    struct AdminDownLinger {
        packet: ControlPacket,
        peer_interface: String,
        destination: SocketAddr,
        multihop: bool,
        tx_interval_us: u64,
        end_at: Instant,
        generation: u64,
    }

    /// Runtime-local deadline target: either a session FSM timer or an
    /// `AdminDown` linger retransmission.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum DeadlineKind {
        Session(TimerKind),
        AdminDown,
    }

    /// A scheduled timer firing.
    #[derive(Debug, PartialEq, Eq)]
    struct Deadline {
        at: Instant,
        peer: IpAddr,
        kind: DeadlineKind,
        epoch: u64,
    }
    impl PartialOrd for Deadline {
        fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
            Some(self.cmp(other))
        }
    }
    impl Ord for Deadline {
        fn cmp(&self, other: &Self) -> std::cmp::Ordering {
            // The heap only cares about `at`; the remaining fields are
            // deterministic tie-breakers so the total order is consistent with
            // the derived `Eq` (Ord contract: `cmp == Equal` ⇔ `eq`), which
            // matters when several deadlines share the same `Instant`.
            self.at
                .cmp(&other.at)
                .then_with(|| self.epoch.cmp(&other.epoch))
                .then_with(|| self.peer.cmp(&other.peer))
                .then_with(|| kind_key(self.kind).cmp(&kind_key(other.kind)))
        }
    }

    /// Stable ordering key for `DeadlineKind` (whose session timer kind has no
    /// `Ord`), used only as a `Deadline` tie-breaker.
    fn kind_key(kind: DeadlineKind) -> u8 {
        match kind {
            DeadlineKind::Session(TimerKind::Tx) => 0,
            DeadlineKind::Session(TimerKind::Detect) => 1,
            DeadlineKind::AdminDown => 2,
        }
    }

    struct Actor {
        links: LinkStateFeed,
        /// `peer` metric values of every configured session, enabled or not.
        configured_peers: HashSet<String>,
        sessions: BTreeMap<IpAddr, Entry>,
        /// Removed sessions still transmitting `AdminDown` for the remote's
        /// detection time (RFC 5880 §6.8.16), keyed by peer so a replacement
        /// cancels them at once. Each linger has a unique generation stamped
        /// into its heap deadlines; stale deadlines are skipped when they fire.
        lingering: BTreeMap<IpAddr, AdminDownLinger>,
        /// Monotonic stamp for each new `AdminDown` linger, so deadlines left
        /// by a retired linger cannot match a replacement linger for the same
        /// peer.
        next_linger_generation: u64,
        /// Allocates unique non-zero local discriminators (RFC 5880 §6.8.1).
        /// Replaces an address hash, which could collide across peers.
        discriminators: DiscriminatorAllocator,
        /// Reverse index: our local discriminator → peer, for RFC 5880 §6.8.6
        /// demultiplexing (a packet's non-zero Your Discriminator selects the
        /// session, not the source address).
        by_discriminator: HashMap<u32, IpAddr>,
        timers: BinaryHeap<Reverse<Deadline>>,
        /// Transmit socket per family, opened at startup or installed from a
        /// successful reload preflight before its first session starts.
        tx_v4: Option<UdpSocket>,
        tx_v6: Option<UdpSocket>,
        /// Multihop transmit socket per family, same opening rule.
        multihop_tx_v4: Option<UdpSocket>,
        multihop_tx_v6: Option<UdpSocket>,
        /// Broadcast sink for session state transitions (ADR-0067 step 3b) —
        /// lossy, feeds the operator event stream.
        event_tx: broadcast::Sender<BfdRuntimeEvent>,
        /// Per-peer coalescing sink for session state changes consumed by
        /// `PeerManager` (ADR-0067 step 4 — BGP coupling).
        state_change_tx: BfdStateChangeSender,
        /// Simple deterministic PRNG for transmit jitter (RFC 5880 §6.8.7).
        jitter_state: u64,
    }

    /// The receive and transmit halves of one family's socket pair (`None`
    /// for an unopened family).
    type FamilyHalves = (Option<UdpSocket>, Option<UdpSocket>);

    /// Split one mode's per-family socket pairs into `(IPv4, IPv6)` halves.
    fn split_sockets(sockets: Option<RuntimeSockets>) -> (FamilyHalves, FamilyHalves) {
        let split = |family: Option<FamilySockets>| match family {
            Some(f) => (Some(f.rx), Some(f.tx)),
            None => (None, None),
        };
        match sockets {
            Some(RuntimeSockets { v4, v6 }) => (split(v4), split(v6)),
            None => ((None, None), (None, None)),
        }
    }

    /// Service one readable receive socket: read up to `RECV_BUDGET`
    /// datagrams, clear readiness only when the socket is fully drained, and
    /// feed each packet to the actor. `multihop` selects the RFC 5883
    /// receive rules (no TTL-255 requirement) and tags the packets so demux
    /// can refuse a session reached through the other mode's socket.
    fn service_rx(
        actor: &mut Actor,
        rx: &UdpSocket,
        multihop: bool,
        metrics: &BgpMetrics,
        status_tx: &watch::Sender<Vec<BfdStatus>>,
    ) {
        for packet in drain_ready(rx, multihop) {
            actor.on_packet(packet, metrics, status_tx);
        }
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "actor owns its runtime and independent input/output channels"
    )]
    async fn run(
        prepared: PreparedRuntime,
        mut desired_rx: watch::Receiver<BfdRuntimeConfig>,
        mut reload_rx: mpsc::Receiver<BfdReloadCommand>,
        metrics: &BgpMetrics,
        status_tx: &watch::Sender<Vec<BfdStatus>>,
        event_tx: &broadcast::Sender<BfdRuntimeEvent>,
        state_change_tx: &BfdStateChangeSender,
        shutdown: &CancellationToken,
        repeat_admin_down: &AtomicBool,
        links: LinkStateFeed,
    ) {
        let PreparedRuntime {
            single_hop,
            multihop,
        } = prepared;
        let ((mut rx_v4, tx_v4), (mut rx_v6, tx_v6)) = split_sockets(single_hop);
        let ((mut rx_mh_v4, tx_mh_v4), (mut rx_mh_v6, tx_mh_v6)) = split_sockets(multihop);
        let mut actor = Actor {
            links,
            configured_peers: HashSet::new(),
            sessions: BTreeMap::new(),
            lingering: BTreeMap::new(),
            next_linger_generation: 0,
            discriminators: DiscriminatorAllocator::new(),
            by_discriminator: HashMap::new(),
            timers: BinaryHeap::new(),
            tx_v4,
            tx_v6,
            multihop_tx_v4: tx_mh_v4,
            multihop_tx_v6: tx_mh_v6,
            event_tx: event_tx.clone(),
            state_change_tx: state_change_tx.clone(),
            jitter_state: 0x9E37_79B9_7F4A_7C15,
        };

        // Reconcile the initial desired set, then on every change. Bind the
        // clone before awaiting so the watch `Ref` guard isn't held across the
        // await point (it is not `Send`).
        let initial = desired_rx.borrow_and_update().clone();
        actor.reconcile(&initial, metrics, status_tx);
        info!(sessions = actor.sessions.len(), "BFD actor started");

        // `biased` + this arm order is the actor's starvation defense: shutdown
        // and desired-set changes always win, due timers beat pending packets
        // (a garbage flood must not delay detection timeouts), and a receive
        // turn reads at most `RECV_BUDGET` datagrams before the loop re-selects
        // (readiness is kept when the budget ran out, so a still-loaded
        // socket is picked up again on the very next turn). The receive
        // sockets share one unbiased arm (`next_readable`), so a sustained
        // flood on one of them cannot starve the others' sessions into a
        // Detect timeout.
        loop {
            let sleep = next_timer_sleep(&actor.timers);
            tokio::select! {
                biased;
                () = shutdown.cancelled() => break,
                Some(command) = reload_rx.recv() => {
                    // A timed-out caller can already have published a newer
                    // admin state. Drop its reserved sockets with the command.
                    if command.reply.is_closed() {
                        continue;
                    }
                    // Consume older publications only for a live command. If
                    // cancellation raced the borrow, replay the unseen value.
                    let changed = desired_rx.borrow_and_update().has_changed();
                    if command.reply.is_closed() {
                        if changed {
                            desired_rx.mark_changed();
                        }
                        continue;
                    }
                    if let Some(prepared) = command.prepared {
                        let ((v4, tx4), (v6, tx6)) = split_sockets(prepared.single_hop);
                        let ((mh4, mtx4), (mh6, mtx6)) = split_sockets(prepared.multihop);
                        if v4.is_some() { rx_v4 = v4; actor.tx_v4 = tx4; }
                        if v6.is_some() { rx_v6 = v6; actor.tx_v6 = tx6; }
                        if mh4.is_some() { rx_mh_v4 = mh4; actor.multihop_tx_v4 = mtx4; }
                        if mh6.is_some() { rx_mh_v6 = mh6; actor.multihop_tx_v6 = mtx6; }
                    }
                    actor.reconcile(&command.desired, metrics, status_tx);
                    let states = actor.sessions.values().map(|entry| {
                        state_change_tx.pending_state(entry.peer).unwrap_or(BfdStateChange {
                            scope_permit: entry.scope_permit(),
                            revision: entry.revision, peer: entry.peer,
                            state: entry.session.state(), diagnostic: entry.last_diagnostic,
                            remote_admin_down: entry.session.remote_admin_down(), previous: None,
                        })
                    }).collect();
                    let _ = command.reply.send(states);
                }
                changed = desired_rx.changed() => {
                    if changed.is_err() {
                        // The desired-set sender is gone (daemon shutting down).
                        break;
                    }
                    let desired = desired_rx.borrow_and_update().clone();
                    actor.reconcile(&desired, metrics, status_tx);
                }
                () = sleep => {
                    actor.fire_due_timers(metrics, status_tx);
                }
                (guard, multihop) = next_readable(
                    rx_v4.as_ref(), rx_v6.as_ref(), rx_mh_v4.as_ref(), rx_mh_v6.as_ref(),
                ) => {
                    if let Ok(rx) = guard {
                        service_rx(&mut actor, rx, multihop, metrics, status_tx);
                    }
                }
            }
        }
        let last = actor.drain(metrics, status_tx);
        if repeat_admin_down.load(Ordering::Acquire) {
            for _ in 1..FINAL_ADMIN_DOWN_COPIES {
                tokio::time::sleep(FINAL_ADMIN_DOWN_GAP).await;
                for (peer, interface, destination, multihop, packet) in &last {
                    actor.send_packet(*peer, interface, *destination, *multihop, packet, metrics);
                }
            }
        }
    }

    /// Await whichever receive socket is readable first, with the multihop
    /// flag of its mode. Unbiased on purpose: when several sockets are ready,
    /// `select!` starts polling at a random arm, so each gets a fair share of
    /// actor turns however hard any one of them is flooded.
    async fn next_readable<'a>(
        v4: Option<&'a UdpSocket>,
        v6: Option<&'a UdpSocket>,
        mh_v4: Option<&'a UdpSocket>,
        mh_v6: Option<&'a UdpSocket>,
    ) -> (std::io::Result<&'a UdpSocket>, bool) {
        tokio::select! {
            guard = readable_or_pending(v4) => (guard, false),
            guard = readable_or_pending(v6) => (guard, false),
            guard = readable_or_pending(mh_v4) => (guard, true),
            guard = readable_or_pending(mh_v6) => (guard, true),
        }
    }

    /// Await readability of a receive socket, or pend forever when the family
    /// was not opened (no configured session) — so an absent family simply
    /// never fires its `select!` arm.
    async fn readable_or_pending(rx: Option<&UdpSocket>) -> std::io::Result<&UdpSocket> {
        match rx {
            Some(socket) => socket.readable().await.map(|()| socket),
            None => std::future::pending().await,
        }
    }

    /// Read up to `RECV_BUDGET` datagrams from a readable socket. Readiness
    /// is cleared only when the socket is drained (the closure reports
    /// `WouldBlock`); a budget-limited read keeps it set so the next turn
    /// resumes reading.
    fn drain_ready(rx: &UdpSocket, multihop: bool) -> Vec<ReceivedPacket> {
        let mut pkts = Vec::new();
        let _ = rx.try_io(Interest::READABLE, || {
            let (read, drained) = drain_socket(rx.as_raw_fd(), RECV_BUDGET, multihop);
            pkts = read;
            if drained && !test_hold_ready(rx) {
                Err(std::io::ErrorKind::WouldBlock.into())
            } else {
                Ok(())
            }
        });
        pkts
    }

    /// Test seam: keep a drained receive socket bound to 0.0.0.0:3784 marked
    /// ready, standing in for a flood that outpaces the actor's reads. Only
    /// the flood tests bind that port in the test process, one at a time.
    #[cfg(test)]
    static HOLD_V4_READY: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

    #[cfg(test)]
    fn test_hold_ready(rx: &UdpSocket) -> bool {
        HOLD_V4_READY.load(std::sync::atomic::Ordering::Relaxed)
            && rx
                .local_addr()
                .is_ok_and(|a| a.is_ipv4() && a.port() == BFD_CONTROL_PORT)
    }

    #[cfg(not(test))]
    fn test_hold_ready(_rx: &UdpSocket) -> bool {
        false
    }

    impl Actor {
        fn start_session(&mut self, params: &BfdSessionParams, metrics: &BgpMetrics) {
            self.lingering.remove(&params.peer);
            // A unique, non-zero, random local discriminator (RFC 5880
            // §6.8.1), so a peer cannot guess another session's from its own.
            let discr = match self.discriminators.allocate(random_discriminator) {
                Ok(discr) => discr,
                Err(error) => {
                    warn!(
                        peer = %params.peer,
                        error = %error,
                        "skipping BFD session: local discriminator allocation failed"
                    );
                    return;
                }
            };
            let (session, actions) = match Session::new(SessionConfig {
                local_discriminator: discr,
                desired_min_tx_interval_us: params.desired_min_tx_us,
                required_min_rx_interval_us: params.required_min_rx_us,
                detect_mult: params.detect_mult,
            }) {
                Ok(pair) => pair,
                Err(e) => {
                    warn!(peer = %params.peer, error = %e, "skipping invalid BFD session");
                    self.discriminators.release(discr);
                    return;
                }
            };
            let entry = Entry {
                revision: params.revision,
                scope_owner: params.scope_id.map(|_| std::sync::Arc::new(())),
                session,
                peer: params.peer,
                peer_label: params.peer_label.clone(),
                peer_interface: params.peer_interface.clone(),
                scope_id: params.scope_id,
                destination: params.destination,
                strict: params.strict,
                multihop: params.multihop,
                last_tx: None,
                last_poll: None,
                local_discriminator: discr,
                last_diagnostic: Diagnostic::None,
                tx_interval_us: None,
                detect_mult: params.detect_mult.max(1),
                last_tx_desired_min_tx_us: None,
                last_tx_remote_min_rx_us: None,
                epochs: HashMap::new(),
            };
            self.by_discriminator.insert(discr, params.peer);
            self.sessions.insert(params.peer, entry);
            // Seed the up gauge at 0 so a session that never comes Up (peer
            // absent, TTL-blocked, misconfigured) still has an observable
            // `bfd_session_up{peer}=0` series, not a missing one.
            metrics.record_bfd_state(&params.peer_label, false, false);
            // Apply the session's initial actions (arms the slow tx timer).
            self.apply(params.peer, actions, metrics);
        }

        /// Reconcile running sessions toward the desired set (level-triggered):
        /// start missing enabled sessions, drain (`AdminDown` + remove) sessions
        /// no longer desired or now disabled, and refresh mutable metadata
        /// (`strict`) on the rest. A new configured revision replaces only that session.
        fn reconcile(
            &mut self,
            desired: &BfdRuntimeConfig,
            metrics: &BgpMetrics,
            status_tx: &watch::Sender<Vec<BfdStatus>>,
        ) {
            let wanted: BTreeMap<IpAddr, &BfdSessionParams> =
                desired.sessions.iter().map(|s| (s.peer, s)).collect();

            // Drain sessions no longer desired (absent or disabled).
            let stale: Vec<IpAddr> = self
                .sessions
                .keys()
                .copied()
                .filter(|peer| {
                    wanted.get(peer).is_none_or(|params| {
                        !params.enabled || self.sessions[peer].revision != params.revision
                    })
                })
                .collect();
            if !stale.is_empty() {
                for peer in stale {
                    let retired = wanted.get(&peer).is_some_and(|p| p.waits_for_interface());
                    self.admin_down_and_remove(peer, metrics, retired);
                }
                // Purge once before same-address replacements start: their timer
                // epochs begin at zero and must never match a retired deadline.
                // Keep an AdminDown linger deadline only while its entry exists.
                self.timers.retain(|Reverse(deadline)| match deadline.kind {
                    DeadlineKind::Session(_) => self.sessions.contains_key(&deadline.peer),
                    DeadlineKind::AdminDown => self.lingering.contains_key(&deadline.peer),
                });
            }

            // After the retired sessions' final transitions above: a value no
            // longer configured (a deleted member, or the old interface of a
            // moved one) loses its series.
            let configured: HashSet<_> = desired
                .sessions
                .iter()
                .map(|params| params.peer_label.clone())
                .collect();
            for peer_label in self.configured_peers.difference(&configured) {
                metrics.reap_bfd_series(peer_label);
            }
            self.configured_peers = configured;

            // Start missing sessions; refresh metadata on existing ones.
            for (peer, params) in wanted {
                if !params.enabled {
                    if params.waits_for_interface() {
                        self.lingering.remove(&peer);
                    }
                    continue;
                }
                if let Some(entry) = self.sessions.get_mut(&peer) {
                    entry.strict = params.strict;
                } else {
                    self.start_session(params, metrics);
                }
            }
            self.publish_status(status_tx);

            // Re-confirm each running session's current state to PeerManager as
            // an "ack" (previous=None), on the coupling channel only (not
            // the operator broadcast). This lets strict BGP coupling release a
            // withhold when an unchanged session stayed Up with no fresh
            // transition (startup registration, repeated enable, or
            // session-task crash replacement) without trusting cached state or
            // deadlocking. An actual disable→re-enable advances the revision
            // and restarts the session in Down, so strict waits for a fresh
            // handshake. The consumer treats an ack as non-failing:
            // re-confirming Up releases a withhold, while re-confirming strict
            // Down may withhold admission and stop a handshake in progress,
            // but it never tears an Established BGP session down.
            let acks: Vec<BfdStateChange> = self
                .sessions
                .values()
                .map(|e| BfdStateChange {
                    scope_permit: e.scope_permit(),
                    revision: e.revision,
                    peer: e.peer,
                    state: e.session.state(),
                    diagnostic: e.last_diagnostic,
                    remote_admin_down: e.session.remote_admin_down(),
                    previous: None,
                })
                .collect();
            for ack in acks {
                self.state_change_tx.send(ack);
            }
        }

        /// Ceiling on post-removal `AdminDown` linger duration (5 minutes).
        /// Unlike our receive timer, this can cut short the remote detection
        /// window recommended by RFC 5880 §6.8.16.
        /// Covers wire-maximum `DetectMult = 255` at the RFC 5880 §6.8.3 1 s
        /// slow rate (`255 s < 300 s`) while preventing an untrusted peer's
        /// `RequiredMinRx` (up to `u32::MAX` ≈ 71.58 min) or an extreme local
        /// profile from pinning removed-peer linger state for hours or days.
        const MAX_ADMIN_DOWN_LINGER_US: u64 = 300_000_000;

        /// Drain one session to `AdminDown` (RFC 5880 §6.8.16) and remove it
        /// from the active set. For a session in `Init` or `Up` with a live
        /// negotiated Tx timer, the remote's detection window is our
        /// `DetectMult` times max of our last transmitted `DesiredMinTx`, the
        /// `RequiredMinRx` cached from that packet, and the remote's current
        /// `RequiredMinRx` (a packet that raised it may not have been answered
        /// successfully yet); if no packet has been transmitted, fall back to
        /// the negotiated interval. The `AdminDown` packet repeats at the
        /// greater of the negotiated interval and the current remote
        /// `RequiredMinRx`, with normal jitter, until the window ends. If that
        /// window is no longer than one retry interval (for example
        /// `DetectMult` 1), extend it to two retry intervals so at least one
        /// retry can fit before the end. The resulting linger duration is
        /// capped at [`Self::MAX_ADMIN_DOWN_LINGER_US`] (5 minutes).
        fn admin_down_and_remove(&mut self, peer: IpAddr, metrics: &BgpMetrics, retired: bool) {
            let Some(entry) = self.sessions.get_mut(&peer) else {
                return;
            };
            let linger = if matches!(entry.session.state(), SessionState::Init | SessionState::Up) {
                entry.tx_interval_us.map(|tx_interval_us| {
                    let detect_mult = u64::from(entry.detect_mult.max(1));
                    let current_remote_min_rx_us = entry.session.remote_min_rx_interval_us();
                    let retry_us = tx_interval_us
                        .max(u64::from(current_remote_min_rx_us))
                        .max(1);
                    let window_us = match (
                        entry.last_tx_desired_min_tx_us,
                        entry.last_tx_remote_min_rx_us,
                    ) {
                        (Some(desired_min_tx_us), Some(remote_min_rx_us)) => u64::from(
                            desired_min_tx_us
                                .max(remote_min_rx_us)
                                .max(current_remote_min_rx_us),
                        ),
                        _ => retry_us,
                    };
                    let mut linger_us = detect_mult.saturating_mul(window_us);
                    if linger_us <= retry_us {
                        linger_us = retry_us.saturating_mul(2);
                    }
                    let linger_us = linger_us.min(Self::MAX_ADMIN_DOWN_LINGER_US);
                    (Duration::from_micros(linger_us), retry_us)
                })
            } else {
                None
            };
            let mut actions = entry.retire();
            // Send the final packet separately: reassignment cancels the entire
            // linger window, whereas a dropped datagram still needs retries.
            let packet = actions
                .extract_if(.., |a| matches!(a, Action::SendPacket(_)))
                .next();
            self.apply(peer, actions, metrics);
            let entry = self
                .sessions
                .remove(&peer)
                .expect("draining a live session");
            self.by_discriminator.remove(&entry.local_discriminator);
            self.discriminators.release(entry.local_discriminator);
            let Some(Action::SendPacket(packet)) = packet else {
                return;
            };
            let destination = entry.destination;
            let multihop = entry.multihop;
            let interface = entry.peer_interface;
            if retired
                || self.send_packet(peer, &interface, destination, multihop, &packet, metrics)
                    == SendOutcome::Reassigned
            {
                return;
            }
            if let Some((duration, tx_interval_us)) = linger {
                let now = Instant::now();
                self.next_linger_generation = self.next_linger_generation.wrapping_add(1);
                let generation = self.next_linger_generation;
                self.lingering.insert(
                    peer,
                    AdminDownLinger {
                        peer_interface: interface,
                        packet,
                        destination,
                        multihop,
                        tx_interval_us,
                        end_at: now + duration,
                        generation,
                    },
                );
                self.schedule_linger(peer, now);
            }
        }

        fn on_packet(
            &mut self,
            packet: ReceivedPacket,
            metrics: &BgpMetrics,
            status_tx: &watch::Sender<Vec<BfdStatus>>,
        ) {
            let ReceivedPacket {
                src,
                ifindex,
                multihop,
                packet: pkt,
                ..
            } = packet;
            let Some(peer) = scoped_demux_target(
                &self.by_discriminator,
                src,
                pkt.your_discriminator,
                ifindex,
                |candidate| self.sessions.get(&candidate).map(|entry| entry.scope_id),
            ) else {
                debug!(
                    peer = %src,
                    received_scope = ?ifindex,
                    your_discriminator = pkt.your_discriminator,
                    "BFD packet not matched to a session and interface scope; ignoring"
                );
                return;
            };
            let Some(entry) = self.sessions.get_mut(&peer) else {
                return;
            };
            // A session is single-hop or multihop, never both: a packet that
            // reached it through the other mode's socket (and therefore the
            // other mode's receive rules) is not this session's traffic.
            if entry.multihop != multihop {
                debug!(
                    %peer,
                    session_multihop = entry.multihop,
                    packet_multihop = multihop,
                    "BFD packet arrived through the other encapsulation mode's socket; ignoring"
                );
                return;
            }
            if pkt.your_discriminator == 0
                && !entry
                    .session
                    .admits_zero_your_discriminator(pkt.my_discriminator)
            {
                debug!(
                    %peer,
                    state = ?entry.session.state(),
                    my_discriminator = pkt.my_discriminator,
                    "BFD packet with zero Your Discriminator selected only by source; ignoring"
                );
                return;
            }
            let before_state = entry.session.state();
            let before_remote_admin_down = entry.session.remote_admin_down();
            let actions = entry.session.handle(Event::PacketReceived(pkt));
            let changed = operator_status_changed(
                before_state,
                before_remote_admin_down,
                entry.session.state(),
                entry.session.remote_admin_down(),
            );
            let retired = self.apply(peer, actions, metrics);
            if changed || retired {
                self.publish_status(status_tx);
            }
        }

        fn fire_due_timers(
            &mut self,
            metrics: &BgpMetrics,
            status_tx: &watch::Sender<Vec<BfdStatus>>,
        ) {
            let now = Instant::now();
            let mut any_change = false;
            while let Some(Reverse(d)) = self.timers.peek() {
                if d.at > now {
                    break;
                }
                let Some(Reverse(d)) = self.timers.pop() else {
                    break;
                };
                match d.kind {
                    DeadlineKind::Session(kind) => {
                        // Skip stale (cancelled or superseded) timers.
                        let Some(entry) = self.sessions.get_mut(&d.peer) else {
                            continue;
                        };
                        if entry.epochs.get(&kind).copied() != Some(d.epoch) {
                            continue;
                        }
                        let before = entry.session.state();
                        let event = match kind {
                            TimerKind::Tx => Event::TxTimerExpires {
                                since_last_poll: entry
                                    .last_poll
                                    .map(|sent| now.duration_since(sent)),
                            },
                            TimerKind::Detect => Event::DetectTimerExpires,
                        };
                        let actions = entry.session.handle(event);
                        if entry.session.state() != before {
                            any_change = true;
                        }
                        any_change |= self.apply(d.peer, actions, metrics);
                    }
                    DeadlineKind::AdminDown => {
                        let Some(linger) = self.lingering.get(&d.peer) else {
                            continue;
                        };
                        if linger.generation != d.epoch {
                            continue;
                        }
                        if now >= linger.end_at {
                            self.lingering.remove(&d.peer);
                            continue;
                        }
                        if self.send_packet(
                            d.peer,
                            &linger.peer_interface,
                            linger.destination,
                            linger.multihop,
                            &linger.packet,
                            metrics,
                        ) == SendOutcome::Reassigned
                        {
                            self.lingering.remove(&d.peer);
                            continue;
                        }
                        self.schedule_linger(d.peer, now);
                    }
                }
            }
            if any_change {
                self.publish_status(status_tx);
            }
        }

        /// Arm the next `AdminDown` retransmission for `peer`, dropping the
        /// linger entry immediately once no further retry fits before `end_at`.
        fn schedule_linger(&mut self, peer: IpAddr, now: Instant) {
            let (tx_interval_us, end_at, generation) = {
                let Some(linger) = self.lingering.get(&peer) else {
                    return;
                };
                (linger.tx_interval_us, linger.end_at, linger.generation)
            };
            let interval = self.timer_interval(TimerKind::Tx, tx_interval_us);
            let at = now + interval;
            if at >= end_at {
                self.lingering.remove(&peer);
                return;
            }
            self.timers.push(Reverse(Deadline {
                at,
                peer,
                kind: DeadlineKind::AdminDown,
                epoch: generation,
            }));
        }

        /// A full socket drops just this datagram. Always apply the remaining
        /// actions, including the timer that schedules the next transmission.
        /// Returns whether a send retired the session on a reassigned index.
        fn apply(&mut self, peer: IpAddr, actions: Vec<Action>, metrics: &BgpMetrics) -> bool {
            let retired = self.apply_actions(peer, actions, metrics);
            if retired {
                // Stop both timers after this batch's re-arms. Report local
                // AdminDown to the manager, but never send it on the lost link.
                let stop = self
                    .sessions
                    .get_mut(&peer)
                    .expect("active sender")
                    .retire_reassigned();
                self.apply_actions(peer, stop, metrics);
            }
            retired
        }

        fn apply_actions(
            &mut self,
            peer: IpAddr,
            actions: Vec<Action>,
            metrics: &BgpMetrics,
        ) -> bool {
            let mut retired = false;
            for action in actions {
                match action {
                    Action::SendPacket(pkt) => {
                        if !retired {
                            retired = self.send(peer, &pkt, metrics) == SendOutcome::Reassigned;
                        }
                    }
                    Action::StartTimer { kind, interval_us } => {
                        if let Some(entry) = self.sessions.get_mut(&peer) {
                            // A changed interval counts from the last successful
                            // send, including a Final just sent in this batch.
                            // Ordinary re-arms (even after a drop) count from
                            // now, so a blocked socket cannot spin on an overdue timer.
                            let now = Instant::now();
                            let mut base = now;
                            if kind == TimerKind::Tx
                                && entry.tx_interval_us.replace(interval_us) != Some(interval_us)
                            {
                                base = entry.last_tx.unwrap_or(base);
                            }
                            let epoch = entry.epochs.entry(kind).or_insert(0);
                            *epoch += 1;
                            let epoch = *epoch;
                            let interval = self.timer_interval(kind, interval_us);
                            self.timers.push(Reverse(Deadline {
                                at: (base + interval).max(now),
                                peer,
                                kind: DeadlineKind::Session(kind),
                                epoch,
                            }));
                            self.compact_timers();
                        }
                    }
                    Action::StopTimer { kind } => {
                        if let Some(entry) = self.sessions.get_mut(&peer) {
                            if kind == TimerKind::Tx {
                                entry.tx_interval_us = None;
                            }
                            *entry.epochs.entry(kind).or_insert(0) += 1;
                        }
                    }
                    Action::StateChanged {
                        old,
                        new,
                        diagnostic,
                    } => {
                        let mut remote_admin_down = false;
                        if let Some(entry) = self.sessions.get_mut(&peer) {
                            entry.last_diagnostic = diagnostic;
                            remote_admin_down = entry.session.remote_admin_down();
                        }
                        // `old == new` is a coupling-level re-report (the remote
                        // went into AdminDown while the local state
                        // stayed put, RFC 5882 §4.1/§4.2): it goes only to the
                        // coupling channel — the operator event stream and the
                        // up/down metrics describe real transitions.
                        if old == new {
                            info!(peer = %peer, state = ?new, remote_admin_down,
                                "BFD remote AdminDown flip without local transition");
                        } else {
                            info!(peer = %peer, ?old, ?new, ?diagnostic, "BFD state change");
                            let (peer_label, peer_interface) =
                                self.sessions.get(&peer).map_or_else(
                                    || (peer.to_string(), String::new()),
                                    |entry| {
                                        (entry.peer_label.clone(), entry.peer_interface.clone())
                                    },
                                );
                            metrics.record_bfd_state(
                                &peer_label,
                                new == SessionState::Up,
                                old == SessionState::Up,
                            );
                            // Broadcast for the unified event stream (ADR-0067
                            // step 3b). `send` errors only when there are no
                            // subscribers — expected and ignorable.
                            let _ = self.event_tx.send(BfdRuntimeEvent {
                                peer,
                                peer_interface,
                                old_state: old,
                                new_state: new,
                                diagnostic,
                                timestamp_unix_ms: rustbgpd_rib::event::unix_time_ms_now(),
                            });
                        }
                        // Notify PeerManager for BGP coupling (step 4), on the
                        // per-peer coalescing channel. A real transition
                        // (previous=Some(old)): the consumer may tear BGP down
                        // on a genuine Down, not just release.
                        self.state_change_tx.send(BfdStateChange {
                            scope_permit: self.sessions[&peer].scope_permit(),
                            revision: self.sessions[&peer].revision,
                            peer,
                            state: new,
                            diagnostic,
                            remote_admin_down,
                            previous: Some(old),
                        });
                    }
                }
            }
            retired
        }

        /// Apply jitter to transmit timers (RFC 5880 §6.8.7: 0–25% reduction).
        /// Every received packet re-arms the detect timer, and a superseded
        /// deadline otherwise stays queued until it is due. Once superseded
        /// entries could outnumber the live ones (at most one per session and
        /// timer kind), drop them, so the heap stays within
        /// `4 × sessions + 64` under any packet rate at amortized O(1) per push.
        fn compact_timers(&mut self) {
            let live = self.sessions.len() + self.lingering.len();
            if self.timers.len() <= 4 * live + 64 {
                return;
            }
            let sessions = &self.sessions;
            let lingering = &self.lingering;
            self.timers.retain(|Reverse(deadline)| match deadline.kind {
                DeadlineKind::Session(kind) => sessions
                    .get(&deadline.peer)
                    .is_some_and(|entry| entry.epochs.get(&kind) == Some(&deadline.epoch)),
                DeadlineKind::AdminDown => lingering
                    .get(&deadline.peer)
                    .is_some_and(|linger| linger.generation == deadline.epoch),
            });
        }

        fn timer_interval(&mut self, kind: TimerKind, interval_us: u64) -> Duration {
            let micros = match kind {
                TimerKind::Detect => interval_us,
                TimerKind::Tx => {
                    // xorshift then reduce by 0..25%.
                    self.jitter_state ^= self.jitter_state << 13;
                    self.jitter_state ^= self.jitter_state >> 7;
                    self.jitter_state ^= self.jitter_state << 17;
                    let reduction = self.jitter_state % 26; // 0..=25
                    interval_us * (100 - reduction) / 100
                }
            };
            Duration::from_micros(micros.max(1))
        }

        fn send(&mut self, peer: IpAddr, pkt: &ControlPacket, metrics: &BgpMetrics) -> SendOutcome {
            let Some(entry) = self.sessions.get(&peer) else {
                return SendOutcome::Dropped;
            };
            let outcome = self.send_packet(
                peer,
                &entry.peer_interface,
                entry.destination,
                entry.multihop,
                pkt,
                metrics,
            );
            if outcome == SendOutcome::Sent {
                let entry = self
                    .sessions
                    .get_mut(&peer)
                    .expect("sending for a live session");
                entry.last_tx = Some(Instant::now());
                if pkt.poll {
                    entry.last_poll = entry.last_tx;
                    entry.session.poll_sent();
                }
                entry.last_tx_desired_min_tx_us = Some(pkt.desired_min_tx_interval);
                entry.last_tx_remote_min_rx_us = Some(entry.session.remote_min_rx_interval_us());
            }
            outcome
        }

        fn send_packet(
            &self,
            peer: IpAddr,
            interface: &str,
            destination: SocketAddr,
            multihop: bool,
            pkt: &ControlPacket,
            metrics: &BgpMetrics,
        ) -> SendOutcome {
            // The monitor may already know about a rename before the manager
            // processes it. This also covers retries and the final shutdown send.
            if let SocketAddr::V6(addr) = destination
                && addr.scope_id() != 0
                && self.links.scope_reassigned(interface, addr.scope_id())
            {
                return SendOutcome::Reassigned;
            }
            let socket = match (multihop, destination.is_ipv4()) {
                (false, true) => &self.tx_v4,
                (false, false) => &self.tx_v6,
                (true, true) => &self.multihop_tx_v4,
                (true, false) => &self.multihop_tx_v6,
            };
            let Some(socket) = socket else {
                warn!(%peer, multihop, "BFD transmit skipped: no socket for the peer's address family");
                return SendOutcome::Dropped;
            };
            // The same actor owns both families, both modes and all timers.
            // Never wait for one socket to become writable.
            if let Err(error) = socket.try_send_to(&pkt.encode(), destination) {
                metrics.record_bfd_transmit_drop();
                debug!(%peer, %error, "BFD transmit failed");
                return SendOutcome::Dropped;
            }
            SendOutcome::Sent
        }

        /// Returns each active session's final packet with where it went.
        fn drain(
            &mut self,
            metrics: &BgpMetrics,
            status_tx: &watch::Sender<Vec<BfdStatus>>,
        ) -> Vec<(IpAddr, String, SocketAddr, bool, ControlPacket)> {
            let peers: Vec<IpAddr> = self.sessions.keys().copied().collect();
            let mut last = Vec::new();
            for peer in peers {
                let Some(entry) = self.sessions.get_mut(&peer) else {
                    continue;
                };
                let actions = entry.retire();
                if let Some(packet) = actions.iter().find_map(|action| match action {
                    Action::SendPacket(packet) => Some(packet.clone()),
                    _ => None,
                }) {
                    let interface = entry.peer_interface.clone();
                    last.push((peer, interface, entry.destination, entry.multihop, packet));
                }
                self.apply(peer, actions, metrics);
            }
            // Daemon shutdown keeps today's bounded behavior: one final
            // AdminDown for active sessions and each lingering session, then
            // stop without waiting out a detection time.
            for (peer, linger) in std::mem::take(&mut self.lingering) {
                self.send_packet(
                    peer,
                    &linger.peer_interface,
                    linger.destination,
                    linger.multihop,
                    &linger.packet,
                    metrics,
                );
            }
            self.timers
                .retain(|Reverse(deadline)| deadline.kind != DeadlineKind::AdminDown);
            // Clear status — the actor is gone.
            let _ = status_tx.send(Vec::new());
            info!("BFD actor drained");
            last
        }

        fn publish_status(&self, status_tx: &watch::Sender<Vec<BfdStatus>>) {
            let statuses: Vec<BfdStatus> = self
                .sessions
                .values()
                .map(|e| BfdStatus {
                    peer: e.peer,
                    peer_interface: e.peer_interface.clone(),
                    state: e.session.state(),
                    diagnostic: e.last_diagnostic,
                    strict: e.strict,
                    remote_admin_down: e.session.remote_admin_down(),
                    multihop: e.multihop,
                })
                .collect();
            let _ = status_tx.send(statuses);
        }
    }

    /// Enforce receive-interface identity for any packet involving a
    /// link-local address. This gate runs after selecting the candidate session
    /// but before the packet reaches its FSM, so neither zero-discriminator
    /// bootstrap nor non-zero discriminator demux can bypass scope.
    fn receive_scope_matches(
        src: IpAddr,
        peer: IpAddr,
        expected_scope: Option<u32>,
        received_scope: Option<u32>,
    ) -> bool {
        if super::is_ipv6_link_local(src) || super::is_ipv6_link_local(peer) {
            expected_scope.is_some() && expected_scope == received_scope
        } else {
            true
        }
    }

    fn scoped_demux_target(
        by_discriminator: &HashMap<u32, IpAddr>,
        src: IpAddr,
        your_discriminator: u32,
        received_scope: Option<u32>,
        session_scope: impl Fn(IpAddr) -> Option<Option<u32>>,
    ) -> Option<IpAddr> {
        let source_exists = session_scope(src).is_some();
        let peer = demux_target(by_discriminator, src, your_discriminator, source_exists)?;
        let expected_scope = session_scope(peer)?;
        receive_scope_matches(src, peer, expected_scope, received_scope).then_some(peer)
    }

    fn next_timer_sleep(timers: &BinaryHeap<Reverse<Deadline>>) -> tokio::time::Sleep {
        match timers.peek() {
            Some(Reverse(d)) => tokio::time::sleep_until(d.at),
            // No timer pending: park on a long sleep until a packet or
            // shutdown wakes the select! loop and rebuilds the timer set.
            None => tokio::time::sleep(Duration::from_hours(1)),
        }
    }

    /// Outcome of one `recvmsg`.
    pub(super) enum Recv {
        /// A valid control packet from `(source IP)`.
        Packet(ReceivedPacket),
        /// A datagram was received but dropped (bad TTL, address, or decode).
        Discard,
        /// Nothing more to read (would-block or error).
        Done,
    }

    pub(super) struct ReceivedPacket {
        pub(super) src: IpAddr,
        pub(super) ifindex: Option<u32>,
        /// Which socket (mode) delivered the datagram.
        pub(super) multihop: bool,
        /// Received TTL / Hop Limit from ancillary data, when reported. The
        /// actor only gates on it (above); the netns tests read it to prove
        /// multihop transmit TTL 255 reaches the wire.
        #[cfg(test)]
        pub(super) ttl: Option<i32>,
        pub(super) packet: ControlPacket,
    }

    /// Read up to `budget` datagrams from a non-blocking RX socket, validating
    /// the TTL/Hop-Limit-255 requirement (RFC 5881; skipped for a `multihop`
    /// socket per RFC 5883) via ancillary data and decoding each into a
    /// `(source IP, ControlPacket)`. Every `recvmsg` (including discarded
    /// datagrams) counts against the budget, so a garbage flood is bounded
    /// exactly like a valid one. Returns the packets and whether the socket
    /// was fully drained (`false` = budget exhausted with data possibly still
    /// queued — the caller must keep the socket marked ready and come back).
    fn drain_socket(fd: i32, budget: usize, multihop: bool) -> (Vec<ReceivedPacket>, bool) {
        let mut out = Vec::new();
        for _ in 0..budget {
            match recv_one(fd, multihop) {
                Recv::Packet(packet) => out.push(packet),
                Recv::Discard => {}
                Recv::Done => return (out, true),
            }
        }
        (out, false)
    }

    pub(super) fn recv_one(fd: i32, multihop: bool) -> Recv {
        let mut buf = [0u8; 256];
        let mut iov = [IoSliceMut::new(&mut buf)];
        let mut cmsg = nix::cmsg_space!([u8; 256]);
        // Any recv error (incl. EWOULDBLOCK/EAGAIN) means stop reading.
        let Ok(msg) = recvmsg::<nix::sys::socket::SockaddrStorage>(
            fd,
            &mut iov,
            Some(&mut cmsg),
            MsgFlags::empty(),
        ) else {
            return Recv::Done;
        };
        let mut ttl: Option<i32> = None;
        let mut ifindex: Option<u32> = None;
        if let Ok(cmsgs) = msg.cmsgs() {
            for c in cmsgs {
                match c {
                    ControlMessageOwned::Ipv4Ttl(t) | ControlMessageOwned::Ipv6HopLimit(t) => {
                        ttl = Some(t);
                    }
                    ControlMessageOwned::Ipv6PacketInfo(info) => {
                        ifindex = Some(info.ipi6_ifindex);
                    }
                    _ => {}
                }
            }
        }
        // RFC 5881 §5: single-hop control packets must arrive with TTL/Hop
        // Limit 255, else be discarded. RFC 5883 packets have crossed routers,
        // so the multihop socket applies no TTL requirement (§5 leaves any
        // GTSM-style bound to the operator; none is configured here).
        if !multihop && ttl != Some(255) {
            return Recv::Discard;
        }
        let Some((src, src_port)) = msg.address.and_then(socket_ip_port) else {
            return Recv::Discard;
        };
        // RFC 5881 §4 / RFC 5883 §5: the source port MUST be in
        // 49152..=65535. The range's upper bound is the u16 ceiling, so only
        // the lower bound needs checking. Defense-in-depth alongside the
        // exact-TTL check and discriminator demux.
        if src_port < BFD_SRC_PORT_MIN {
            tracing::debug!(
                %src,
                src_port,
                "discarding BFD control packet with out-of-range source port (RFC 5881 §4)"
            );
            return Recv::Discard;
        }
        let n = msg.bytes;
        match ControlPacket::decode(&buf[..n]) {
            Ok(packet) => Recv::Packet(ReceivedPacket {
                src,
                ifindex,
                multihop,
                #[cfg(test)]
                ttl,
                packet,
            }),
            Err(_) => Recv::Discard,
        }
    }

    fn socket_ip_port(addr: nix::sys::socket::SockaddrStorage) -> Option<(IpAddr, u16)> {
        if let Some(v4) = addr.as_sockaddr_in() {
            return Some((IpAddr::V4(v4.ip()), v4.port()));
        }
        if let Some(v6) = addr.as_sockaddr_in6() {
            return Some((IpAddr::V6(v6.ip()), v6.port()));
        }
        None
    }

    fn rx_socket(v6: bool, port: u16) -> std::io::Result<std::net::UdpSocket> {
        rx_socket_with(v6, port, enable_recv_ttl)
    }

    fn rx_socket_with(
        v6: bool,
        port: u16,
        recv_ttl_enabler: impl FnOnce(i32, bool) -> std::io::Result<()>,
    ) -> std::io::Result<std::net::UdpSocket> {
        let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        socket.set_reuse_address(true)?;
        let bind: SocketAddr = if v6 {
            SocketAddr::new(IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED), port)
        } else {
            SocketAddr::new(IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED), port)
        };
        if v6 {
            socket.set_only_v6(true)?;
        }
        socket.bind(&bind.into()).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("failed to bind BFD receive socket {bind}: {error}"),
            )
        })?;
        socket.set_nonblocking(true)?;
        let (family, option) = if v6 {
            ("IPv6", "IPV6_RECVHOPLIMIT")
        } else {
            ("IPv4", "IP_RECVTTL")
        };
        recv_ttl_enabler(socket.as_raw_fd(), v6).map_err(|error| {
            std::io::Error::new(
                error.kind(),
                format!("failed to enable {option} on {family} BFD receive socket {bind}: {error}"),
            )
        })?;
        if v6 {
            nix::sys::socket::setsockopt(
                &socket,
                nix::sys::socket::sockopt::Ipv6RecvPacketInfo,
                &true,
            )
            .map_err(|error| {
                std::io::Error::new(
                    std::io::Error::from(error).kind(),
                    format!(
                        "failed to enable IPV6_RECVPKTINFO on IPv6 BFD receive socket {bind}: {error}"
                    ),
                )
            })?;
        }
        Ok(socket.into())
    }

    /// RFC 5881 §4: single-hop BFD control packets MUST use a source port in
    /// 49152..=65535.
    const BFD_SRC_PORT_MIN: u16 = 49152;
    const BFD_SRC_PORT_MAX: u16 = 65535;

    // DSCP CS6 with both ECN bits clear, as on BGP sockets.
    const NETWORK_CONTROL: u32 = 0xC0;

    pub(super) fn tx_socket(
        v6: bool,
        source: Option<IpAddr>,
    ) -> std::io::Result<std::net::UdpSocket> {
        let domain = if v6 { Domain::IPV6 } else { Domain::IPV4 };
        let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
        let marking = if v6 {
            socket.set_only_v6(true)?;
            socket.set_unicast_hops_v6(255)?;
            socket.set_tclass_v6(NETWORK_CONTROL)
        } else {
            socket.set_ttl_v4(255)?;
            socket.set_tos_v4(NETWORK_CONTROL)
        };
        if let Err(error) = marking {
            debug!(v6, %error, "could not set the BFD network control traffic class (CS6)");
        }
        bind_source_port(&socket, v6, source)?;
        socket.set_nonblocking(true)?;
        Ok(socket.into())
    }

    /// Bind the transmit socket to a free port inside the RFC 5881 §4 source
    /// range. `bind(port 0)` would let the OS pick from the ephemeral range
    /// (Linux: ≥ 32768), which can fall below 49152 and break strict interop;
    /// scan the range from a per-process pseudo-random offset and bind the
    /// first free port instead.
    fn bind_source_port(socket: &Socket, v6: bool, source: Option<IpAddr>) -> std::io::Result<()> {
        let span = BFD_SRC_PORT_MAX - BFD_SRC_PORT_MIN; // 16383
        // Pseudo-random start within the range, derived from the PID.
        let start = u16::try_from(std::process::id() % u32::from(span + 1)).unwrap_or(0);
        let bind_address = source.unwrap_or({
            if v6 {
                IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED)
            } else {
                IpAddr::V4(std::net::Ipv4Addr::UNSPECIFIED)
            }
        });
        let mut first_error = None;
        for i in 0..=span {
            let port = BFD_SRC_PORT_MIN + (start + i) % (span + 1);
            match socket.bind(&SocketAddr::new(bind_address, port).into()) {
                Ok(()) => return Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::AddrInUse => {}
                Err(error) => {
                    first_error.get_or_insert(error);
                    break;
                }
            }
        }
        if let Some(error) = first_error {
            return Err(std::io::Error::new(
                error.kind(),
                format!("failed to bind BFD transmit source {bind_address}: {error}"),
            ));
        }
        Err(std::io::Error::new(
            std::io::ErrorKind::AddrInUse,
            "no free BFD source port in 49152..=65535",
        ))
    }

    // Raw setsockopt: socket2 / the safe wrappers don't expose IP_RECVTTL /
    // IPV6_RECVHOPLIMIT. The call is a textbook c_int option set on an owned fd.
    #[allow(
        unsafe_code,
        reason = "BFD receive TTL requires the raw Linux socket-option ABI"
    )]
    pub(super) fn enable_recv_ttl(fd: i32, v6: bool) -> std::io::Result<()> {
        let on: libc::c_int = 1;
        let (level, opt) = if v6 {
            (libc::IPPROTO_IPV6, libc::IPV6_RECVHOPLIMIT)
        } else {
            (libc::IPPROTO_IP, libc::IP_RECVTTL)
        };
        let optlen =
            libc::socklen_t::try_from(std::mem::size_of::<libc::c_int>()).map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "c_int size does not fit socklen_t",
                )
            })?;
        // SAFETY: `fd` is a valid socket fd we own; `&on` points to a live
        // c_int of the declared length for the option's lifetime.
        let ret =
            unsafe { libc::setsockopt(fd, level, opt, std::ptr::addr_of!(on).cast(), optlen) };
        if ret == 0 {
            Ok(())
        } else {
            Err(std::io::Error::last_os_error())
        }
    }

    #[cfg(test)]
    pub(super) mod unit {
        use super::{
            BFD_SRC_PORT_MIN, Deadline, DeadlineKind, FamilySockets, enable_recv_ttl, kind_key,
            prepare_runtime_sockets, rx_socket_with, scoped_demux_target, tx_socket,
        };
        use rustbgpd_bfd::{ControlPacket, Diagnostic, SessionState, TimerKind};
        use std::collections::HashMap;
        use std::net::{IpAddr, SocketAddr, SocketAddrV6};
        use std::os::fd::AsRawFd;
        use tokio::time::Instant;

        /// Open a real loopback socket pair for one family on ephemeral ports
        /// (never the BFD control port — these tests must not collide with a
        /// running daemon or each other).
        fn loopback_family_sockets(v6: bool) -> std::io::Result<FamilySockets> {
            let addr = if v6 { "[::1]:0" } else { "127.0.0.1:0" };
            let rx = std::net::UdpSocket::bind(addr)?;
            rx.set_nonblocking(true)?;
            let tx = std::net::UdpSocket::bind(addr)?;
            tx.set_nonblocking(true)?;
            Ok(FamilySockets {
                rx: tokio::net::UdpSocket::from_std(rx)?,
                tx: tokio::net::UdpSocket::from_std(tx)?,
            })
        }

        /// Current-thread runtime whose reactor backs `UdpSocket`
        /// registration in the tests that open real sockets.
        fn io_runtime() -> tokio::runtime::Runtime {
            tokio::runtime::Builder::new_current_thread()
                .enable_io()
                .build()
                .expect("build runtime")
        }

        fn deadline(at: Instant, peer: &str, kind: TimerKind, epoch: u64) -> Deadline {
            Deadline {
                at,
                peer: peer.parse::<IpAddr>().unwrap(),
                kind: DeadlineKind::Session(kind),
                epoch,
            }
        }

        fn reload_params(peer: &str, revision: u64) -> super::BfdSessionParams {
            let peer: IpAddr = peer.parse().unwrap();
            super::BfdSessionParams {
                revision,
                peer,
                peer_label: peer.to_string(),
                peer_interface: String::new(),
                scope_id: None,
                destination: SocketAddr::new(peer, 9),
                desired_min_tx_us: 300_000,
                required_min_rx_us: 300_000,
                detect_mult: 3,
                strict: false,
                enabled: true,
                multihop: false,
                source: None,
            }
        }

        #[tokio::test]
        #[expect(
            clippy::too_many_lines,
            reason = "exercise replacement, disable, detach, and re-add against the same actor and metric history"
        )]
        async fn bfd_reload_replaces_one_session_and_retires_its_timers() {
            use super::*;
            let metrics = BgpMetrics::new();
            let (status_tx, _) = watch::channel(Vec::new());
            let (event_tx, _) = broadcast::channel(8);
            let (state_change_tx, mut state_rx) = super::super::state_change_channel();
            let mut actor = Actor {
                links: LinkStateFeed::default(),
                configured_peers: HashSet::new(),
                sessions: BTreeMap::new(),
                lingering: BTreeMap::new(),
                next_linger_generation: 0,
                discriminators: DiscriminatorAllocator::new(),
                by_discriminator: HashMap::new(),
                timers: BinaryHeap::new(),
                tx_v4: None,
                tx_v6: None,
                multihop_tx_v4: None,
                multihop_tx_v6: None,
                event_tx,
                state_change_tx,
                jitter_state: 1,
            };
            let first = reload_params("127.0.0.2", 1);
            let unaffected = reload_params("127.0.0.3", 1);
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: vec![first.clone(), unaffected.clone()],
                },
                &metrics,
                &status_tx,
            );
            // Both running sessions' reconcile acks are level reports: they
            // carry no previous state (release-only) even though they name a
            // current Down/Up level.
            let first_ack = state_rx.recv().await.expect("first session ack");
            assert_eq!((first_ack.peer, first_ack.revision), (first.peer, 1));
            assert_eq!(first_ack.previous, None, "reconcile ack is a level report");
            let unaffected_ack = state_rx.recv().await.expect("unaffected session ack");
            assert_eq!(unaffected_ack.peer, unaffected.peer);
            assert_eq!(unaffected_ack.previous, None);

            let discriminator = actor.sessions[&unaffected.peer].local_discriminator;
            let stale_at = Instant::now();
            actor.timers.push(Reverse(Deadline {
                at: stale_at,
                peer: first.peer,
                kind: DeadlineKind::Session(TimerKind::Detect),
                epoch: 1,
            }));
            let mut replacement = first;
            replacement.revision = 2;
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: vec![replacement.clone(), unaffected.clone()],
                },
                &metrics,
                &status_tx,
            );
            assert_eq!(
                actor.sessions[&unaffected.peer].local_discriminator,
                discriminator
            );
            assert_eq!(actor.sessions[&replacement.peer].revision, 2);
            assert!(
                actor
                    .timers
                    .iter()
                    .all(|timer| timer.0.peer != replacement.peer || timer.0.at > stale_at)
            );
            let change = state_rx.recv().await.unwrap();
            assert_eq!(change.peer, replacement.peer);
            assert_eq!(change.revision, 2);
            assert!(
                change.previous.is_none(),
                "retired AdminDown must not taint replacement bootstrap"
            );
            let has_series = || {
                use prometheus::Encoder;
                let mut bytes = Vec::new();
                prometheus::TextEncoder::new()
                    .encode(&metrics.registry().gather(), &mut bytes)
                    .unwrap();
                String::from_utf8(bytes)
                    .unwrap()
                    .contains("bfd_session_up{peer=\"127.0.0.2\"}")
            };
            replacement.enabled = false;
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: vec![replacement.clone(), unaffected.clone()],
                },
                &metrics,
                &status_tx,
            );
            assert!(
                has_series(),
                "admin-disabled membership retains its zero gauge"
            );
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: vec![unaffected],
                },
                &metrics,
                &status_tx,
            );
            assert!(
                !has_series(),
                "detaching an already disabled member reaps BFD metrics"
            );
            replacement.enabled = true;
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: vec![replacement],
                },
                &metrics,
                &status_tx,
            );
            assert!(has_series(), "re-added member seeds a new gauge");
        }

        /// Actor with no sockets (sends are dropped) and the given sessions.
        fn socketless_actor(
            sessions: Vec<super::BfdSessionParams>,
            metrics: &rustbgpd_telemetry::BgpMetrics,
            status_tx: &tokio::sync::watch::Sender<Vec<super::BfdStatus>>,
        ) -> super::Actor {
            use super::*;
            let (event_tx, _) = broadcast::channel(8);
            let (state_change_tx, _state_rx) = super::super::state_change_channel();
            let mut actor = Actor {
                links: LinkStateFeed::default(),
                configured_peers: HashSet::new(),
                sessions: BTreeMap::new(),
                lingering: BTreeMap::new(),
                next_linger_generation: 0,
                discriminators: DiscriminatorAllocator::new(),
                by_discriminator: HashMap::new(),
                timers: BinaryHeap::new(),
                tx_v4: None,
                tx_v6: None,
                multihop_tx_v4: None,
                multihop_tx_v6: None,
                event_tx,
                state_change_tx,
                jitter_state: 1,
            };
            actor.reconcile(&BfdRuntimeConfig { sessions }, metrics, status_tx);
            actor
        }

        /// A single-hop control packet from `src` addressed to our
        /// discriminator, advertising the given Desired Min TX and multiplier.
        fn peer_packet(
            src: IpAddr,
            your_discriminator: u32,
            state: SessionState,
            desired_min_tx: u32,
            detect_mult: u8,
        ) -> super::ReceivedPacket {
            super::ReceivedPacket {
                src,
                ifindex: None,
                multihop: false,
                ttl: Some(255),
                packet: ControlPacket {
                    diagnostic: Diagnostic::None,
                    state,
                    poll: false,
                    final_bit: false,
                    control_plane_independent: false,
                    auth_present: false,
                    demand: false,
                    multipoint: false,
                    detect_mult,
                    my_discriminator: 0xdead,
                    your_discriminator,
                    desired_min_tx_interval: desired_min_tx,
                    required_min_rx_interval: 300_000,
                    required_min_echo_rx_interval: 0,
                },
            }
        }

        async fn actor_with_receiver_params(
            mut params: super::BfdSessionParams,
            metrics: &rustbgpd_telemetry::BgpMetrics,
            status_tx: &tokio::sync::watch::Sender<Vec<super::BfdStatus>>,
        ) -> (super::Actor, std::net::UdpSocket) {
            let receiver = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind receiver");
            receiver
                .set_nonblocking(true)
                .expect("nonblocking receiver");
            let destination = receiver.local_addr().expect("receiver address");
            let sender = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind sender");
            sender.set_nonblocking(true).expect("nonblocking sender");
            let sender = tokio::net::UdpSocket::from_std(sender).expect("tokio sender");
            sender.writable().await.expect("sender writable");
            params.destination = destination;
            let mut actor = socketless_actor(vec![params], metrics, status_tx);
            actor.tx_v4 = Some(sender);
            (actor, receiver)
        }

        async fn actor_with_receiver(
            peer: &str,
            metrics: &rustbgpd_telemetry::BgpMetrics,
            status_tx: &tokio::sync::watch::Sender<Vec<super::BfdStatus>>,
        ) -> (super::Actor, std::net::UdpSocket) {
            actor_with_receiver_params(reload_params(peer, 1), metrics, status_tx).await
        }

        fn recv_packets(receiver: &std::net::UdpSocket) -> Vec<ControlPacket> {
            let mut packets = Vec::new();
            let mut buf = [0u8; 256];
            loop {
                match receiver.recv_from(&mut buf) {
                    Ok((n, _)) => packets.push(
                        ControlPacket::decode(&buf[..n]).expect("decode transmitted BFD packet"),
                    ),
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        return packets;
                    }
                    Err(error) => panic!("receive BFD packet: {error}"),
                }
            }
        }

        fn drive_session_up(
            actor: &mut super::Actor,
            peer: IpAddr,
            metrics: &rustbgpd_telemetry::BgpMetrics,
            status_tx: &tokio::sync::watch::Sender<Vec<super::BfdStatus>>,
        ) {
            let ours = actor.sessions[&peer].local_discriminator;
            let packet = peer_packet(peer, ours, SessionState::Init, 300_000, 3);
            actor.on_packet(packet, metrics, status_tx);
            assert_eq!(
                actor.sessions[&peer].session.state(),
                SessionState::Up,
                "peer packet must bring the session Up"
            );
        }

        /// Deliver a scoped Down to the actor using exactly the membership
        /// published by the manager. Redirect only the destination to loopback.
        pub(crate) async fn binding_replies(
            mut params: super::BfdSessionParams,
        ) -> Vec<ControlPacket> {
            use super::*;
            let metrics = BgpMetrics::new();
            let (status, _rx) = watch::channel(Vec::new());
            let (_links, rx) = watch::channel(scope_snapshot_at(
                &params.peer_interface,
                params.scope_id.unwrap(),
            ));
            let receiver = std::net::UdpSocket::bind("[::1]:0").unwrap();
            receiver.set_nonblocking(true).unwrap();
            params.destination = receiver.local_addr().unwrap();
            let mut packet = peer_packet(params.peer, 0, SessionState::Down, 300_000, 3);
            packet.ifindex = params.scope_id;
            let mut actor = socketless_actor(Vec::new(), &metrics, &status);
            actor.links = LinkStateFeed::new(rx, true);
            let sender = loopback_family_sockets(true).unwrap().tx;
            sender.writable().await.unwrap();
            actor.tx_v6 = Some(sender);
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: vec![params],
                },
                &metrics,
                &status,
            );
            actor.on_packet(packet, &metrics, &status);
            recv_packets(&receiver)
        }

        fn scope_snapshot(name: &str) -> std::sync::Arc<rustbgpd_transport::LinkSnapshot> {
            scope_snapshot_at(name, 4)
        }

        fn scope_snapshot_at(
            name: &str,
            index: u32,
        ) -> std::sync::Arc<rustbgpd_transport::LinkSnapshot> {
            use rustbgpd_transport::{LinkSnapshot, LinkState};
            use std::collections::BTreeMap;
            std::sync::Arc::new(LinkSnapshot {
                valid: true,
                links: BTreeMap::from([(
                    index,
                    LinkState {
                        name: name.into(),
                        altnames: Vec::new(),
                        admin_up: true,
                        lower_up: true,
                        vrf: None,
                    },
                )]),
                ..LinkSnapshot::default()
            })
        }

        fn scoped_loopback_params(receiver: &std::net::UdpSocket) -> super::BfdSessionParams {
            let mut params = reload_params("fe80::2", 3);
            params.peer_interface = "eth1".into();
            params.scope_id = Some(4);
            // A scoped destination with real loopback delivery, so an
            // attempted send is observable without changing host interfaces.
            let SocketAddr::V6(mut addr) = receiver.local_addr().unwrap() else {
                unreachable!()
            };
            addr.set_scope_id(4);
            params.destination = SocketAddr::V6(addr);
            params
        }

        #[tokio::test(start_paused = true)]
        async fn dequeued_up_cannot_start_strict_bgp_after_poll_retires_scope() {
            use super::*;
            let metrics = BgpMetrics::new();
            let (status, _rx) = watch::channel(Vec::new());
            let (links, rx) = watch::channel(scope_snapshot("eth1"));
            let mut params = scoped_loopback_params(&std::net::UdpSocket::bind("[::1]:0").unwrap());
            params.strict = true;
            let peer = params.peer;
            let mut actor = socketless_actor(vec![params.clone()], &metrics, &status);
            let (tx, mut changes) = super::super::state_change_channel();
            actor.state_change_tx = tx;
            actor.links = LinkStateFeed::new(rx.clone(), true);

            // Pause at the real FSM's Poll reply: the manager has taken Up
            // from the channel but has not yet looked at the link snapshot.
            let entry = actor.sessions.get_mut(&peer).unwrap();
            let mut poll = peer_packet(
                peer,
                entry.local_discriminator,
                SessionState::Init,
                300_000,
                3,
            )
            .packet;
            poll.poll = true;
            let mut actions = entry.session.handle(Event::PacketReceived(poll));
            let reply = actions
                .extract_if(
                    ..,
                    |a| matches!(a, Action::SendPacket(pkt) if pkt.final_bit),
                )
                .next()
                .unwrap();
            actor.apply(peer, actions, &metrics);
            let up = changes.try_recv().unwrap();
            assert_eq!(up.state, SessionState::Up);
            crate::peer_manager::PeerManager::test_dequeued_bfd_up(params, rx, changes, up, || {
                links.send_replace(scope_snapshot("other"));
                assert!(actor.apply_actions(peer, vec![reply], &metrics));
                let stop = actor.sessions.get_mut(&peer).unwrap().retire_reassigned();
                assert_eq!(
                    actor.sessions[&peer].session.state(),
                    SessionState::AdminDown
                );
                links.send_replace(scope_snapshot("eth1"));
                // Pause after retirement, before publishing the resulting actions.
                move || {
                    actor.apply_actions(peer, stop, &metrics);
                }
            })
            .await;
        }

        #[test]
        fn an_overtaken_up_does_not_turn_a_peers_shutdown_into_a_failure() {
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "10.0.0.2".parse().unwrap();
            let mut actor =
                socketless_actor(vec![reload_params("10.0.0.2", 1)], &metrics, &status_tx);
            let (tx, mut changes) = super::super::state_change_channel();
            actor.state_change_tx = tx;
            drive_session_up(&mut actor, peer, &metrics, &status_tx);
            assert!(changes.try_recv().expect("Up").permits_bgp());

            let ours = actor.sessions[&peer].local_discriminator;
            for state in [SessionState::AdminDown, SessionState::Up] {
                let packet = peer_packet(peer, ours, state, 300_000, 3);
                actor.on_packet(packet, &metrics, &status_tx);
                if let Some(change) = changes.try_recv() {
                    assert!(change.permits_bgp(), "after {state:?}: {change:?}");
                    assert!(
                        !change.is_genuine_down(false),
                        "after {state:?}: {change:?}"
                    );
                }
            }
        }

        #[tokio::test(start_paused = true)]
        async fn conflicting_kernel_scope_does_not_repeat_retirement() {
            use super::*;
            let metrics = BgpMetrics::new();
            let (status, _rx) = watch::channel(Vec::new());
            let index = LinkStateFeed::default().resolve_interface("lo").unwrap();
            let mut params = reload_params("fe80::2", 3);
            params.strict = true;
            params.peer_interface = "lo".into();
            params.scope_id = Some(index);
            params.destination =
                super::super::bfd_destination(params.peer, Some(index), false).unwrap();
            let peer = params.peer;
            let mut actor = socketless_actor(vec![params.clone()], &metrics, &status);
            let (tx, changes) = super::super::state_change_channel();
            actor.state_change_tx = tx;
            let (links, rx) = watch::channel(scope_snapshot_at("other", index));
            actor.links = LinkStateFeed::new(rx, true);
            tokio::time::advance(Duration::from_secs(1)).await;
            actor.fire_due_timers(&metrics, &status);
            assert_eq!(
                actor.sessions[&peer].session.state(),
                SessionState::AdminDown
            );

            crate::peer_manager::PeerManager::test_conflicting_bfd_scope(
                params,
                links,
                changes,
                |desired| {
                    if let Some(config) = desired {
                        actor.reconcile(config, &metrics, &status);
                    } else {
                        actor.fire_due_timers(&metrics, &status);
                    }
                    actor.state_change_tx.pending_state(peer)
                },
            )
            .await;
        }

        #[tokio::test(start_paused = true)]
        async fn coalesced_rename_back_restarts_transmission_on_the_same_index() {
            use super::*;
            let metrics = BgpMetrics::new();
            let (status, _rx) = watch::channel(Vec::new());
            let (links, rx) = watch::channel(scope_snapshot("eth1"));
            let receiver = std::net::UdpSocket::bind("[::1]:0").unwrap();
            receiver.set_nonblocking(true).unwrap();
            let mut params = scoped_loopback_params(&receiver);
            params.strict = true;
            let mut actor = socketless_actor(vec![params.clone()], &metrics, &status);
            let (tx, mut changes) = super::super::state_change_channel();
            actor.state_change_tx = tx;
            actor.links = LinkStateFeed::new(rx.clone(), true);
            let sender = loopback_family_sockets(true).unwrap().tx;
            sender.writable().await.unwrap();
            actor.tx_v6 = Some(sender);

            // Only the actor sees the intervening name. Even a same-revision
            // reconcile before the manager reads the change must preserve it.
            links.send_replace(scope_snapshot("other"));
            tokio::time::advance(Duration::from_secs(1)).await;
            actor.fire_due_timers(&metrics, &status);
            assert_eq!(recv_packets(&receiver), []);
            links.send_replace(scope_snapshot("eth1"));
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: vec![params.clone()],
                },
                &metrics,
                &status,
            );
            let retired = changes.try_recv().unwrap();
            assert_eq!(retired.state, SessionState::AdminDown);
            crate::peer_manager::PeerManager::test_recover_bfd_scope(rx, retired, |mut command| {
                let replacement = &mut command.desired.sessions[0];
                assert_ne!(replacement.revision, params.revision);
                assert_eq!(replacement.scope_id, Some(4));
                // Route the scoped datagram to our loopback receiver.
                replacement.destination = params.destination;
                actor.reconcile(&command.desired, &metrics, &status);
                command
                    .reply
                    .send(vec![changes.try_recv().unwrap()])
                    .unwrap();
            })
            .await;

            assert!(recv_packets(&receiver).is_empty(), "no old AdminDown");
            tokio::time::advance(Duration::from_secs(1)).await;
            actor.fire_due_timers(&metrics, &status);
            assert_eq!(recv_packets(&receiver)[0].state, SessionState::Down);
        }

        #[tokio::test(start_paused = true)]
        async fn reassigned_scope_silences_active_and_lingering_transmissions() {
            use super::*;
            use std::sync::Arc;
            #[derive(Debug)]
            enum Case {
                Active,
                Lingering,
                RemoveOnRename,
                RemoveAfterInvalidation,
                Waiting,
                Replace,
            }
            use Case::*;
            for case in [
                Active,
                Lingering,
                RemoveOnRename,
                RemoveAfterInvalidation,
                Waiting,
                Replace,
            ] {
                let metrics = BgpMetrics::new();
                let (status_tx, _rx) = watch::channel(Vec::new());
                let (links, rx) = watch::channel(scope_snapshot("eth1"));
                let receiver = std::net::UdpSocket::bind("[::1]:0").unwrap();
                receiver.set_nonblocking(true).unwrap();
                let sender = loopback_family_sockets(true).unwrap().tx;
                sender.writable().await.unwrap();
                let mut params = scoped_loopback_params(&receiver);
                let peer = params.peer;
                let mut actor = socketless_actor(vec![params.clone()], &metrics, &status_tx);
                actor.links = LinkStateFeed::new(rx, true);
                actor.tx_v6 = Some(sender);
                let mut packet = peer_packet(
                    peer,
                    actor.sessions[&peer].local_discriminator,
                    SessionState::Init,
                    300_000,
                    3,
                );
                packet.ifindex = Some(4);
                actor.on_packet(packet, &metrics, &status_tx);
                assert_eq!(actor.sessions[&peer].session.state(), SessionState::Up);
                tokio::time::advance(Duration::from_millis(300)).await;
                actor.fire_due_timers(&metrics, &status_tx);
                assert!(!recv_packets(&receiver).is_empty(), "live scope sends");
                if matches!(case, Lingering) {
                    actor.reconcile(&BfdRuntimeConfig::default(), &metrics, &status_tx);
                    assert_eq!(recv_packets(&receiver)[0].state, SessionState::AdminDown);
                    assert!(actor.lingering.contains_key(&peer));
                }
                links.send_replace(scope_snapshot("other"));
                if matches!(case, RemoveOnRename) {
                    actor.reconcile(&BfdRuntimeConfig::default(), &metrics, &status_tx);
                    links.send_replace(Arc::default());
                }
                tokio::time::advance(Duration::from_millis(300)).await;
                actor.fire_due_timers(&metrics, &status_tx);
                assert!(
                    recv_packets(&receiver).is_empty(),
                    "timer sent after reassignment"
                );
                // An overrun can invalidate the snapshot after the first suppressed
                // retry. Neither another retry nor shutdown may reuse the index.
                links.send_replace(Arc::default());
                match case {
                    Active | Lingering | RemoveOnRename => {
                        tokio::time::advance(Duration::from_millis(300)).await;
                        actor.fire_due_timers(&metrics, &status_tx);
                    }
                    RemoveAfterInvalidation => {
                        actor.reconcile(&BfdRuntimeConfig::default(), &metrics, &status_tx);
                        assert!(!actor.lingering.contains_key(&peer));
                    }
                    Waiting | Replace => {
                        if matches!(case, Waiting) {
                            params.scope_id = Some(super::super::WAITING_INTERFACE_SCOPE);
                            params.enabled = false;
                        } else {
                            links.send_replace(scope_snapshot("eth1"));
                        }
                        params.revision += 1;
                        let desired = BfdRuntimeConfig {
                            sessions: vec![params],
                        };
                        actor.reconcile(&desired, &metrics, &status_tx);
                        assert!(!actor.lingering.contains_key(&peer));
                        if matches!(case, Replace) {
                            assert!(recv_packets(&receiver).is_empty(), "old revision sent");
                            tokio::time::advance(Duration::from_secs(1)).await;
                            actor.fire_due_timers(&metrics, &status_tx);
                            assert_eq!(recv_packets(&receiver)[0].state, SessionState::Down);
                            continue;
                        }
                        assert!(!actor.sessions.contains_key(&peer));
                    }
                }
                let retries = recv_packets(&receiver).len();
                actor.drain(&metrics, &status_tx);
                let final_sends = recv_packets(&receiver).len();
                assert_eq!((retries, final_sends), (0, 0), "{case:?} sent again");
            }
        }

        #[tokio::test(start_paused = true)]
        async fn admin_down_linger_repeats_after_first_packet_is_lost() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let (mut actor, receiver) =
                actor_with_receiver("127.0.0.2", &metrics, &status_tx).await;
            drive_session_up(&mut actor, peer, &metrics, &status_tx);
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            let first = recv_packets(&receiver);
            assert_eq!(first.len(), 1, "removal sends one AdminDown immediately");
            assert_eq!(
                (first[0].state, first[0].diagnostic),
                (SessionState::AdminDown, Diagnostic::AdministrativelyDown)
            );
            // The first AdminDown is dropped; a retry must arrive inside one
            // detection time (3 x 300 ms).
            tokio::time::advance(std::time::Duration::from_millis(300)).await;
            actor.fire_due_timers(&metrics, &status_tx);
            let retry = recv_packets(&receiver);
            assert!(
                !retry.is_empty(),
                "AdminDown must repeat within one detection time"
            );
            assert!(retry.iter().all(|packet| {
                packet.state == SessionState::AdminDown
                    && packet.diagnostic == Diagnostic::AdministrativelyDown
            }));
        }

        #[tokio::test(start_paused = true)]
        async fn readding_session_during_admin_down_linger_cancels_it() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let (mut actor, receiver) =
                actor_with_receiver("127.0.0.2", &metrics, &status_tx).await;
            drive_session_up(&mut actor, peer, &metrics, &status_tx);
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            assert_eq!(recv_packets(&receiver).len(), 1, "initial AdminDown");
            tokio::time::advance(std::time::Duration::from_millis(300)).await;
            actor.fire_due_timers(&metrics, &status_tx);
            assert!(
                !recv_packets(&receiver).is_empty(),
                "linger must be active before re-adding"
            );

            let mut replacement = reload_params("127.0.0.2", 2);
            replacement.destination = receiver.local_addr().unwrap();
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: vec![replacement],
                },
                &metrics,
                &status_tx,
            );
            assert_eq!(actor.sessions[&peer].revision, 2);
            assert_eq!(actor.sessions[&peer].session.state(), SessionState::Down);
            assert_eq!(actor.sessions[&peer].last_diagnostic, Diagnostic::None);
            assert!(
                recv_packets(&receiver).is_empty(),
                "re-adding must not send a packet immediately"
            );
            let status = status_tx.borrow();
            assert_eq!(status.len(), 1);
            assert_eq!(status[0].state, SessionState::Down);
            drop(status);

            tokio::time::advance(std::time::Duration::from_millis(300)).await;
            actor.fire_due_timers(&metrics, &status_tx);
            assert!(
                recv_packets(&receiver).is_empty(),
                "the old linger timer must be cancelled by the new session"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn admin_down_linger_stops_after_one_detection_time() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let (mut actor, receiver) =
                actor_with_receiver("127.0.0.2", &metrics, &status_tx).await;
            drive_session_up(&mut actor, peer, &metrics, &status_tx);
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            assert_eq!(recv_packets(&receiver).len(), 1, "initial AdminDown");

            let detect_mult = 3;
            let detection_time = std::time::Duration::from_millis(900);
            let last_third = detection_time * 2 / 3;
            let mut before_end = 0;
            let mut last_third_retries = 0;
            let mut after_end = 0;
            for tick in 1..=150u64 {
                tokio::time::advance(std::time::Duration::from_millis(10)).await;
                actor.fire_due_timers(&metrics, &status_tx);
                let elapsed = std::time::Duration::from_millis(tick * 10);
                let packets = recv_packets(&receiver);
                if elapsed < detection_time {
                    before_end += packets.len();
                    if elapsed > last_third {
                        last_third_retries += packets.len();
                    }
                } else {
                    after_end += packets.len();
                }
            }
            assert!(
                before_end >= detect_mult - 1 && before_end <= detect_mult,
                "AdminDown retries {before_end} outside one jitter step of detect_mult {detect_mult}"
            );
            assert!(
                last_third_retries > 0,
                "AdminDown must keep retrying into the last third of the linger"
            );
            assert_eq!(after_end, 0, "AdminDown must stop after one detection time");
        }

        /// The remote computes its detection window from our last transmitted
        /// packet: here the Init packet advertised a 1000 ms `DesiredMinTx`
        /// before Init->Up lowered our Tx timer to 300 ms. Removing the
        /// session before the first Up packet must still linger for the
        /// remote's 3000 ms window, not the 900 ms local interval.
        #[tokio::test(start_paused = true)]
        async fn admin_down_linger_covers_last_transmitted_interval_before_first_up() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let (mut actor, receiver) =
                actor_with_receiver("127.0.0.2", &metrics, &status_tx).await;
            let ours = actor.sessions[&peer].local_discriminator;

            // The immediate Init and the next periodic packet both advertise
            // 1000 ms DesiredMinTx.
            actor.on_packet(
                peer_packet(peer, 0, SessionState::Down, 1_000_000, 3),
                &metrics,
                &status_tx,
            );
            assert_eq!(actor.sessions[&peer].session.state(), SessionState::Init);
            tokio::time::advance(std::time::Duration::from_millis(1_000)).await;
            actor.fire_due_timers(&metrics, &status_tx);
            let transmitted = recv_packets(&receiver);
            assert_eq!(transmitted.len(), 2);
            assert_eq!(transmitted[0], transmitted[1]);
            assert_eq!(transmitted[0].state, SessionState::Init);
            assert_eq!(transmitted[0].desired_min_tx_interval, 1_000_000);

            // Peer Init brings us Up and arms the 300 ms Tx timer, but the
            // first Up packet has not been transmitted when removal happens.
            actor.on_packet(
                peer_packet(peer, ours, SessionState::Init, 300_000, 3),
                &metrics,
                &status_tx,
            );
            assert_eq!(actor.sessions[&peer].session.state(), SessionState::Up);
            assert_eq!(
                recv_packets(&receiver).len(),
                0,
                "first Up packet has not been transmitted yet"
            );

            let (mut remote, _) = Session::new(SessionConfig {
                local_discriminator: 0xdead,
                desired_min_tx_interval_us: 300_000,
                required_min_rx_interval_us: 300_000,
                detect_mult: 3,
            })
            .expect("remote session config");
            let _ = remote.handle(Event::PacketReceived(transmitted[0].clone()));
            assert_eq!(remote.state(), SessionState::Up);

            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            let dropped = recv_packets(&receiver);
            assert_eq!(dropped.len(), 1, "first AdminDown is dropped");
            assert_eq!(dropped[0].state, SessionState::AdminDown);

            let old_linger = std::time::Duration::from_millis(900);
            let remote_detect = std::time::Duration::from_millis(3_000);
            let mut retries = 0;
            let mut past_old_linger = 0;
            let mut at_or_after_remote_detect = 0;
            let mut admin_down_at = None;
            for tick in 1..=400u64 {
                tokio::time::advance(std::time::Duration::from_millis(10)).await;
                actor.fire_due_timers(&metrics, &status_tx);
                let elapsed = std::time::Duration::from_millis(tick * 10);
                let packets = recv_packets(&receiver);
                retries += packets.len();
                if elapsed > old_linger {
                    past_old_linger += packets.len();
                }
                if elapsed >= remote_detect {
                    at_or_after_remote_detect += packets.len();
                }
                for packet in packets {
                    let _ = remote.handle(Event::PacketReceived(packet));
                    if remote.state() == SessionState::Down && remote.remote_admin_down() {
                        admin_down_at = Some(elapsed);
                    }
                }
            }
            assert!(
                past_old_linger > 0,
                "retries must continue past the 900 ms negotiated interval window"
            );
            assert!(
                retries > 3,
                "retries {retries} must span the remote's 3000 ms window"
            );
            assert_eq!(
                at_or_after_remote_detect, 0,
                "AdminDown must stop at the remote's 3000 ms detection window"
            );
            let seen = admin_down_at.expect("remote never received a surviving AdminDown retry");
            assert!(
                seen < remote_detect,
                "remote observed AdminDown at {seen:?}, after its {remote_detect:?} window"
            );
        }

        /// Local Tx 1000 ms, local mult 3, remote Tx 300 ms, remote mult 2:
        /// our detection time is 600 ms, the remote's is 3000 ms. A lost
        /// first `AdminDown` must retry past 600 ms and stop after 3000 ms.
        #[tokio::test(start_paused = true)]
        async fn asymmetric_admin_down_linger_covers_remote_detection_time() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let mut params = reload_params("127.0.0.2", 1);
            params.desired_min_tx_us = 1_000_000;
            params.required_min_rx_us = 300_000;
            params.detect_mult = 3;
            let (mut actor, receiver) =
                actor_with_receiver_params(params, &metrics, &status_tx).await;
            let ours = actor.sessions[&peer].local_discriminator;
            let packet = peer_packet(peer, ours, SessionState::Init, 300_000, 2);
            actor.on_packet(packet, &metrics, &status_tx);
            assert_eq!(actor.sessions[&peer].session.state(), SessionState::Up);
            assert_eq!(recv_packets(&receiver)[0].state, SessionState::Up);

            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            assert_eq!(recv_packets(&receiver).len(), 1, "initial AdminDown");

            let local_detect = std::time::Duration::from_millis(600);
            let remote_detect = std::time::Duration::from_millis(3_000);
            let mut retries = 0;
            let mut after_local_detect = 0;
            let mut last_third_retries = 0;
            let mut at_or_after_remote_detect = 0;
            for tick in 1..=400u64 {
                tokio::time::advance(std::time::Duration::from_millis(10)).await;
                actor.fire_due_timers(&metrics, &status_tx);
                let elapsed = std::time::Duration::from_millis(tick * 10);
                let packets = recv_packets(&receiver);
                retries += packets.len();
                if elapsed > local_detect {
                    after_local_detect += packets.len();
                }
                if elapsed > remote_detect * 2 / 3 {
                    last_third_retries += packets.len();
                }
                if elapsed >= remote_detect {
                    at_or_after_remote_detect += packets.len();
                }
            }
            assert_eq!(
                after_local_detect, retries,
                "first retry must not stop at our 600 ms local detection time"
            );
            assert!(
                (2..=3).contains(&retries),
                "retries {retries} outside one jitter step of DetectMult 3"
            );
            assert!(
                last_third_retries > 0,
                "linger must include a retry in the last third of the remote window"
            );
            assert_eq!(
                at_or_after_remote_detect, 0,
                "AdminDown must stop at the remote's 3000 ms detection time"
            );
        }

        /// A receiving BFD FSM that drops the first `AdminDown` must still see
        /// a later retry and move to remote `AdminDown` before its own 3000 ms
        /// detection timer expires.
        #[tokio::test(start_paused = true)]
        async fn admin_down_retry_reaches_remote_fsm_before_detection_expiry() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let mut params = reload_params("127.0.0.2", 1);
            params.desired_min_tx_us = 1_000_000;
            params.required_min_rx_us = 300_000;
            params.detect_mult = 3;
            let (mut actor, receiver) =
                actor_with_receiver_params(params, &metrics, &status_tx).await;
            let ours = actor.sessions[&peer].local_discriminator;
            let packet = peer_packet(peer, ours, SessionState::Init, 300_000, 2);
            actor.on_packet(packet, &metrics, &status_tx);
            assert_eq!(actor.sessions[&peer].session.state(), SessionState::Up);
            assert_eq!(recv_packets(&receiver)[0].state, SessionState::Up);

            let (mut remote, _) = Session::new(SessionConfig {
                local_discriminator: 0xdead,
                desired_min_tx_interval_us: 300_000,
                required_min_rx_interval_us: 300_000,
                detect_mult: 2,
            })
            .expect("remote session config");
            let from_local = ControlPacket {
                diagnostic: Diagnostic::None,
                state: SessionState::Init,
                poll: false,
                final_bit: false,
                control_plane_independent: false,
                auth_present: false,
                demand: false,
                multipoint: false,
                detect_mult: 3,
                my_discriminator: ours,
                your_discriminator: 0xdead,
                desired_min_tx_interval: 1_000_000,
                required_min_rx_interval: 300_000,
                required_min_echo_rx_interval: 0,
            };
            let _ = remote.handle(Event::PacketReceived(from_local));
            assert_eq!(remote.state(), SessionState::Up);

            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            let dropped = recv_packets(&receiver);
            assert_eq!(dropped.len(), 1, "first AdminDown is dropped");
            assert_eq!(dropped[0].state, SessionState::AdminDown);

            let remote_detect = std::time::Duration::from_millis(3_000);
            let mut admin_down_at = None;
            for tick in 1..=400u64 {
                tokio::time::advance(std::time::Duration::from_millis(10)).await;
                actor.fire_due_timers(&metrics, &status_tx);
                let elapsed = std::time::Duration::from_millis(tick * 10);
                for packet in recv_packets(&receiver) {
                    let _ = remote.handle(Event::PacketReceived(packet));
                    if remote.state() == SessionState::Down && remote.remote_admin_down() {
                        admin_down_at = Some(elapsed);
                    }
                }
                if admin_down_at.is_some() {
                    break;
                }
            }
            let seen = admin_down_at.expect("remote never received a surviving AdminDown retry");
            assert!(
                seen < remote_detect,
                "remote observed AdminDown at {seen:?}, after its {remote_detect:?} window"
            );
        }

        // RFC 5880 §6.8.3 allows a new Required Min RX in a Final. If the
        // shorter interval has already elapsed, the next send is due now.
        #[tokio::test(start_paused = true)]
        async fn rfc5880_shorter_remote_interval_counts_from_previous_transmission() {
            use std::time::Duration;

            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let (mut actor, receiver) =
                actor_with_receiver("127.0.0.2", &metrics, &status_tx).await;
            let ours = actor.sessions[&peer].local_discriminator;
            let mut init = peer_packet(peer, ours, SessionState::Init, 1_000_000, 3);
            init.packet.required_min_rx_interval = 1_000_000;
            actor.on_packet(init, &metrics, &status_tx);
            tokio::time::advance(Duration::from_secs(1)).await;
            actor.fire_due_timers(&metrics, &status_tx);
            assert!(recv_packets(&receiver).iter().any(|p| p.poll));

            tokio::time::advance(Duration::from_millis(400)).await;
            let mut reply = peer_packet(peer, ours, SessionState::Up, 1_000_000, 3);
            reply.packet.final_bit = true;
            reply.packet.required_min_rx_interval = 300_000;
            actor.on_packet(reply, &metrics, &status_tx);
            actor.fire_due_timers(&metrics, &status_tx);
            assert!(
                recv_packets(&receiver)
                    .iter()
                    .any(|p| p.state == SessionState::Up),
                "the new 300 ms interval expired 100 ms ago"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn shortened_interval_counts_a_successful_final_but_not_a_drop() {
            use super::*;
            for blocked in [false, true] {
                let metrics = BgpMetrics::new();
                let (status, _rx) = watch::channel(Vec::new());
                let (mut actor, receiver) =
                    actor_with_receiver("127.0.0.2", &metrics, &status).await;
                let peer = "127.0.0.2".parse().unwrap();
                let ours = actor.sessions[&peer].local_discriminator;
                let mut init = peer_packet(peer, ours, SessionState::Init, 1_000_000, 3);
                init.packet.required_min_rx_interval = 1_000_000;
                actor.on_packet(init, &metrics, &status);
                tokio::time::advance(Duration::from_secs(1)).await;
                actor.fire_due_timers(&metrics, &status);
                assert!(recv_packets(&receiver)[0].poll);
                tokio::time::advance(Duration::from_millis(400)).await;
                let mut poll = peer_packet(peer, ours, SessionState::Up, 1_000_000, 3);
                poll.packet.poll = true;
                let saved = blocked.then(|| actor.tx_v4.take().unwrap());
                actor.on_packet(poll, &metrics, &status);
                if blocked {
                    actor.tx_v4 = saved;
                }
                actor.fire_due_timers(&metrics, &status);
                let packets = recv_packets(&receiver);
                assert_eq!(packets.len(), 1);
                assert_eq!((packets[0].final_bit, packets[0].poll), (!blocked, blocked));
                tokio::time::advance(Duration::from_millis(300)).await;
                actor.fire_due_timers(&metrics, &status);
                assert!(matches!(recv_packets(&receiver).as_slice(), [p] if p.poll));
            }
        }

        #[tokio::test(start_paused = true)]
        async fn new_poll_waits_from_the_last_successful_retransmit() {
            use super::*;
            for dropped in [false, true] {
                let metrics = BgpMetrics::new();
                let (status, _rx) = watch::channel(Vec::new());
                let (mut actor, receiver) =
                    actor_with_receiver("127.0.0.2", &metrics, &status).await;
                let peer = "127.0.0.2".parse().unwrap();
                let ours = actor.sessions[&peer].local_discriminator;
                let packet = |state, final_bit| {
                    let mut p = peer_packet(peer, ours, state, 1_000_000, 3);
                    p.packet.required_min_rx_interval = 1_000_000;
                    p.packet.final_bit = final_bit;
                    p
                };
                actor.on_packet(packet(SessionState::Init, false), &metrics, &status);
                tokio::time::advance(Duration::from_secs(1)).await;
                actor.fire_due_timers(&metrics, &status);
                assert!(matches!(recv_packets(&receiver).as_slice(), [p] if p.poll));
                let saved = dropped.then(|| actor.tx_v4.take().unwrap());
                tokio::time::advance(Duration::from_secs(1)).await;
                actor.fire_due_timers(&metrics, &status);
                if dropped {
                    actor.tx_v4 = saved;
                }
                assert_eq!(recv_packets(&receiver).len(), usize::from(!dropped));

                actor.on_packet(packet(SessionState::Down, true), &metrics, &status);
                actor.on_packet(packet(SessionState::Down, false), &metrics, &status);
                tokio::time::advance(Duration::from_secs(1)).await;
                actor.fire_due_timers(&metrics, &status);
                let next = recv_packets(&receiver);
                assert!(
                    matches!(next.as_slice(), [p] if p.poll == dropped),
                    "{next:?}"
                );
                if !dropped {
                    actor.on_packet(packet(SessionState::Down, true), &metrics, &status);
                    tokio::time::advance(Duration::from_secs(1)).await;
                    actor.fire_due_timers(&metrics, &status);
                    assert!(matches!(recv_packets(&receiver).as_slice(), [p] if p.poll));
                }
            }
        }

        /// A Poll that the socket refused is still due: a late Final for an
        /// earlier Poll does not end its sequence.
        #[tokio::test(start_paused = true)]
        async fn a_dropped_poll_is_not_ended_by_a_late_final() {
            use super::*;
            for blocked in [false, true] {
                let metrics = BgpMetrics::new();
                let (status, _rx) = watch::channel(Vec::new());
                let (mut actor, receiver) =
                    actor_with_receiver("127.0.0.2", &metrics, &status).await;
                let peer = "127.0.0.2".parse().unwrap();
                let ours = actor.sessions[&peer].local_discriminator;
                let init = peer_packet(peer, ours, SessionState::Init, 1_000_000, 3);
                actor.on_packet(init, &metrics, &status);
                assert_eq!(actor.sessions[&peer].session.state(), SessionState::Up);
                let _ = recv_packets(&receiver);

                let saved = blocked.then(|| actor.tx_v4.take().unwrap());
                tokio::time::advance(Duration::from_secs(1)).await;
                actor.fire_due_timers(&metrics, &status);
                if blocked {
                    actor.tx_v4 = saved;
                }
                let polls = recv_packets(&receiver);
                assert_eq!(
                    polls.iter().filter(|packet| packet.poll).count(),
                    usize::from(!blocked)
                );

                let mut late = peer_packet(peer, ours, SessionState::Up, 1_000_000, 3);
                late.packet.final_bit = true;
                actor.on_packet(late, &metrics, &status);
                tokio::time::advance(Duration::from_secs(1)).await;
                actor.fire_due_timers(&metrics, &status);
                let next = recv_packets(&receiver);
                assert_ne!(next.len(), 0);
                assert!(next.iter().all(|packet| packet.poll == blocked), "{next:?}");
            }
        }

        /// A Down packet sent before the peer is heard caches a 1 us remote
        /// `RequiredMinRx`. If the peer's Init then raises it to 5 s and the
        /// session is removed before our next transmit, the linger window and
        /// retry cadence must use the newly learned value, not the stale
        /// cached one.
        #[tokio::test(start_paused = true)]
        async fn admin_down_linger_uses_remote_min_rx_learned_after_bootstrap_down() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let mut params = reload_params("127.0.0.2", 1);
            params.desired_min_tx_us = 300_000;
            params.required_min_rx_us = 300_000;
            params.detect_mult = 3;
            let (mut actor, receiver) =
                actor_with_receiver_params(params, &metrics, &status_tx).await;
            let ours = actor.sessions[&peer].local_discriminator;

            tokio::time::advance(std::time::Duration::from_millis(1_000)).await;
            actor.fire_due_timers(&metrics, &status_tx);
            let bootstrap = recv_packets(&receiver);
            assert_eq!(bootstrap.len(), 1, "initial bootstrap Down packet");
            assert_eq!(bootstrap[0].state, SessionState::Down);
            assert_eq!(
                actor.sessions[&peer].last_tx_remote_min_rx_us,
                Some(1),
                "bootstrap packet cached the initial 1 us remote RequiredMinRx"
            );

            let (mut remote, _) = Session::new(SessionConfig {
                local_discriminator: 0xdead,
                desired_min_tx_interval_us: 300_000,
                required_min_rx_interval_us: 5_000_000,
                detect_mult: 3,
            })
            .expect("remote session config");
            let _ = remote.handle(Event::PacketReceived(bootstrap[0].clone()));
            assert_eq!(remote.state(), SessionState::Init);

            let mut init = peer_packet(peer, ours, SessionState::Init, 300_000, 3);
            init.packet.required_min_rx_interval = 5_000_000;
            actor.on_packet(init, &metrics, &status_tx);
            assert_eq!(actor.sessions[&peer].session.state(), SessionState::Up);
            assert_eq!(
                actor.sessions[&peer].tx_interval_us,
                Some(5_000_000),
                "Init raises the negotiated Tx interval to the peer's 5 s RequiredMinRx"
            );

            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            let dropped = recv_packets(&receiver);
            assert_eq!(dropped.len(), 1, "first AdminDown is dropped");
            assert_eq!(dropped[0].state, SessionState::AdminDown);

            let remote_detect = std::time::Duration::from_secs(15);
            let linger_window = std::time::Duration::from_secs(15);
            let mut retries_before_end = 0;
            let mut at_or_after_end = 0;
            let mut admin_down_at = None;
            for tick in 1..=1_600u64 {
                tokio::time::advance(std::time::Duration::from_millis(10)).await;
                actor.fire_due_timers(&metrics, &status_tx);
                let elapsed = std::time::Duration::from_millis(tick * 10);
                for packet in recv_packets(&receiver) {
                    assert_eq!(packet.state, SessionState::AdminDown);
                    if elapsed < linger_window {
                        retries_before_end += 1;
                    } else {
                        at_or_after_end += 1;
                    }
                    let _ = remote.handle(Event::PacketReceived(packet));
                    if remote.state() == SessionState::Down && remote.remote_admin_down() {
                        admin_down_at = Some((admin_down_at.unwrap_or(elapsed)).min(elapsed));
                    }
                }
            }
            assert!(
                retries_before_end > 0,
                "AdminDown retry must fit inside the remote's 15 s detection window"
            );
            assert_eq!(
                at_or_after_end, 0,
                "AdminDown linger must stop at the 15 s remote detection window"
            );
            let seen = admin_down_at.expect("remote never received a surviving AdminDown retry");
            assert!(
                seen < remote_detect,
                "remote observed AdminDown at {seen:?}, after its {remote_detect:?} window"
            );
        }

        /// A peer Poll raises `RequiredMinRx` to 5 s while our Final reply cannot
        /// be sent, so the last successfully transmitted packet cached only
        /// 300 ms. Removing the session before another successful send must
        /// still use the current 5 s `RequiredMinRx` for both the linger window
        /// and retry cadence.
        #[tokio::test(start_paused = true)]
        async fn admin_down_linger_covers_poll_interval_after_failed_final() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let mut params = reload_params("127.0.0.2", 1);
            params.desired_min_tx_us = 300_000;
            params.required_min_rx_us = 300_000;
            params.detect_mult = 3;
            let (mut actor, receiver) =
                actor_with_receiver_params(params, &metrics, &status_tx).await;
            let ours = actor.sessions[&peer].local_discriminator;

            tokio::time::advance(std::time::Duration::from_millis(1_000)).await;
            actor.fire_due_timers(&metrics, &status_tx);
            let bootstrap = recv_packets(&receiver);
            assert_eq!(bootstrap.len(), 1, "initial bootstrap Down packet");

            let (mut remote, _) = Session::new(SessionConfig {
                local_discriminator: 0xdead,
                desired_min_tx_interval_us: 300_000,
                required_min_rx_interval_us: 5_000_000,
                detect_mult: 3,
            })
            .expect("remote session config");
            let _ = remote.handle(Event::PacketReceived(bootstrap[0].clone()));

            let init = peer_packet(peer, ours, SessionState::Init, 300_000, 3);
            actor.on_packet(init, &metrics, &status_tx);
            assert_eq!(actor.sessions[&peer].session.state(), SessionState::Up);
            tokio::time::advance(std::time::Duration::from_millis(300)).await;
            actor.fire_due_timers(&metrics, &status_tx);
            let up = recv_packets(&receiver);
            assert_eq!(up.len(), 1, "first Up packet");
            assert_eq!(up[0].state, SessionState::Up);
            let _ = remote.handle(Event::PacketReceived(up[0].clone()));
            assert_eq!(remote.state(), SessionState::Up);
            assert_eq!(
                actor.sessions[&peer].last_tx_remote_min_rx_us,
                Some(300_000),
                "last successful Up packet cached 300 ms RequiredMinRx"
            );

            let mut poll = peer_packet(peer, ours, SessionState::Up, 300_000, 3);
            poll.packet.poll = true;
            poll.packet.required_min_rx_interval = 5_000_000;
            let tx = actor.tx_v4.take();
            actor.on_packet(poll, &metrics, &status_tx);
            actor.tx_v4 = tx;
            assert_eq!(
                actor.sessions[&peer].tx_interval_us,
                Some(5_000_000),
                "Poll raises the negotiated Tx interval to 5 s"
            );
            assert_eq!(
                actor.sessions[&peer].last_tx_remote_min_rx_us,
                Some(300_000),
                "failed Final must leave the cached RequiredMinRx at 300 ms"
            );

            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            let dropped = recv_packets(&receiver);
            assert_eq!(dropped.len(), 1, "first AdminDown is dropped");
            assert_eq!(dropped[0].state, SessionState::AdminDown);

            let remote_detect = std::time::Duration::from_secs(15);
            let linger_window = std::time::Duration::from_secs(15);
            let mut retries_before_end = 0;
            let mut at_or_after_end = 0;
            let mut admin_down_at = None;
            for tick in 1..=1_600u64 {
                tokio::time::advance(std::time::Duration::from_millis(10)).await;
                actor.fire_due_timers(&metrics, &status_tx);
                let elapsed = std::time::Duration::from_millis(tick * 10);
                for packet in recv_packets(&receiver) {
                    assert_eq!(packet.state, SessionState::AdminDown);
                    if elapsed < linger_window {
                        retries_before_end += 1;
                    } else {
                        at_or_after_end += 1;
                    }
                    let _ = remote.handle(Event::PacketReceived(packet));
                    if remote.state() == SessionState::Down && remote.remote_admin_down() {
                        admin_down_at = Some((admin_down_at.unwrap_or(elapsed)).min(elapsed));
                    }
                }
            }
            assert!(
                retries_before_end > 0,
                "AdminDown retry must fit inside the remote's 15 s detection window"
            );
            assert_eq!(
                at_or_after_end, 0,
                "AdminDown linger must stop at the 15 s remote detection window"
            );
            let seen = admin_down_at.expect("remote never received a surviving AdminDown retry");
            assert!(
                seen < remote_detect,
                "remote observed AdminDown at {seen:?}, after its {remote_detect:?} window"
            );
        }

        /// With `DetectMult` 1, the remote detection window equals one retry
        /// interval. The linger must extend itself to cover at least one
        /// retry rather than expiring on the first scheduled retransmission.
        #[tokio::test(start_paused = true)]
        async fn admin_down_linger_extends_window_when_one_retry_cannot_fit() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let mut params = reload_params("127.0.0.2", 1);
            params.desired_min_tx_us = 5_000_000;
            params.required_min_rx_us = 300_000;
            params.detect_mult = 1;
            let (mut actor, receiver) =
                actor_with_receiver_params(params, &metrics, &status_tx).await;
            let ours = actor.sessions[&peer].local_discriminator;

            let mut init = peer_packet(peer, ours, SessionState::Init, 5_000_000, 1);
            init.packet.required_min_rx_interval = 5_000_000;
            actor.on_packet(init, &metrics, &status_tx);
            assert_eq!(actor.sessions[&peer].session.state(), SessionState::Up);
            assert_eq!(actor.sessions[&peer].tx_interval_us, Some(5_000_000));
            assert_eq!(recv_packets(&receiver)[0].state, SessionState::Up);

            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            let now = Instant::now();
            let linger = actor
                .lingering
                .get(&peer)
                .expect("linger starts on removal");
            assert_eq!(
                linger.end_at.duration_since(now),
                std::time::Duration::from_secs(10),
                "one-retry window is extended to two retry intervals"
            );
            assert_eq!(linger.tx_interval_us, 5_000_000);
            assert_eq!(recv_packets(&receiver).len(), 1, "initial AdminDown");

            let linger_window = std::time::Duration::from_secs(10);
            let mut retries_before_end = 0;
            let mut at_or_after_end = 0;
            for tick in 1..=1_100u64 {
                tokio::time::advance(std::time::Duration::from_millis(10)).await;
                actor.fire_due_timers(&metrics, &status_tx);
                let elapsed = std::time::Duration::from_millis(tick * 10);
                for packet in recv_packets(&receiver) {
                    assert_eq!(packet.state, SessionState::AdminDown);
                    if elapsed < linger_window {
                        retries_before_end += 1;
                    } else {
                        at_or_after_end += 1;
                    }
                }
            }
            assert!(
                retries_before_end > 0,
                "DetectMult 1 must still fit one AdminDown retry before expiry"
            );
            assert_eq!(
                at_or_after_end, 0,
                "extended linger must respect its new bound"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn shutdown_with_admin_down_linger_is_bounded() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let (mut actor, receiver) =
                actor_with_receiver("127.0.0.2", &metrics, &status_tx).await;
            drive_session_up(&mut actor, peer, &metrics, &status_tx);
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            assert_eq!(recv_packets(&receiver).len(), 1, "initial AdminDown");
            assert!(
                actor
                    .timers
                    .iter()
                    .any(|timer| timer.0.kind == DeadlineKind::AdminDown),
                "a future AdminDown retry must be pending before shutdown"
            );
            assert!(!actor.lingering.is_empty(), "linger must be active");

            actor.drain(&metrics, &status_tx);
            assert!(actor.lingering.is_empty(), "drain drops linger state");
            assert!(
                actor
                    .timers
                    .iter()
                    .all(|timer| timer.0.kind != DeadlineKind::AdminDown),
                "drain leaves no AdminDown deadline"
            );
            assert!(status_tx.borrow().is_empty(), "shutdown clears status");
            let _ = recv_packets(&receiver);
            tokio::time::advance(std::time::Duration::from_secs(2)).await;
            actor.fire_due_timers(&metrics, &status_tx);
            assert!(
                recv_packets(&receiver).is_empty(),
                "no AdminDown packet may follow drain"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn required_min_rx_zero_sends_only_immediate_admin_down() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let (mut actor, receiver) =
                actor_with_receiver("127.0.0.2", &metrics, &status_tx).await;
            drive_session_up(&mut actor, peer, &metrics, &status_tx);
            let ours = actor.sessions[&peer].local_discriminator;
            let mut packet = peer_packet(peer, ours, SessionState::Up, 300_000, 3);
            packet.packet.required_min_rx_interval = 0;
            actor.on_packet(packet, &metrics, &status_tx);
            assert_eq!(actor.sessions[&peer].session.state(), SessionState::Up);

            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            let immediate = recv_packets(&receiver);
            assert_eq!(immediate.len(), 1, "only the immediate AdminDown");
            assert_eq!(immediate[0].state, SessionState::AdminDown);
            for _ in 0..300u64 {
                tokio::time::advance(std::time::Duration::from_millis(10)).await;
                actor.fire_due_timers(&metrics, &status_tx);
                assert!(
                    recv_packets(&receiver).is_empty(),
                    "RequiredMinRx=0 forbids periodic retries"
                );
            }
            assert!(!actor.lingering.contains_key(&peer));
        }

        #[tokio::test(start_paused = true)]
        async fn down_after_detection_expiry_sends_only_immediate_admin_down() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let mut params = reload_params("127.0.0.2", 1);
            params.desired_min_tx_us = 300_000;
            params.required_min_rx_us = 1_000_000;
            params.detect_mult = 3;
            let (mut actor, receiver) =
                actor_with_receiver_params(params, &metrics, &status_tx).await;
            let ours = actor.sessions[&peer].local_discriminator;
            let packet = peer_packet(peer, ours, SessionState::Init, 1_000_000, 3);
            actor.on_packet(packet, &metrics, &status_tx);
            assert_eq!(actor.sessions[&peer].session.state(), SessionState::Up);

            tokio::time::advance(std::time::Duration::from_secs(3)).await;
            actor.fire_due_timers(&metrics, &status_tx);
            assert_eq!(
                actor.sessions[&peer].session.state(),
                SessionState::Down,
                "session must have expired its 3 s detection timer"
            );
            let _ = recv_packets(&receiver);

            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            let immediate = recv_packets(&receiver);
            assert_eq!(immediate.len(), 1, "only the immediate AdminDown");
            assert_eq!(immediate[0].state, SessionState::AdminDown);
            for _ in 0..400u64 {
                tokio::time::advance(std::time::Duration::from_millis(10)).await;
                actor.fire_due_timers(&metrics, &status_tx);
                assert!(
                    recv_packets(&receiver).is_empty(),
                    "a Down session after expiry must not linger"
                );
            }
        }

        #[tokio::test(start_paused = true)]
        async fn replacement_while_old_linger_deadline_is_due_sends_no_old_admin_down() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let (mut actor, receiver) =
                actor_with_receiver("127.0.0.2", &metrics, &status_tx).await;
            drive_session_up(&mut actor, peer, &metrics, &status_tx);
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            let old_admin_down = recv_packets(&receiver);
            assert_eq!(old_admin_down.len(), 1, "initial AdminDown");
            let old_discriminator = old_admin_down[0].my_discriminator;

            // Advance past the old retry deadline without firing it.
            tokio::time::advance(std::time::Duration::from_millis(900)).await;
            assert!(
                actor.timers.iter().any(|timer| {
                    timer.0.kind == DeadlineKind::AdminDown && timer.0.at <= Instant::now()
                }),
                "old AdminDown deadline must be due"
            );

            let mut replacement = reload_params("127.0.0.2", 2);
            replacement.destination = receiver.local_addr().unwrap();
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: vec![replacement],
                },
                &metrics,
                &status_tx,
            );
            assert_eq!(actor.sessions[&peer].revision, 2);
            assert!(actor.lingering.is_empty());

            actor.fire_due_timers(&metrics, &status_tx);
            assert!(
                recv_packets(&receiver).is_empty(),
                "the old due deadline must not transmit"
            );
            let new_discriminator = actor.sessions[&peer].local_discriminator;
            assert_ne!(new_discriminator, old_discriminator);

            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            actor.fire_due_timers(&metrics, &status_tx);
            let first = recv_packets(&receiver);
            assert_eq!(first.len(), 1, "replacement's first transmitted packet");
            assert_eq!(first[0].state, SessionState::Down);
            assert_eq!(first[0].my_discriminator, new_discriminator);
            assert_ne!(first[0].state, SessionState::AdminDown);
        }

        #[tokio::test(start_paused = true)]
        async fn admin_down_linger_is_capped_at_five_minutes() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();

            // Case 1: peer advertises u32::MAX RequiredMinRx (71.58 min).
            // Immediate AdminDown goes out; no retry can legally fit inside
            // the 5-minute ceiling, so no lingering state or timer is kept.
            let (mut actor, receiver) =
                actor_with_receiver("127.0.0.2", &metrics, &status_tx).await;
            drive_session_up(&mut actor, peer, &metrics, &status_tx);
            let ours = actor.sessions[&peer].local_discriminator;
            let mut packet = peer_packet(peer, ours, SessionState::Up, 300_000, 3);
            packet.packet.required_min_rx_interval = u32::MAX;
            actor.on_packet(packet, &metrics, &status_tx);
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            let immediate = recv_packets(&receiver);
            assert_eq!(immediate.len(), 1, "immediate AdminDown");
            assert_eq!(immediate[0].state, SessionState::AdminDown);
            assert!(
                !actor.lingering.contains_key(&peer),
                "u32::MAX RequiredMinRx must not pin lingering state"
            );
            assert!(
                actor
                    .timers
                    .iter()
                    .all(|timer| timer.0.kind != DeadlineKind::AdminDown),
                "no AdminDown deadline may remain when no retry fits before cap"
            );

            // Case 2: peer advertises 120s RequiredMinRx with detect_mult=5
            // (uncapped 600s); capped to 300s so retries stop within 5 min.
            let mut params = reload_params("127.0.0.2", 1);
            params.detect_mult = 5;
            params.destination = receiver.local_addr().unwrap();
            let mut actor = socketless_actor(vec![params], &metrics, &status_tx);
            drive_session_up(&mut actor, peer, &metrics, &status_tx);
            let ours = actor.sessions[&peer].local_discriminator;
            let mut packet = peer_packet(peer, ours, SessionState::Up, 300_000, 3);
            packet.packet.required_min_rx_interval = 120_000_000;
            actor.on_packet(packet, &metrics, &status_tx);
            let removed_at = Instant::now();
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            let linger = actor
                .lingering
                .get(&peer)
                .expect("120s retry fits inside 300s cap");
            assert_eq!(
                linger.end_at.saturating_duration_since(removed_at),
                std::time::Duration::from_secs(300)
            );
            // Advance through 300s in 10s steps; lingering clears by 300s.
            for _ in 0..30u64 {
                tokio::time::advance(std::time::Duration::from_secs(10)).await;
                actor.fire_due_timers(&metrics, &status_tx);
            }
            assert!(
                !actor.lingering.contains_key(&peer),
                "linger must end by the 5-minute ceiling"
            );
        }

        #[tokio::test(start_paused = true)]
        async fn admin_down_linger_caps_local_profile_and_preserves_below_cap() {
            use super::*;
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _status_rx) = tokio::sync::watch::channel(Vec::new());
            let peer: IpAddr = "127.0.0.2".parse().unwrap();
            let receiver = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
            receiver.set_nonblocking(true).unwrap();

            // Local profile above cap (120s * 5 = 600s -> capped at 300s).
            let mut params = reload_params("127.0.0.2", 1);
            params.desired_min_tx_us = 120_000_000;
            params.detect_mult = 5;
            params.destination = receiver.local_addr().unwrap();
            let mut actor = socketless_actor(vec![params], &metrics, &status_tx);
            drive_session_up(&mut actor, peer, &metrics, &status_tx);
            let removed_at = Instant::now();
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            let linger = actor.lingering.get(&peer).expect("120s fits inside 300s");
            assert_eq!(
                linger.end_at.saturating_duration_since(removed_at),
                std::time::Duration::from_secs(300)
            );

            // Boundary below cap (1s * 255 = 255s < 300s) is preserved.
            let mut params = reload_params("127.0.0.2", 1);
            params.desired_min_tx_us = 1_000_000;
            params.detect_mult = 255;
            params.destination = receiver.local_addr().unwrap();
            let mut actor = socketless_actor(vec![params], &metrics, &status_tx);
            drive_session_up(&mut actor, peer, &metrics, &status_tx);
            let removed_at = Instant::now();
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: Vec::new(),
                },
                &metrics,
                &status_tx,
            );
            let linger = actor.lingering.get(&peer).expect("255s stays active");
            assert_eq!(
                linger.end_at.saturating_duration_since(removed_at),
                std::time::Duration::from_secs(255)
            );
        }

        /// Every accepted packet re-arms the detect timer. A flood from the
        /// session's peer must not grow the timer heap one node per packet.
        #[test]
        fn packet_flood_keeps_the_timer_heap_bounded() {
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _) = tokio::sync::watch::channel(Vec::new());
            let params = reload_params("127.0.0.2", 1);
            let mut actor = socketless_actor(vec![params.clone()], &metrics, &status_tx);
            let ours = actor.sessions[&params.peer].local_discriminator;
            for _ in 0..10_000 {
                let packet = peer_packet(params.peer, ours, SessionState::Init, u32::MAX, 255);
                actor.on_packet(packet, &metrics, &status_tx);
            }
            assert_eq!(
                actor.sessions[&params.peer].session.state(),
                SessionState::Up
            );
            let bound = 4 * actor.sessions.len() + 64;
            assert!(
                actor.timers.len() <= bound,
                "{} heap nodes after 10,000 packets; bound {bound}",
                actor.timers.len()
            );
            let entry = &actor.sessions[&params.peer];
            let live_detect = actor
                .timers
                .iter()
                .filter(|timer| {
                    timer.0.kind == DeadlineKind::Session(TimerKind::Detect)
                        && entry.epochs.get(&TimerKind::Detect) == Some(&timer.0.epoch)
                })
                .count();
            assert_eq!(live_detect, 1, "compaction keeps the live detect deadline");
        }

        /// An on-link sender that spoofs the peer's address cannot bounce an
        /// Up session with a zero-Your-Discriminator Down packet: only the
        /// peer's learned discriminator selects the session that way.
        #[test]
        fn spoofed_zero_your_discriminator_cannot_bounce_an_up_session() {
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _) = tokio::sync::watch::channel(Vec::new());
            let params = reload_params("127.0.0.2", 1);
            let mut actor = socketless_actor(vec![params.clone()], &metrics, &status_tx);
            let ours = actor.sessions[&params.peer].local_discriminator;
            let up = peer_packet(params.peer, ours, SessionState::Init, 300_000, 3);
            actor.on_packet(up, &metrics, &status_tx);
            let session = |actor: &super::Actor| {
                let s = &actor.sessions[&params.peer].session;
                (s.state(), s.remote_discriminator())
            };
            assert_eq!(session(&actor), (SessionState::Up, 0xdead));

            let mut spoof = peer_packet(params.peer, 0, SessionState::Down, 300_000, 3);
            spoof.packet.my_discriminator = 0xdead_beef;
            actor.on_packet(spoof, &metrics, &status_tx);
            assert_eq!(
                session(&actor),
                (SessionState::Up, 0xdead),
                "a forged bootstrap packet must not reset the session"
            );

            let peer_down = peer_packet(params.peer, 0, SessionState::Down, 300_000, 3);
            actor.on_packet(peer_down, &metrics, &status_tx);
            assert_eq!(session(&actor).0, SessionState::Down);
        }

        #[tokio::test(start_paused = true)]
        async fn zero_rx_holds_until_one_detection_time_after_the_last_packet() {
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _) = tokio::sync::watch::channel(Vec::new());
            let params = reload_params("127.0.0.2", 1);
            let mut actor = socketless_actor(vec![params.clone()], &metrics, &status_tx);
            let ours = actor.sessions[&params.peer].local_discriminator;
            let live_tx = |actor: &super::Actor| {
                actor.timers.iter().any(|timer| {
                    timer.0.kind == DeadlineKind::Session(TimerKind::Tx)
                        && actor.sessions[&params.peer].epochs.get(&TimerKind::Tx)
                            == Some(&timer.0.epoch)
                })
            };
            for _ in 0..3 {
                let mut packet = peer_packet(params.peer, ours, SessionState::Down, 300_000, 3);
                packet.packet.required_min_rx_interval = 0;
                actor.on_packet(packet, &metrics, &status_tx);
                tokio::time::advance(std::time::Duration::from_millis(899)).await;
                actor.fire_due_timers(&metrics, &status_tx);
                assert_eq!(
                    actor.sessions[&params.peer].session.state(),
                    SessionState::Init
                );
                assert!(!live_tx(&actor));
            }
            tokio::time::advance(std::time::Duration::from_millis(1)).await;
            actor.fire_due_timers(&metrics, &status_tx);
            assert_eq!(
                actor.sessions[&params.peer].session.state(),
                SessionState::Down
            );
            assert!(live_tx(&actor));
        }

        /// A peer advertising the largest Desired Min TX and multiplier, then
        /// going silent, is detected down within five minutes rather than the
        /// ~71.6-minute window its fields would otherwise select.
        #[tokio::test(start_paused = true)]
        async fn huge_advertised_interval_is_detected_within_the_clamp() {
            let metrics = rustbgpd_telemetry::BgpMetrics::new();
            let (status_tx, _) = tokio::sync::watch::channel(Vec::new());
            let params = reload_params("127.0.0.2", 1);
            let mut actor = socketless_actor(vec![params.clone()], &metrics, &status_tx);
            let ours = actor.sessions[&params.peer].local_discriminator;
            let packet = peer_packet(params.peer, ours, SessionState::Init, u32::MAX, 255);
            actor.on_packet(packet, &metrics, &status_tx);
            assert_eq!(
                actor.sessions[&params.peer].session.state(),
                SessionState::Up
            );
            tokio::time::advance(std::time::Duration::from_secs(299)).await;
            actor.fire_due_timers(&metrics, &status_tx);
            assert_eq!(
                actor.sessions[&params.peer].session.state(),
                SessionState::Up,
                "detection must not fire before the clamp"
            );
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            actor.fire_due_timers(&metrics, &status_tx);
            assert_eq!(
                actor.sessions[&params.peer].session.state(),
                SessionState::Down
            );
            assert_eq!(
                actor.sessions[&params.peer].last_diagnostic,
                Diagnostic::ControlDetectionTimeExpired
            );
        }

        /// An interface-only neighbor's session is labelled `interface:eth1`,
        /// which carries no `%`: its status row and its transitions still name
        /// the interface, as `GetBfdSessions` and the event stream report it.
        #[test]
        fn an_interface_only_session_reports_its_interface() {
            use super::*;
            let metrics = BgpMetrics::new();
            let (status_tx, status_rx) = watch::channel(Vec::new());
            let (event_tx, mut event_rx) = broadcast::channel(8);
            let (state_change_tx, mut state_rx) = super::super::state_change_channel();
            let mut actor = Actor {
                links: LinkStateFeed::default(),
                configured_peers: HashSet::new(),
                sessions: BTreeMap::new(),
                lingering: BTreeMap::new(),
                next_linger_generation: 0,
                discriminators: DiscriminatorAllocator::new(),
                by_discriminator: HashMap::new(),
                timers: BinaryHeap::new(),
                tx_v4: None,
                tx_v6: None,
                multihop_tx_v4: None,
                multihop_tx_v6: None,
                event_tx,
                state_change_tx,
                jitter_state: 1,
            };
            let mut bound = reload_params("fe80::1", 1);
            bound.scope_id = Some(7);
            bound.peer_label = rustbgpd_telemetry::interface_peer_label("eth1");
            bound.peer_interface = "eth1".to_string();
            let peer = bound.peer;
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: vec![bound],
                },
                &metrics,
                &status_tx,
            );
            // Mutation-red: parsing the label for its `%` scope reports "".
            let interfaces: Vec<String> = status_rx
                .borrow()
                .iter()
                .map(|status| status.peer_interface.clone())
                .collect();
            assert_eq!(interfaces, ["eth1"]);
            let ack = state_rx.try_recv().expect("reconcile ack");
            assert_eq!(
                (ack.state, ack.previous),
                (SessionState::Down, None),
                "the reconcile ack is a level report"
            );
            let local = actor.sessions[&peer].local_discriminator;
            let actions =
                actor
                    .sessions
                    .get_mut(&peer)
                    .unwrap()
                    .session
                    .handle(Event::PacketReceived(ControlPacket {
                        diagnostic: Diagnostic::None,
                        state: SessionState::Init,
                        poll: false,
                        final_bit: false,
                        control_plane_independent: false,
                        auth_present: false,
                        demand: false,
                        multipoint: false,
                        detect_mult: 3,
                        my_discriminator: 77,
                        your_discriminator: local,
                        desired_min_tx_interval: 300_000,
                        required_min_rx_interval: 300_000,
                        required_min_echo_rx_interval: 0,
                    }));
            actor.apply(peer, actions, &metrics);
            let change = state_rx
                .try_recv()
                .expect("the Down→Up transition reaches the coupling channel");
            assert_eq!(change.state, SessionState::Up);
            assert_eq!(
                change.previous,
                Some(SessionState::Down),
                "the edge carries its actual previous state, not an unconditional marker"
            );
            let up = event_rx.try_recv().expect("the transition is broadcast");
            assert_eq!(up.peer_interface, "eth1");
        }

        /// A link-local member moves from eth0 to eth1 in one reload while its
        /// BFD session is Up. The retired session's final Up→AdminDown must
        /// count against its own value, never the replacement's, and that
        /// value must not survive the reload.
        #[test]
        #[expect(
            clippy::too_many_lines,
            reason = "drive one session Up, move it, and check every BFD series in one ordered flow"
        )]
        fn bfd_interface_move_retires_old_value_without_touching_replacement() {
            use super::*;
            let metrics = BgpMetrics::new();
            let (status_tx, status_rx) = watch::channel(Vec::new());
            let (event_tx, mut event_rx) = broadcast::channel(8);
            let (state_change_tx, _state_rx) = super::super::state_change_channel();
            let mut actor = Actor {
                links: LinkStateFeed::default(),
                configured_peers: HashSet::new(),
                sessions: BTreeMap::new(),
                lingering: BTreeMap::new(),
                next_linger_generation: 0,
                discriminators: DiscriminatorAllocator::new(),
                by_discriminator: HashMap::new(),
                timers: BinaryHeap::new(),
                tx_v4: None,
                tx_v6: None,
                multihop_tx_v4: None,
                multihop_tx_v6: None,
                event_tx,
                state_change_tx,
                jitter_state: 1,
            };
            let mut old = reload_params("fe80::1", 1);
            old.scope_id = Some(1);
            old.peer_label = "fe80::1%eth0".to_string();
            old.peer_interface = "eth0".to_string();
            let peer = old.peer;
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: vec![old.clone()],
                },
                &metrics,
                &status_tx,
            );
            // Status rows keep a bare address beside the session's interface.
            let published = |rx: &watch::Receiver<Vec<BfdStatus>>| {
                rx.borrow()
                    .iter()
                    .map(|status| (status.peer, status.peer_interface.clone()))
                    .collect::<Vec<_>>()
            };
            assert_eq!(published(&status_rx), [(peer, "eth0".to_string())]);
            let local = actor.sessions[&peer].local_discriminator;
            let actions =
                actor
                    .sessions
                    .get_mut(&peer)
                    .unwrap()
                    .session
                    .handle(Event::PacketReceived(ControlPacket {
                        diagnostic: Diagnostic::None,
                        state: SessionState::Init,
                        poll: false,
                        final_bit: false,
                        control_plane_independent: false,
                        auth_present: false,
                        demand: false,
                        multipoint: false,
                        detect_mult: 3,
                        my_discriminator: 77,
                        your_discriminator: local,
                        desired_min_tx_interval: 300_000,
                        required_min_rx_interval: 300_000,
                        required_min_echo_rx_interval: 0,
                    }));
            actor.apply(peer, actions, &metrics);
            assert_eq!(actor.sessions[&peer].session.state(), SessionState::Up);
            let up = event_rx.try_recv().expect("the Up transition is broadcast");
            assert_eq!(
                (up.peer, up.peer_interface.as_str(), up.new_state),
                (peer, "eth0", SessionState::Up)
            );

            // The peer manager deletes eth0 (reaping its value) and adds eth1
            // before the BFD reload commits.
            metrics.reap_peer_series("fe80::1%eth0");
            let mut replacement = old;
            replacement.revision = 2;
            replacement.scope_id = Some(2);
            replacement.peer_label = "fe80::1%eth1".to_string();
            replacement.peer_interface = "eth1".to_string();
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: vec![replacement],
                },
                &metrics,
                &status_tx,
            );
            assert_eq!(published(&status_rx), [(peer, "eth1".to_string())]);

            let bfd_series: Vec<(String, String, f64)> = metrics
                .registry()
                .gather()
                .iter()
                .filter(|family| family.name().starts_with("bfd_session_"))
                .flat_map(|family| {
                    family.get_metric().iter().map(|metric| {
                        let value = if family.name().ends_with("_total") {
                            metric.get_counter().get_value()
                        } else {
                            metric.get_gauge().get_value()
                        };
                        let peer = metric
                            .get_label()
                            .iter()
                            .find(|label| label.name() == "peer")
                            .unwrap()
                            .value()
                            .to_owned();
                        (family.name().to_owned(), peer, value)
                    })
                })
                .collect();
            assert!(
                !bfd_series
                    .iter()
                    .any(|(name, peer, value)| name == "bfd_session_flaps_total"
                        && peer == "fe80::1%eth1"
                        && *value > 0.0),
                "the retired session's flap must not count against eth1: {bfd_series:?}"
            );
            assert_eq!(
                bfd_series,
                [("bfd_session_up".to_owned(), "fe80::1%eth1".to_owned(), 0.0)],
                "no fe80::1%eth0 BFD series may outlive the retirement"
            );
        }

        /// Dynamic-range sessions are labelled by their source address and
        /// leave the desired set when their BGP session ends: under churn
        /// through many addresses the BFD series stay bounded by the live
        /// sessions, as the dynamic neighbors' own series are.
        #[test]
        fn churned_dynamic_sessions_leave_no_bfd_series_behind() {
            use super::*;
            let metrics = BgpMetrics::new();
            let (status_tx, status_rx) = watch::channel(Vec::new());
            let (event_tx, _event_rx) = broadcast::channel(8);
            let (state_change_tx, _state_rx) = super::super::state_change_channel();
            let mut actor = Actor {
                links: LinkStateFeed::default(),
                configured_peers: HashSet::new(),
                sessions: BTreeMap::new(),
                lingering: BTreeMap::new(),
                next_linger_generation: 0,
                discriminators: DiscriminatorAllocator::new(),
                by_discriminator: HashMap::new(),
                timers: BinaryHeap::new(),
                tx_v4: None,
                tx_v6: None,
                multihop_tx_v4: None,
                multihop_tx_v6: None,
                event_tx,
                state_change_tx,
                jitter_state: 1,
            };
            let steady = reload_params("192.0.2.1", 1);
            let series = |metrics: &BgpMetrics| {
                metrics
                    .registry()
                    .gather()
                    .iter()
                    .filter(|family| family.name().starts_with("bfd_session_"))
                    .map(|family| family.get_metric().len())
                    .sum::<usize>()
            };
            for (revision, host) in (2..).zip(10u8..60) {
                let churned = reload_params(&format!("198.51.100.{host}"), revision);
                for sessions in [vec![steady.clone(), churned], vec![steady.clone()]] {
                    actor.reconcile(&BfdRuntimeConfig { sessions }, &metrics, &status_tx);
                }
            }
            assert_eq!(status_rx.borrow().len(), 1);
            assert_eq!(series(&metrics), 1, "only the steady session's gauge");
        }

        // MSG_MORE keeps one unfinished datagram charged to the UDP socket.
        // Fill it before registering with Tokio so there is no cached writable
        // edge. A duplicate descriptor lets the test release the buffer later.
        fn full_bfd_socket(dst: SocketAddr) -> (FamilySockets, std::net::UdpSocket) {
            let tx = tx_socket(dst.is_ipv6(), None).unwrap();
            let socket = socket2::SockRef::from(&tx);
            socket.set_send_buffer_size(2048).unwrap();
            let payload = [0; 8192];
            assert!(socket.send_buffer_size().unwrap() < payload.len());
            socket
                .send_to_with_flags(&payload, &dst.into(), libc::MSG_MORE)
                .unwrap();
            let release = tx.try_clone().unwrap();
            let pair = FamilySockets {
                rx: tokio::net::UdpSocket::from_std(super::rx_socket(dst.is_ipv6(), 0).unwrap())
                    .unwrap(),
                tx: tokio::net::UdpSocket::from_std(tx).unwrap(),
            };
            (pair, release)
        }

        async fn expect_poll_answer(receiver: &tokio::net::UdpSocket, actor: SocketAddr) {
            // By the third periodic packet every blocked timer has fired,
            // regardless of jitter. Use the advertised discriminator to bring
            // the healthy session Up and require a Final outside its timer.
            let mut buf = [0; 64];
            for _ in 0..3 {
                assert_eq!(receiver.recv(&mut buf).await.unwrap(), 24);
            }
            let local = ControlPacket::decode(&buf[..24]).unwrap().my_discriminator;
            let mut poll = control_packet(77);
            poll.state = SessionState::Init;
            poll.your_discriminator = local;
            poll.poll = true;
            let peer = tx_socket(actor.is_ipv6(), None).unwrap();
            peer.send_to(&poll.encode(), actor).unwrap();
            loop {
                let len = receiver.recv(&mut buf).await.unwrap();
                let answer = ControlPacket::decode(&buf[..len]).unwrap();
                if answer.final_bit {
                    assert!(!answer.poll);
                    assert_eq!(answer.state, SessionState::Up);
                    assert_eq!(answer.your_discriminator, poll.my_discriminator);
                    return;
                }
            }
        }

        async fn expect_transmit_recovery(
            sink: &tokio::net::UdpSocket,
            releases: &[std::net::UdpSocket],
        ) {
            let dst = sink.local_addr().unwrap();
            let mut buf = [0; 64];
            for socket in releases {
                socket.send_to(&[0], dst).unwrap();
            }
            for _ in releases {
                assert_eq!(sink.recv(&mut buf).await.unwrap(), buf.len());
            }
            let mut sources = std::collections::HashSet::new();
            while sources.len() < releases.len() {
                let (len, from) = sink.recv_from(&mut buf).await.unwrap();
                assert_eq!(len, 24);
                sources.insert(from.port());
            }
        }

        fn assert_transmit_drops(metrics: &rustbgpd_telemetry::BgpMetrics, blocked: usize) {
            let drops = metrics
                .registry()
                .gather()
                .into_iter()
                .find(|family| family.name() == "bfd_transmit_drops_total")
                .unwrap();
            let minimum = if blocked == 2 { 2.0 } else { 1.0 };
            assert!(drops.get_metric()[0].get_counter().get_value() >= minimum);
        }

        async fn check_bfd_backpressure(blocked: &str, healthy: &str) {
            use super::*;
            use tokio::time::timeout;

            let sink = UdpSocket::bind((blocked, 0)).await.unwrap();
            let dst = sink.local_addr().unwrap();
            let receiver = UdpSocket::bind((healthy, 0)).await.unwrap();
            let mut live = reload_params(healthy, 1);
            live.destination = receiver.local_addr().unwrap();
            let pair = loopback_family_sockets(live.peer.is_ipv6()).unwrap();
            enable_recv_ttl(pair.rx.as_raw_fd(), live.peer.is_ipv6()).unwrap();
            let actor = pair.rx.local_addr().unwrap();
            pair.tx.writable().await.unwrap();

            // The IPv4-only case blocks multihop but keeps single-hop live.
            // Across families block both modes on the same loopback sink.
            let (multi, release_multi) = full_bfd_socket(dst);
            let mut remote = reload_params(
                if dst.is_ipv6() {
                    "2001:db8::2"
                } else {
                    "127.0.0.2"
                },
                1,
            );
            remote.multihop = true;
            remote.destination = dst;
            let mut sessions = vec![live, remote];
            let mut releases = vec![release_multi];
            let single = (blocked != healthy).then(|| {
                let (single, release) = full_bfd_socket(dst);
                releases.push(release);
                let mut peer = reload_params(blocked, 1);
                peer.destination = dst;
                sessions.push(peer);
                single
            });
            let (v4, v6) = if actor.is_ipv6() {
                (single, Some(pair))
            } else {
                (Some(pair), single)
            };
            let (multi_v4, multi_v6) = if dst.is_ipv6() {
                (None, Some(multi))
            } else {
                (Some(multi), None)
            };
            let prepared = PreparedRuntime {
                single_hop: Some(RuntimeSockets { v4, v6 }),
                multihop: Some(RuntimeSockets {
                    v4: multi_v4,
                    v6: multi_v6,
                }),
            };
            let count = sessions.len();
            let desired = BfdRuntimeConfig { sessions };
            let (_desired_tx, desired_rx) = watch::channel(desired.clone());
            let (reload_tx, reload_rx) = mpsc::channel(1);
            let (status_tx, _status_rx) = watch::channel(Vec::new());
            let (event_tx, _) = broadcast::channel(8);
            let (state_tx, _) = super::super::state_change_channel();
            let metrics = BgpMetrics::new();
            let handle = spawn_prepared_with_reload(
                Some(prepared),
                desired_rx,
                metrics.clone(),
                status_tx,
                event_tx,
                state_tx,
                CancellationToken::new(),
                reload_rx,
                LinkStateFeed::default(),
            );
            let timers =
                timeout(Duration::from_secs(4), expect_poll_answer(&receiver, actor)).await;
            let (reply, applied) = oneshot::channel();
            reload_tx
                .send(BfdReloadCommand {
                    prepared: None,
                    desired,
                    reply,
                })
                .await
                .unwrap();
            let ack = timeout(Duration::from_millis(200), applied).await;
            assert!(
                ack.is_ok(),
                "reload stalled; {healthy} progress: {timers:?}"
            );
            assert_eq!(ack.unwrap().unwrap().len(), count);
            timers.expect("healthy session stopped transmitting or answering Poll");
            assert_transmit_drops(&metrics, releases.len());

            // Include the corked datagrams in the same deadline as recovery.
            timeout(
                Duration::from_secs(3),
                expect_transmit_recovery(&sink, &releases),
            )
            .await
            .expect("all blocked timers must resume sending");
            handle.shutdown().await;
        }

        #[tokio::test(start_paused = true)]
        async fn bfd_full_multihop_socket_keeps_ipv4_single_hop_live() {
            check_bfd_backpressure("127.0.0.1", "127.0.0.1").await;
        }

        #[tokio::test(start_paused = true)]
        async fn bfd_full_sockets_keep_the_other_family_live_in_both_directions() {
            if std::net::UdpSocket::bind("[::1]:0").is_err() {
                eprintln!("skipping cross-family cases: no usable IPv6 loopback");
                return;
            }
            check_bfd_backpressure("127.0.0.1", "::1").await;
            check_bfd_backpressure("::1", "127.0.0.1").await;
        }

        #[tokio::test(start_paused = true)]
        async fn bfd_cancelled_reload_preserves_a_newer_disable_and_releases_its_sockets() {
            use super::*;
            let initial = BfdRuntimeConfig {
                sessions: vec![reload_params("127.0.0.2", 1)],
            };
            let (desired_tx, desired_rx) = watch::channel(initial.clone());
            let (reload_tx, reload_rx) = mpsc::channel(1);
            let (status_tx, mut status_rx) = watch::channel(Vec::new());
            let (events, _) = broadcast::channel(8);
            let (states, _) = super::super::state_change_channel();
            let sockets = || RuntimeSockets {
                v4: Some(loopback_family_sockets(false).unwrap()),
                v6: None,
            };
            let handle = spawn_prepared_with_reload(
                Some(PreparedRuntime {
                    single_hop: Some(sockets()),
                    multihop: None,
                }),
                desired_rx,
                BgpMetrics::new(),
                status_tx,
                events,
                states,
                CancellationToken::new(),
                reload_rx,
                LinkStateFeed::default(),
            );
            status_rx.changed().await.unwrap();
            assert_eq!(status_rx.borrow().len(), 1);

            // No yield: both inputs are ready when the biased actor resumes.
            let extra = sockets();
            let reserved = extra.v4.as_ref().unwrap().rx.local_addr().unwrap();
            let (reply, applied) = oneshot::channel();
            reload_tx
                .try_send(BfdReloadCommand {
                    prepared: Some(PreparedRuntime {
                        single_hop: None,
                        multihop: Some(extra),
                    }),
                    desired: initial.clone(),
                    reply,
                })
                .unwrap();
            drop(applied);
            let mut disabled = initial;
            disabled.sessions[0].enabled = false;
            desired_tx.send_replace(disabled);
            tokio::time::timeout(Duration::from_secs(1), status_rx.wait_for(Vec::is_empty))
                .await
                .expect("cancelled command swallowed the disable")
                .unwrap();
            let _released =
                std::net::UdpSocket::bind(reserved).expect("cancelled socket still installed");
            handle.shutdown().await;
        }

        #[tokio::test]
        async fn bfd_reload_starts_first_member_on_socketless_actor_and_acknowledges_removal() {
            use super::*;
            let (desired_tx, desired_rx) = watch::channel(BfdRuntimeConfig::default());
            let (reload_tx, reload_rx) = mpsc::channel(1);
            let (status_tx, status_rx) = watch::channel(Vec::new());
            let (event_tx, _) = broadcast::channel(8);
            let (state_tx, _) = super::super::state_change_channel();
            let handle = spawn_prepared_with_reload(
                None,
                desired_rx,
                BgpMetrics::new(),
                status_tx,
                event_tx,
                state_tx,
                CancellationToken::new(),
                reload_rx,
                LinkStateFeed::default(),
            );
            let prepared = PreparedRuntime {
                single_hop: Some(RuntimeSockets {
                    v4: Some(loopback_family_sockets(false).unwrap()),
                    v6: None,
                }),
                multihop: None,
            };
            let desired = BfdRuntimeConfig {
                sessions: vec![reload_params("127.0.0.2", 1)],
            };
            let (reply, applied) = oneshot::channel();
            reload_tx
                .send(BfdReloadCommand {
                    prepared: Some(prepared),
                    desired: desired.clone(),
                    reply,
                })
                .await
                .unwrap();
            let states = applied.await.unwrap();
            assert_eq!(states.len(), 1);
            assert_eq!(
                states[0].previous, None,
                "reload acknowledgement is a level report, never a transition"
            );
            assert_eq!(status_rx.borrow().len(), 1);
            desired_tx.send_replace(desired);
            let (reply, applied) = oneshot::channel();
            reload_tx
                .send(BfdReloadCommand {
                    prepared: None,
                    desired: BfdRuntimeConfig::default(),
                    reply,
                })
                .await
                .unwrap();
            assert_eq!(applied.await.unwrap().len(), 0);
            assert!(status_rx.borrow().is_empty());
            handle.shutdown().await;
        }

        #[test]
        fn deadline_ord_is_consistent_with_eq() {
            let now = Instant::now();
            let later = now + std::time::Duration::from_millis(1);
            let a = deadline(now, "10.0.0.1", TimerKind::Tx, 0);
            // Same `at`, different fields: Ord must NOT report Equal (that would
            // violate the Ord/Eq contract for the BinaryHeap).
            let same_at = deadline(now, "10.0.0.2", TimerKind::Detect, 1);
            assert_ne!(a, same_at);
            assert_ne!(a.cmp(&same_at), std::cmp::Ordering::Equal);
            // Identical fields compare Equal and are Eq.
            let clone = deadline(now, "10.0.0.1", TimerKind::Tx, 0);
            assert_eq!(a, clone);
            assert_eq!(a.cmp(&clone), std::cmp::Ordering::Equal);
            // `at` is still the primary key.
            assert!(a < deadline(later, "10.0.0.0", TimerKind::Tx, 0));
        }

        #[test]
        fn kind_key_is_injective() {
            let keys = [
                kind_key(DeadlineKind::Session(TimerKind::Tx)),
                kind_key(DeadlineKind::Session(TimerKind::Detect)),
                kind_key(DeadlineKind::AdminDown),
            ];
            assert_eq!(
                keys.iter()
                    .copied()
                    .collect::<std::collections::HashSet<_>>()
                    .len(),
                3
            );
        }

        #[test]
        fn transmit_destination_scopes_only_link_local_ipv6() {
            use super::super::{BfdRuntimeConfigError, bfd_destination};

            let link_local: IpAddr = "fe80::2".parse().unwrap();
            assert_eq!(
                bfd_destination(link_local, Some(17), false),
                Ok(SocketAddr::V6(SocketAddrV6::new(
                    "fe80::2".parse().unwrap(),
                    3784,
                    0,
                    17
                )))
            );
            assert_eq!(
                bfd_destination(link_local, None, false),
                Err(BfdRuntimeConfigError(
                    "BFD peer fe80::2 is IPv6 link-local but has no interface scope".to_string()
                )),
                "link-local transmit must fail closed without a scope"
            );
            assert_eq!(
                bfd_destination(link_local, Some(0), false),
                Err(BfdRuntimeConfigError(
                    "BFD peer fe80::2 has invalid zero interface scope".to_string()
                )),
                "link-local transmit must fail closed with an invalid scope"
            );

            let global_v6: IpAddr = "2001:db8::2".parse().unwrap();
            assert_eq!(
                bfd_destination(global_v6, None, false),
                Ok("[2001:db8::2]:3784".parse().unwrap())
            );
            let global_v4: IpAddr = "192.0.2.2".parse().unwrap();
            assert_eq!(
                bfd_destination(global_v4, None, false),
                Ok("192.0.2.2:3784".parse().unwrap())
            );
        }

        #[test]
        fn transmit_destination_uses_multihop_port_and_rejects_link_local() {
            use super::super::bfd_destination;

            // RFC 5883 §5: multihop control packets go to UDP/4784.
            assert_eq!(
                bfd_destination("192.0.2.2".parse().unwrap(), None, true),
                Ok("192.0.2.2:4784".parse().unwrap())
            );
            assert_eq!(
                bfd_destination("2001:db8::2".parse().unwrap(), None, true),
                Ok("[2001:db8::2]:4784".parse().unwrap())
            );
            // Single-hop stays on 3784 — the port is the only difference.
            assert_eq!(
                bfd_destination("192.0.2.2".parse().unwrap(), None, false),
                Ok("192.0.2.2:3784".parse().unwrap())
            );
            // A link-local peer is adjacent by definition: fail closed even
            // when a scope is supplied.
            let link_local: IpAddr = "fe80::2".parse().unwrap();
            for scope in [None, Some(17)] {
                let error = bfd_destination(link_local, scope, true)
                    .expect_err("link-local multihop must fail closed");
                assert!(
                    error.to_string().contains("multihop") && error.to_string().contains("fe80::2"),
                    "actionable error: {error}"
                );
            }
        }

        #[test]
        fn multihop_receive_admits_transit_ttl_while_single_hop_requires_255() {
            // One real RX socket with IP_RECVTTL; the same TTL-7 datagram is
            // read once under each mode's rules. Load-bearing proof: dropping
            // the `!multihop` guard makes the single-hop assertion red, and
            // re-adding an unconditional TTL check makes the multihop one red.
            let rx = rx_socket_with(false, 0, enable_recv_ttl).expect("rx socket");
            let dst = ("127.0.0.1", rx.local_addr().expect("addr").port());
            let sender = sender_in(BFD_SRC_PORT_MIN..=BFD_SRC_PORT_MIN + 200);
            sender.set_ttl(7).expect("ttl");

            sender
                .send_to(&control_packet(0x5111).encode(), dst)
                .expect("send");
            let (pkts, drained) = super::drain_socket(rx.as_raw_fd(), 8, false);
            assert!(drained);
            assert!(
                pkts.is_empty(),
                "RFC 5881 §5: a single-hop socket discards TTL≠255"
            );

            sender
                .send_to(&control_packet(0x5883).encode(), dst)
                .expect("send");
            let (pkts, drained) = super::drain_socket(rx.as_raw_fd(), 8, true);
            assert!(drained);
            assert_eq!(pkts.len(), 1, "RFC 5883 packets have transited routers");
            assert_eq!(pkts[0].packet.my_discriminator, 0x5883);
            assert!(
                pkts[0].multihop,
                "packets are tagged with the receiving mode"
            );
            assert_eq!(pkts[0].ttl, Some(7), "the received TTL is still reported");
        }

        #[test]
        fn link_local_scope_gates_zero_and_nonzero_discriminator_demux() {
            let peer: IpAddr = "fe80::2".parse().unwrap();
            let by_discriminator = HashMap::from([(41_u32, peer)]);
            let session_scope = |candidate| (candidate == peer).then_some(Some(17));

            for discriminator in [0, 41] {
                assert_eq!(
                    scoped_demux_target(
                        &by_discriminator,
                        peer,
                        discriminator,
                        Some(17),
                        session_scope,
                    ),
                    Some(peer),
                    "matching receive scope must admit discriminator {discriminator}"
                );
                assert_eq!(
                    scoped_demux_target(
                        &by_discriminator,
                        peer,
                        discriminator,
                        None,
                        session_scope,
                    ),
                    None,
                    "missing pktinfo must drop discriminator {discriminator}"
                );
                assert_eq!(
                    scoped_demux_target(
                        &by_discriminator,
                        peer,
                        discriminator,
                        Some(18),
                        session_scope,
                    ),
                    None,
                    "wrong interface must drop discriminator {discriminator}"
                );
            }

            let global: IpAddr = "2001:db8::2".parse().unwrap();
            let global_disc = HashMap::from([(42_u32, global)]);
            let global_scope = |candidate| (candidate == global).then_some(None);
            assert_eq!(
                scoped_demux_target(&global_disc, global, 42, None, global_scope),
                Some(global),
                "global IPv6 behavior remains unscoped"
            );
        }

        /// RFC 5880 §6.8.6 selects a session by Your Discriminator alone, so a
        /// packet naming another session's discriminator drives that session.
        /// A configured peer learns its own session's discriminator from our
        /// packets; it must not be able to guess a neighbor's from it.
        #[test]
        fn a_peer_cannot_guess_another_sessions_discriminator() {
            use super::*;
            let metrics = BgpMetrics::new();
            let (status_tx, _) = watch::channel(Vec::new());
            let (event_tx, _) = broadcast::channel(8);
            let (state_change_tx, _state_rx) = super::super::state_change_channel();
            let mut actor = Actor {
                links: LinkStateFeed::default(),
                configured_peers: HashSet::new(),
                sessions: BTreeMap::new(),
                lingering: BTreeMap::new(),
                next_linger_generation: 0,
                discriminators: DiscriminatorAllocator::new(),
                by_discriminator: HashMap::new(),
                timers: BinaryHeap::new(),
                tx_v4: None,
                tx_v6: None,
                multihop_tx_v4: None,
                multihop_tx_v6: None,
                event_tx,
                state_change_tx,
                jitter_state: 1,
            };
            let sender = reload_params("127.0.0.2", 1);
            let victim = reload_params("127.0.0.3", 1);
            actor.reconcile(
                &BfdRuntimeConfig {
                    sessions: vec![sender.clone(), victim.clone()],
                },
                &metrics,
                &status_tx,
            );
            let known = actor.sessions[&sender.peer].local_discriminator;
            for guess in (1..=64).flat_map(|d| [known.wrapping_add(d), known.wrapping_sub(d)]) {
                let packet = ReceivedPacket {
                    src: sender.peer,
                    ifindex: None,
                    multihop: false,
                    ttl: Some(255),
                    packet: ControlPacket {
                        diagnostic: Diagnostic::None,
                        state: SessionState::Down,
                        poll: false,
                        final_bit: false,
                        control_plane_independent: false,
                        auth_present: false,
                        demand: false,
                        multipoint: false,
                        detect_mult: 3,
                        my_discriminator: 0xbad,
                        your_discriminator: guess,
                        desired_min_tx_interval: 300_000,
                        required_min_rx_interval: 300_000,
                        required_min_echo_rx_interval: 0,
                    },
                };
                actor.on_packet(packet, &metrics, &status_tx);
            }
            let victim_session = &actor.sessions[&victim.peer].session;
            assert_eq!(
                victim_session.state(),
                SessionState::Down,
                "a guessed discriminator drove another session"
            );
            assert_eq!(victim_session.remote_discriminator(), 0);
        }

        #[test]
        fn ipv6_receive_socket_enables_packet_info() {
            let socket = rx_socket_with(true, 0, enable_recv_ttl).expect("IPv6 receive socket");
            let enabled = nix::sys::socket::getsockopt(
                &socket,
                nix::sys::socket::sockopt::Ipv6RecvPacketInfo,
            )
            .expect("read IPV6_RECVPKTINFO");
            assert!(enabled);
        }

        #[test]
        fn transmit_sockets_mark_network_control() {
            let v4 = tx_socket(false, None).unwrap();
            let v6 = tx_socket(true, None).unwrap();
            assert_eq!(socket2::SockRef::from(&v4).tos_v4().unwrap(), 0xC0);
            assert_eq!(socket2::SockRef::from(&v6).tclass_v6().unwrap(), 0xC0);
        }

        #[test]
        fn transmit_socket_binds_configured_source_and_preserves_bind_error() {
            let socket = tx_socket(false, Some("127.0.0.1".parse().unwrap()))
                .expect("bind configured loopback source");
            let local = socket.local_addr().expect("local address");
            assert_eq!(local.ip(), "127.0.0.1".parse::<IpAddr>().unwrap());
            assert!((BFD_SRC_PORT_MIN..=u16::MAX).contains(&local.port()));

            let error = tx_socket(false, Some("192.0.2.1".parse().unwrap()))
                .expect_err("unavailable source must fail");
            assert_eq!(error.kind(), std::io::ErrorKind::AddrNotAvailable);
            assert!(error.to_string().contains("192.0.2.1"));
        }

        #[test]
        fn configured_startup_propagates_socket_open_failure() {
            // Load-bearing proof: changing `prepare_runtime_sockets` back to
            // the old log-and-continue behavior (`Err(_) => Ok(None)`) makes
            // this assertion red.
            let result = prepare_runtime_sockets(true, false, |_v6| {
                Err(std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    "injected UDP/3784 collision",
                ))
            });
            let Err(error) = result else {
                panic!("configured BFD startup accepted a socket-open failure");
            };
            assert_eq!(error.kind(), std::io::ErrorKind::AddrInUse);
            assert_eq!(
                error.to_string(),
                "BFD IPv4 socket startup failed: injected UDP/3784 collision"
            );
        }

        #[test]
        fn missing_link_local_scope_fails_before_socket_preparation() {
            use super::super::{BfdRuntimeConfig, BfdSessionParams};

            let config = BfdRuntimeConfig {
                sessions: vec![BfdSessionParams {
                    revision: 0,
                    peer: "fe80::2".parse().unwrap(),
                    peer_label: "fe80::2".to_string(),
                    peer_interface: String::new(),
                    scope_id: None,
                    destination: "[fe80::2]:3784".parse().unwrap(),
                    desired_min_tx_us: 300_000,
                    required_min_rx_us: 300_000,
                    detect_mult: 3,
                    strict: false,
                    enabled: true,
                    multihop: false,
                    source: None,
                }],
            };
            let Err(error) = super::prepare_runtime(&config) else {
                panic!("missing scope must fail at startup preflight");
            };
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
            assert!(
                error.to_string().contains("fe80::2")
                    && error.to_string().contains("no interface scope"),
                "actionable startup error: {error}"
            );
        }

        #[test]
        fn disabled_startup_does_not_open_sockets() {
            // Load-bearing proof: removing the no-family early return makes
            // the injected opener panic and this test red.
            let result = prepare_runtime_sockets(false, false, |_v6| {
                panic!("disabled BFD startup attempted to open sockets")
            });
            assert!(matches!(result, Ok(None)));
        }

        #[test]
        fn ipv4_only_startup_skips_the_ipv6_family() {
            // Load-bearing proof: family-blind socket opening (open both
            // families whenever any session exists) hits the EAFNOSUPPORT arm
            // and turns an IPv4-only startup into a boot failure — exactly the
            // ipv6.disable=1 regression this test pins.
            let rt = io_runtime();
            let _guard = rt.enter();
            let result = prepare_runtime_sockets(true, false, |v6| {
                if v6 {
                    Err(std::io::Error::from_raw_os_error(libc::EAFNOSUPPORT))
                } else {
                    loopback_family_sockets(false)
                }
            });
            let sockets = result
                .expect("IPv4-only startup must not require IPv6")
                .expect("a configured family opens sockets");
            assert!(sockets.v4.is_some(), "the configured family is opened");
            assert!(
                sockets.v6.is_none(),
                "a family with no sessions stays closed"
            );
        }

        #[test]
        fn ipv6_session_startup_failure_is_fatal_and_names_the_family() {
            // A family that HAS sessions still fails closed, and the error
            // names the family so the operator knows which one to fix.
            let result = prepare_runtime_sockets(false, true, |v6| {
                assert!(v6, "IPv6-only startup must not open IPv4 sockets");
                Err(std::io::Error::from_raw_os_error(libc::EAFNOSUPPORT))
            });
            let Err(error) = result else {
                panic!("a family with sessions must fail closed");
            };
            assert!(
                error
                    .to_string()
                    .starts_with("BFD IPv6 socket startup failed:"),
                "error must name the failing family: {error}"
            );
        }

        #[test]
        fn mixed_config_opens_both_families() {
            // Real sockets on loopback ephemeral ports; skip (not fail) when
            // the host has no usable IPv6, mirroring the busy-UDP-port
            // anticipation in the flood test.
            if std::net::UdpSocket::bind("[::1]:0").is_err() {
                eprintln!("skipping: host has no usable IPv6 loopback");
                return;
            }
            let rt = io_runtime();
            let _guard = rt.enter();
            let sockets = prepare_runtime_sockets(true, true, loopback_family_sockets)
                .expect("both families open")
                .expect("configured families open sockets");
            assert!(sockets.v4.is_some());
            assert!(sockets.v6.is_some());
        }

        #[test]
        fn receive_ttl_enable_failure_propagates_with_socket_context() {
            // Load-bearing proof: ignoring the enabler result makes this
            // return `Ok`, while dropping the context makes the message
            // assertion red.
            let result = rx_socket_with(false, 0, |_fd, v6| {
                assert!(!v6);
                Err(std::io::Error::new(
                    std::io::ErrorKind::PermissionDenied,
                    "injected option denial",
                ))
            });
            let error = result.expect_err("receive-TTL option failure must fail startup");
            assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
            assert_eq!(
                error.to_string(),
                "failed to enable IP_RECVTTL on IPv4 BFD receive socket 0.0.0.0:0: injected option denial"
            );
        }

        #[test]
        fn receive_ttl_setsockopt_preserves_errno() {
            // Load-bearing proof: restoring the old log-and-continue path or
            // replacing `last_os_error` with a generic error makes this red.
            let error = enable_recv_ttl(-1, false).expect_err("invalid fd must fail setsockopt");
            assert_eq!(error.raw_os_error(), Some(libc::EBADF));
        }

        #[test]
        fn drain_socket_budget_bounds_receive_work() {
            use std::os::fd::AsRawFd;
            let rx = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind rx");
            rx.set_nonblocking(true).expect("nonblocking");
            let tx = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind tx");
            let dst = rx.local_addr().expect("addr");
            // Queue 10 garbage datagrams (loopback delivery is synchronous).
            // Discards (no TTL-255 ancillary data here) must count against the
            // budget too — a garbage flood costs the same receive work.
            for _ in 0..10 {
                tx.send_to(&[0u8; 24], dst).expect("send");
            }
            let (pkts, drained) = super::drain_socket(rx.as_raw_fd(), 4, false);
            assert!(pkts.is_empty(), "garbage never decodes into packets");
            assert!(!drained, "budget exhausted with datagrams still queued");
            let (pkts, drained) = super::drain_socket(rx.as_raw_fd(), 64, false);
            assert!(pkts.is_empty());
            assert!(drained, "second turn drains the remainder");
        }

        /// The registered receive socket wakes on a datagram and keeps its
        /// reactor readiness after a budget-limited read: readiness is
        /// edge-triggered, so clearing it with datagrams still queued would
        /// strand them until the next arrival.
        #[tokio::test]
        async fn receive_readiness_is_kept_until_the_socket_drains() {
            use std::time::Duration;
            let sockets = loopback_family_sockets(false).expect("sockets");
            let rx = &sockets.rx;
            let dst = rx.local_addr().expect("addr");
            let tx = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind tx");
            for _ in 0..=super::RECV_BUDGET {
                tx.send_to(&[0u8; 24], dst).expect("send");
            }
            let first =
                tokio::time::timeout(Duration::from_secs(5), super::readable_or_pending(Some(rx)))
                    .await
                    .expect("queued datagrams wake the receive socket")
                    .expect("readable");
            assert!(super::drain_ready(first, false).is_empty(), "garbage");
            tokio::time::timeout(Duration::ZERO, rx.readable())
                .await
                .expect("budget-limited read keeps readiness")
                .expect("readable");
            assert!(super::drain_ready(rx, false).is_empty());
            assert!(
                tokio::time::timeout(Duration::ZERO, rx.readable())
                    .await
                    .is_err(),
                "a drained socket clears readiness"
            );
        }

        /// Queue both peers before the first reconcile. Observe all output,
        /// including packets sent without a learned discriminator.
        #[tokio::test(start_paused = true)]
        async fn startup_admin_down_answers_no_queued_packet() {
            use super::*;
            let config = super::super::tests::config_with(
                r#"
[[bfd_profiles]]
name = "p"
[[neighbors]]
address = "127.0.0.2"
remote_asn = 65002
bfd = { profile = "p" }
[[neighbors]]
address = "127.0.0.3"
remote_asn = 65003
admin_down = true
bfd = { profile = "p" }
"#,
            );
            let mut startup = BfdRuntimeConfig::from_config(&config).unwrap();
            let sockets = loopback_family_sockets(false).unwrap();
            enable_recv_ttl(sockets.rx.as_raw_fd(), false).unwrap();
            let destination = sockets.rx.local_addr().unwrap();
            let receiver = || {
                let socket = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                socket.set_nonblocking(true).unwrap();
                socket
            };
            let enabled = receiver();
            let disabled = receiver();
            let on: IpAddr = "127.0.0.2".parse().unwrap();
            for session in &mut startup.sessions {
                let (sink, disc) = if session.peer == on {
                    (&enabled, 101)
                } else {
                    (&disabled, 102)
                };
                session.destination = sink.local_addr().unwrap();
                let sender = (BFD_SRC_PORT_MIN..=BFD_SRC_PORT_MAX)
                    .find_map(|port| std::net::UdpSocket::bind((session.peer, port)).ok())
                    .expect("loopback source socket");
                sender.set_ttl(255).unwrap();
                sender
                    .send_to(&control_packet(disc).encode(), destination)
                    .unwrap();
            }
            let metrics = BgpMetrics::new();
            let (status, _rx) = watch::channel(Vec::new());
            let mut actor = socketless_actor(Vec::new(), &metrics, &status);
            sockets.tx.writable().await.unwrap();
            actor.tx_v4 = Some(sockets.tx);
            actor.reconcile(&startup, &metrics, &status);
            let (packets, drained) = drain_socket(sockets.rx.as_raw_fd(), 8, false);
            assert!(drained);
            assert_eq!(
                packets.len(),
                2,
                "both Down packets passed the receive gates"
            );
            for packet in packets {
                actor.on_packet(packet, &metrics, &status);
            }
            assert!(
                recv_packets(&enabled)
                    .iter()
                    .any(|p| p.state == SessionState::Init && p.your_discriminator == 101)
            );
            // Advance past the first periodic transmit deadline: a disabled
            // session that armed a timer would transmit now even though its
            // inbound packet is ignored.
            tokio::time::advance(std::time::Duration::from_secs(1)).await;
            actor.fire_due_timers(&metrics, &status);
            assert!(
                !recv_packets(&enabled).is_empty(),
                "the enabled session transmitted at its timer deadline"
            );
            assert_eq!(
                recv_packets(&disabled),
                vec![],
                "the disabled session must not arm a transmit timer"
            );
        }

        fn control_packet(my_discriminator: u32) -> ControlPacket {
            ControlPacket {
                diagnostic: Diagnostic::None,
                state: SessionState::Down,
                poll: false,
                final_bit: false,
                control_plane_independent: false,
                auth_present: false,
                demand: false,
                multipoint: false,
                detect_mult: 3,
                my_discriminator,
                your_discriminator: 0,
                desired_min_tx_interval: 1_000_000,
                required_min_rx_interval: 1_000_000,
                required_min_echo_rx_interval: 0,
            }
        }

        /// Bind a loopback UDP sender on the first free port in `range`.
        fn sender_in(range: std::ops::RangeInclusive<u16>) -> std::net::UdpSocket {
            for port in range.clone() {
                if let Ok(s) = std::net::UdpSocket::bind(("127.0.0.1", port)) {
                    return s;
                }
            }
            panic!("no free sender port in {range:?}");
        }

        #[test]
        fn out_of_range_source_port_is_discarded() {
            // Real RX socket with IP_RECVTTL so the TTL-255 gate passes and
            // the source-port gate is the discriminating check.
            let rx = rx_socket_with(false, 0, enable_recv_ttl).expect("rx socket");
            let rx_port = rx.local_addr().expect("addr").port();
            let dst = ("127.0.0.1", rx_port);

            // Identical valid packets, distinguished by discriminator; both
            // senders emit TTL 255. Loopback delivery is synchronous.
            let bad = sender_in(20000..=20200);
            assert!(bad.local_addr().expect("addr").port() < BFD_SRC_PORT_MIN);
            bad.set_ttl(255).expect("ttl");
            bad.send_to(&control_packet(0xBAD).encode(), dst)
                .expect("send");

            let good = sender_in(BFD_SRC_PORT_MIN..=BFD_SRC_PORT_MIN + 200);
            good.set_ttl(255).expect("ttl");
            good.send_to(&control_packet(0x600D).encode(), dst)
                .expect("send");

            let (pkts, drained) = super::drain_socket(rx.as_raw_fd(), 8, false);
            assert!(drained, "both datagrams fit the budget");
            let discs: Vec<u32> = pkts
                .iter()
                .map(|received| received.packet.my_discriminator)
                .collect();
            assert_eq!(
                discs,
                vec![0x600D],
                "RFC 5881 §4: only the in-range source port passes"
            );
        }
    }

    /// LAN-285: the receive budget + biased `select!` must keep the shutdown
    /// command serviceable under a sustained packet flood (binds the real BFD
    /// port; the flood is garbage, so every datagram is receive work that is
    /// discarded before demux).
    #[cfg(test)]
    mod flood {
        use super::super::state_change_channel;
        use super::{BfdRuntimeConfig, BfdSessionParams, prepare_runtime, spawn_prepared};
        use prometheus::Registry;
        use rustbgpd_bfd::SessionState;
        use rustbgpd_telemetry::BgpMetrics;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use std::time::Duration;
        use tokio::sync::{broadcast, watch};
        use tokio_util::sync::CancellationToken;

        /// Both flood tests bind the real UDP/3784; with `SO_REUSEADDR` a
        /// second actor would silently take the first one's datagrams.
        static BFD_PORT: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

        fn session(peer: &str) -> BfdSessionParams {
            let ip: std::net::IpAddr = peer.parse().expect("ip");
            BfdSessionParams {
                revision: 0,
                peer: ip,
                peer_label: peer.to_string(),
                peer_interface: String::new(),
                scope_id: None,
                destination: std::net::SocketAddr::new(ip, 3784),
                desired_min_tx_us: 100_000,
                required_min_rx_us: 100_000,
                detect_mult: 3,
                strict: false,
                enabled: true,
                multihop: false,
                source: None,
            }
        }

        /// Blast garbage datagrams at 127.0.0.1:3784 from two blocking
        /// threads until `stop` is set.
        fn flood_v4(stop: &Arc<AtomicBool>) -> Vec<std::thread::JoinHandle<()>> {
            (0..2)
                .map(|_| {
                    let stop = Arc::clone(stop);
                    std::thread::spawn(move || {
                        let s = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind flooder");
                        let buf = [0u8; 24];
                        while !stop.load(Ordering::Relaxed) {
                            let _ = s.send_to(&buf, "127.0.0.1:3784");
                        }
                    })
                })
                .collect()
        }

        async fn wait_status(
            rx: &mut watch::Receiver<Vec<super::super::BfdStatus>>,
            want_empty: bool,
            timeout: Duration,
        ) -> bool {
            tokio::time::timeout(timeout, async {
                loop {
                    if rx.borrow().is_empty() == want_empty {
                        return;
                    }
                    if rx.changed().await.is_err() {
                        return;
                    }
                }
            })
            .await
            .is_ok()
        }

        #[tokio::test]
        async fn shutdown_is_serviced_under_packet_flood() {
            let _port = BFD_PORT.lock().await;
            let config = BfdRuntimeConfig {
                sessions: vec![session("127.0.0.9")],
            };
            let prepared = prepare_runtime(&config).expect("actor sockets open");
            let (status_tx, mut status_rx) = watch::channel(Vec::new());
            let (event_tx, _event_rx) = broadcast::channel(64);
            let (_desired_tx, desired_rx) = watch::channel(config);
            let (state_change_tx, _state_change_rx) = state_change_channel();
            let shutdown = CancellationToken::new();
            let metrics = BgpMetrics::with_registry(Registry::new());
            let handle = spawn_prepared(
                prepared,
                desired_rx,
                metrics,
                status_tx,
                event_tx,
                state_change_tx,
                shutdown.clone(),
            )
            .expect("actor spawns with one session");
            // The actor is up once it has published its session status.
            assert!(
                wait_status(&mut status_rx, false, Duration::from_secs(5)).await,
                "actor never published its session status (is UDP 3784 usable?)"
            );

            // Blast garbage datagrams at the BFD port from blocking threads
            // for the whole shutdown window.
            let stop = Arc::new(AtomicBool::new(false));
            let flooders = flood_v4(&stop);
            tokio::time::sleep(Duration::from_millis(200)).await;

            // Demand shutdown mid-flood: the drain (which clears the status)
            // must complete while packets are still pouring in.
            shutdown.cancel();
            let drained = wait_status(&mut status_rx, true, Duration::from_secs(3)).await;
            stop.store(true, Ordering::Relaxed);
            for f in flooders {
                let _ = f.join();
            }
            assert!(
                drained,
                "BFD actor failed to service shutdown under a packet flood"
            );
            handle.shutdown().await;
        }

        /// After a prepared restart one lost packet must not look like a
        /// failed path to the peer. Every other stop sends one, as before.
        #[tokio::test]
        async fn only_a_prepared_restart_repeats_the_final_admin_down() {
            let _port = BFD_PORT.lock().await;
            for (prepared_restart, expected) in [(false, 1), (true, 3)] {
                let config = BfdRuntimeConfig {
                    sessions: vec![session("127.0.0.9")],
                };
                // Bound to the exact address, so it gets the peer's packets
                // and not the actor, which has the same port on every address.
                let peer = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None)
                    .unwrap();
                peer.set_reuse_address(true).unwrap();
                peer.bind(&config.sessions[0].destination.into()).unwrap();
                let peer = std::net::UdpSocket::from(peer);
                peer.set_nonblocking(true).unwrap();
                let prepared = prepare_runtime(&config).expect("actor sockets open");
                let (status_tx, mut status_rx) = watch::channel(Vec::new());
                let (event_tx, _event_rx) = broadcast::channel(64);
                let (desired_tx, desired_rx) = watch::channel(config);
                let (state_change_tx, _state_change_rx) = state_change_channel();
                let handle = spawn_prepared(
                    prepared,
                    desired_rx,
                    BgpMetrics::with_registry(Registry::new()),
                    status_tx,
                    event_tx,
                    state_change_tx,
                    CancellationToken::new(),
                )
                .expect("actor spawns with one session");
                assert!(wait_status(&mut status_rx, false, Duration::from_secs(5)).await);
                if prepared_restart {
                    handle.repeat_final_admin_down();
                }
                // The peer manager ends first and takes the desired set along.
                drop(desired_tx);
                handle.shutdown().await;
                let mut packet = [0; 64];
                let mut admin_down = 0;
                while let Ok(length) = peer.recv(&mut packet) {
                    assert!(length >= 24);
                    admin_down += u32::from(packet[1] >> 6 == 0);
                }
                assert_eq!(admin_down, expected, "prepared: {prepared_restart}");
            }
        }

        /// A sustained flood on the single-hop IPv4 receive socket must not
        /// starve the IPv6 one. The `::1` session's own control packets loop
        /// back to the actor (no peer needed), so it holds Up exactly as long
        /// as the IPv6 socket keeps being read; starving that socket fires its
        /// Detect timer and takes it Down.
        // Multi-thread: a permanently ready socket keeps the actor's task
        // from yielding, so the test and the timer driver need another worker.
        #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
        async fn flood_on_one_receive_socket_does_not_starve_another() {
            if std::net::UdpSocket::bind("[::1]:0").is_err() {
                eprintln!("skipping: host has no usable IPv6 loopback");
                return;
            }
            let _port = BFD_PORT.lock().await;
            let v6_peer: std::net::IpAddr = "::1".parse().expect("ip");
            // The v4 session only opens the IPv4 socket, which sorts first.
            let config = BfdRuntimeConfig {
                sessions: vec![session("127.0.0.9"), session("::1")],
            };
            let prepared = prepare_runtime(&config).expect("actor sockets open");
            let (status_tx, mut status_rx) = watch::channel(Vec::new());
            let (event_tx, mut events) = broadcast::channel(64);
            let (_desired_tx, desired_rx) = watch::channel(config);
            let (state_change_tx, _state_change_rx) = state_change_channel();
            let shutdown = CancellationToken::new();
            let metrics = BgpMetrics::with_registry(Registry::new());
            let handle = spawn_prepared(
                prepared,
                desired_rx,
                metrics,
                status_tx,
                event_tx,
                state_change_tx,
                shutdown.clone(),
            )
            .expect("actor spawns with two sessions");

            let v6_up = |statuses: &[super::super::BfdStatus]| {
                statuses
                    .iter()
                    .any(|s| s.peer == v6_peer && s.state == SessionState::Up)
            };
            let came_up = tokio::time::timeout(Duration::from_secs(10), async {
                while !v6_up(&status_rx.borrow_and_update()) {
                    status_rx.changed().await.expect("actor alive");
                }
            })
            .await
            .is_ok();
            assert!(came_up, "::1 BFD session never came Up over loopback");
            while events.try_recv().is_ok() {}

            // Two loopback threads do not reliably outpace the actor's reads,
            // so also hold the IPv4 socket ready once drained: the actor then
            // sees it permanently ready, as under a faster flood.
            super::HOLD_V4_READY.store(true, Ordering::Relaxed);
            let stop = Arc::new(AtomicBool::new(false));
            let flooders = flood_v4(&stop);
            // Three detect times. The last packet before the flood may still
            // advertise the 1 s slow transmit rate of a session that is not yet
            // Up (RFC 5880 §6.8.3), so detection takes up to 3 x 1 s.
            let window = Duration::from_secs(9);
            let flap = tokio::time::timeout(window, async {
                loop {
                    match events.recv().await {
                        Ok(event) if event.peer == v6_peer => return Some(event),
                        Ok(_) => {}
                        Err(_) => return None,
                    }
                }
            })
            .await;
            super::HOLD_V4_READY.store(false, Ordering::Relaxed);
            stop.store(true, Ordering::Relaxed);
            for f in flooders {
                let _ = f.join();
            }
            assert!(
                flap.is_err(),
                "::1 BFD session left Up while the IPv4 socket was flooded: {flap:?}"
            );
            assert!(v6_up(&status_rx.borrow()), "::1 BFD session is not Up");
            handle.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::BfdRuntimeConfig;
    use crate::config::Config;

    pub(super) fn config_with(extra: &str) -> Config {
        let toml = format!(
            r#"
[global]
asn = 65001
router_id = "10.0.0.1"
listen_port = 179

[global.telemetry]
prometheus_addr = "0.0.0.0:9179"
log_format = "json"
{extra}
"#
        );
        toml::from_str(&toml).expect("parse config")
    }

    use crate::test_support::ip;

    #[test]
    fn from_config_collects_bfd_enabled_neighbor() {
        let config = config_with(
            r#"
[[bfd_profiles]]
name = "fast"
min_tx_interval = 250
min_rx_interval = 200
multiplier = 4

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
bfd = { profile = "fast", strict = true }
"#,
        );
        let rc = BfdRuntimeConfig::from_config(&config).expect("derive BFD runtime");
        assert!(rc.enabled());
        assert_eq!(rc.sessions.len(), 1);
        let s = &rc.sessions[0];
        assert_eq!(s.peer, ip("10.0.0.2"));
        assert_eq!(s.scope_id, None, "global IPv4 remains unscoped");
        // Profile ms intervals become microseconds for the FSM.
        assert_eq!(s.desired_min_tx_us, 250_000);
        assert_eq!(s.required_min_rx_us, 200_000);
        assert_eq!(s.detect_mult, 4);
        assert!(s.strict);
    }

    #[test]
    fn from_config_collects_multihop_mode() {
        let config = config_with(
            r#"
[[bfd_profiles]]
name = "fast"

[[neighbors]]
address = "10.0.2.2"
remote_asn = 65002
bfd = { profile = "fast", multihop = true }

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
bfd = { profile = "fast" }
"#,
        );
        let rc = BfdRuntimeConfig::from_config(&config).expect("derive BFD runtime");
        let multihop = rc
            .sessions
            .iter()
            .find(|s| s.peer == ip("10.0.2.2"))
            .expect("multihop session");
        assert!(multihop.multihop);
        assert_eq!(multihop.source, None);
        assert_eq!(multihop.destination, "10.0.2.2:4784".parse().unwrap());
        let single_hop = rc
            .sessions
            .iter()
            .find(|s| s.peer == ip("10.0.0.2"))
            .expect("single-hop session");
        assert!(!single_hop.multihop);
        assert_eq!(single_hop.source, None);
        assert_eq!(single_hop.destination, "10.0.0.2:3784".parse().unwrap());
        // Sockets open per (mode, family): a mixed config needs both IPv4
        // sets and neither IPv6 set.
        assert!(rc.needs_ipv4() && rc.needs_multihop_ipv4());
        assert!(!rc.needs_ipv6() && !rc.needs_multihop_ipv6());
    }

    #[test]
    fn from_config_carries_active_source_only_for_multihop() {
        let mut config = config_with(
            r#"
[[bfd_profiles]]
name = "fast"

[[neighbors]]
address = "127.0.0.2"
remote_asn = 65001
bfd = { profile = "fast", multihop = true }

[[neighbors]]
address = "127.0.0.3"
remote_asn = 65001
bfd = { profile = "fast" }
"#,
        );
        config.global.listen_addresses = Some(vec![ip("127.0.0.1")]);
        let runtime = BfdRuntimeConfig::from_config(&config).expect("derive runtime");
        assert_eq!(runtime.sessions[0].source, Some(ip("127.0.0.1")));
        assert_eq!(runtime.sessions[1].source, None);
    }

    #[test]
    fn multihop_only_config_never_needs_the_single_hop_sockets() {
        let config = config_with(
            r#"
[[bfd_profiles]]
name = "fast"

[[neighbors]]
address = "2001:db8::2"
remote_asn = 65002
bfd = { profile = "fast", multihop = true }
"#,
        );
        let rc = BfdRuntimeConfig::from_config(&config).expect("derive BFD runtime");
        assert!(rc.needs_multihop_ipv6());
        assert!(
            !rc.needs_ipv4() && !rc.needs_ipv6() && !rc.needs_multihop_ipv4(),
            "a multihop-only daemon must not bind UDP/3784"
        );
    }

    #[test]
    fn from_config_inherits_multihop_from_peer_group() {
        let config = config_with(
            r#"
[[bfd_profiles]]
name = "fast"

[peer_groups.rr-clients]
bfd = { profile = "fast", multihop = true }

[[neighbors]]
address = "10.0.2.2"
remote_asn = 65001
peer_group = "rr-clients"
"#,
        );
        let rc = BfdRuntimeConfig::from_config(&config).expect("derive BFD runtime");
        assert_eq!(rc.sessions.len(), 1);
        assert!(rc.sessions[0].multihop);
        assert_eq!(rc.sessions[0].destination, "10.0.2.2:4784".parse().unwrap());
    }

    #[test]
    fn from_config_rejects_multihop_on_link_local_neighbor() {
        // Config validation refuses this earlier; the runtime derivation must
        // fail closed on its own too (it is what the actor trusts).
        let config = config_with(
            r#"
[[bfd_profiles]]
name = "fast"

[[neighbors]]
address = "fe80::2"
interface = "lo"
remote_asn = 65002
bfd = { profile = "fast", multihop = true }
"#,
        );
        let error = BfdRuntimeConfig::from_config(&config)
            .expect_err("link-local multihop must not derive a session");
        assert!(
            error.to_string().contains("fe80::2") && error.to_string().contains("multihop"),
            "actionable error: {error}"
        );
    }

    #[test]
    fn from_config_resolves_link_local_interface_scope() {
        let config = config_with(
            r#"
[[bfd_profiles]]
name = "p"

[[neighbors]]
address = "fe80::2"
interface = "lo"
remote_asn = 65002
bfd = { profile = "p" }
"#,
        );
        let rc = BfdRuntimeConfig::from_config(&config).expect("resolve link-local scope");
        assert_eq!(rc.sessions.len(), 1);
        assert_eq!(rc.sessions[0].peer, ip("fe80::2"));
        assert_eq!(
            rc.sessions[0].scope_id,
            Some(nix::net::if_::if_nametoindex("lo").expect("loopback interface"))
        );
    }

    #[test]
    fn from_config_resolves_inherited_link_local_interface_scope() {
        let config = config_with(
            r#"
[[bfd_profiles]]
name = "p"

[peer_groups.fabric]
bfd = { profile = "p" }

[[neighbors]]
address = "fe80::3"
interface = "lo"
remote_asn = 65003
peer_group = "fabric"
"#,
        );
        let rc = BfdRuntimeConfig::from_config(&config).expect("resolve inherited scope");
        assert_eq!(rc.sessions.len(), 1);
        assert_eq!(rc.sessions[0].peer, ip("fe80::3"));
        assert_eq!(
            rc.sessions[0].scope_id,
            Some(nix::net::if_::if_nametoindex("lo").expect("loopback interface"))
        );
    }

    #[test]
    fn link_local_disabled_override_runs_no_session() {
        let config = config_with(
            r#"
[[bfd_profiles]]
name = "p"

[peer_groups.fabric]
bfd = { profile = "p" }

[[neighbors]]
address = "fe80::4"
interface = "lo"
remote_asn = 65004
peer_group = "fabric"
bfd = { profile = "p", enabled = false }
"#,
        );
        let rc = BfdRuntimeConfig::from_config(&config).expect("disabled BFD needs no scope");
        assert_eq!(rc.sessions.len(), 0);
    }

    #[test]
    fn missing_link_local_interface_waits_with_a_preopened_family() {
        let config = config_with(
            r#"
[[bfd_profiles]]
name = "p"

[[neighbors]]
address = "fe80::5"
interface = "rbgpwait0"
remote_asn = 65005
bfd = { profile = "p" }
"#,
        );
        let runtime = BfdRuntimeConfig::from_config(&config).expect("missing interface waits");
        assert_eq!(runtime.sessions.len(), 1);
        let session = &runtime.sessions[0];
        assert_eq!(session.scope_id, Some(super::WAITING_INTERFACE_SCOPE));
        assert!(
            !session.enabled,
            "no BFD session before the interface exists"
        );
        assert!(runtime.needs_ipv6(), "IPv6 BFD socket is preopened");
    }

    #[test]
    fn reload_retains_accepted_link_local_scope_until_session_configuration_changes() {
        let mut config = config_with(
            r#"
[[bfd_profiles]]
name = "p"

[[neighbors]]
address = "fe80::5"
interface = "lo"
remote_asn = 65005
bfd = { profile = "p" }
"#,
        );
        let mut session = BfdRuntimeConfig::from_config(&config)
            .expect("initial scope")
            .sessions
            .remove(0);
        // Synthetic accepted index deliberately differs from the current loopback
        // index, covering an interface recreated since its session was accepted.
        session.scope_id = Some(4242);
        session.destination = super::bfd_destination(session.peer, session.scope_id, false)
            .expect("scoped destination");
        let accepted = std::collections::HashMap::from([(session.peer, session.clone())]);
        let retained = BfdRuntimeConfig::from_reload(&config, &config, &accepted)
            .expect("interface index change does not replace accepted session");
        assert_eq!(retained.sessions, [session.clone()]);

        config.neighbors[0].interface = Some("rustbgpd-no-such-interface".into());
        // The metric value names the configured interface; only the
        // resolved index is retained from the accepted session.
        session.peer_label = "fe80::5%rustbgpd-no-such-interface".to_string();
        session.peer_interface = "rustbgpd-no-such-interface".to_string();
        let mut candidate = config.clone();
        candidate.neighbors[0].description = Some("unrelated edit".into());
        let retained = BfdRuntimeConfig::from_reload(&candidate, &config, &accepted)
            .expect("unchanged session needs no fresh interface lookup");
        assert_eq!(retained.sessions, [session.clone()]);

        candidate.neighbors[0]
            .bfd
            .as_mut()
            .expect("attachment")
            .strict = true;
        let retained = BfdRuntimeConfig::from_reload(&candidate, &config, &accepted)
            .expect("strict admission metadata needs no fresh interface lookup");
        session.strict = true;
        assert_eq!(retained.sessions, [session]);

        assert!(
            BfdRuntimeConfig::from_reload(
                &candidate,
                &config,
                &std::collections::HashMap::default()
            )
            .is_err(),
            "a new attachment must resolve its interface before mutation"
        );
        let mut changed = candidate.clone();
        changed.neighbors[0].interface = Some("rustbgpd-other-missing-interface".into());
        assert!(
            BfdRuntimeConfig::from_reload(&changed, &config, &accepted).is_err(),
            "a changed interface must resolve before mutation"
        );
        let mut changed = candidate.clone();
        changed.bfd_profiles[0].min_tx_interval += 100;
        assert!(
            BfdRuntimeConfig::from_reload(&changed, &config, &accepted).is_err(),
            "changed session timers must resolve before mutation"
        );
        let mut added = candidate.neighbors[0].clone();
        added.address = "fe80::6".into();
        candidate.neighbors.push(added);
        assert!(
            BfdRuntimeConfig::from_reload(&candidate, &config, &accepted).is_err(),
            "a new peer cannot borrow an existing peer's scope"
        );
    }

    #[test]
    fn from_config_inherits_peer_group_bfd() {
        let config = config_with(
            r#"
[[bfd_profiles]]
name = "p"
min_tx_interval = 300
min_rx_interval = 300
multiplier = 3

[peer_groups.rrc]
bfd = { profile = "p" }

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "rrc"
"#,
        );
        let rc = BfdRuntimeConfig::from_config(&config).expect("derive BFD runtime");
        assert_eq!(rc.sessions.len(), 1);
        assert_eq!(rc.sessions[0].peer, ip("10.0.0.2"));
        assert_eq!(rc.sessions[0].scope_id, None);
        assert!(!rc.sessions[0].strict);
    }

    #[test]
    fn neighbor_can_disable_inherited_peer_group_bfd() {
        let config = config_with(
            r#"
[[bfd_profiles]]
name = "p"

[peer_groups.rrc]
bfd = { profile = "p" }

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "rrc"

[[neighbors]]
address = "10.0.0.3"
remote_asn = 65003
peer_group = "rrc"
bfd = { profile = "p", enabled = false }
"#,
        );
        let rc = BfdRuntimeConfig::from_config(&config).expect("derive BFD runtime");
        // Only the inheriting neighbor runs a session; the override disables it.
        assert_eq!(rc.sessions.len(), 1);
        assert_eq!(rc.sessions[0].peer, ip("10.0.0.2"));
    }

    #[test]
    fn neighbor_bfd_overrides_peer_group_bfd() {
        let config = config_with(
            r#"
[[bfd_profiles]]
name = "group"
min_tx_interval = 300
min_rx_interval = 300
multiplier = 3

[[bfd_profiles]]
name = "own"
min_tx_interval = 150
min_rx_interval = 150
multiplier = 5

[peer_groups.rrc]
bfd = { profile = "group" }

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
peer_group = "rrc"
bfd = { profile = "own", strict = true }
"#,
        );
        let rc = BfdRuntimeConfig::from_config(&config).expect("derive BFD runtime");
        assert_eq!(rc.sessions.len(), 1);
        let s = &rc.sessions[0];
        assert_eq!(s.desired_min_tx_us, 150_000);
        assert_eq!(s.detect_mult, 5);
        assert!(s.strict, "neighbor's own bfd wins over the peer-group's");
    }

    #[test]
    fn from_config_skips_neighbor_without_bfd() {
        let config = config_with(
            r#"
[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
"#,
        );
        let rc = BfdRuntimeConfig::from_config(&config).expect("derive BFD runtime");
        assert_eq!(rc.sessions.len(), 0);
        assert!(!rc.enabled());
    }

    #[test]
    fn reload_preserves_new_member_for_socket_preflight() {
        let profiles = r#"
[[bfd_profiles]]
name = "p"

[[neighbors]]
address = "10.0.0.2"
remote_asn = 65002
bfd = { profile = "p" }
"#;
        let live = config_with(profiles);
        let candidate = config_with(&format!(
            r#"{profiles}
[[neighbors]]
address = "2001:db8::2"
remote_asn = 65003
bfd = {{ profile = "p" }}
"#
        ));
        let rc =
            BfdRuntimeConfig::from_reload(&candidate, &live, &std::collections::HashMap::new())
                .expect("derive reloaded BFD runtime");
        assert!(rc.needs_ipv4());
        assert!(
            rc.needs_ipv6(),
            "reload must preserve the new family for socket preflight"
        );
    }

    mod state_change_channel {
        use super::super::{BfdStateChange, state_change_channel};
        use crate::test_support::ip;
        use rustbgpd_bfd::{Diagnostic, SessionState};

        fn change(previous: Option<SessionState>, state: SessionState) -> BfdStateChange {
            BfdStateChange {
                scope_permit: None,
                revision: 0,
                peer: ip("10.0.0.2"),
                state,
                diagnostic: Diagnostic::None,
                remote_admin_down: false,
                previous,
            }
        }

        /// A reconcile level re-report carries no previous state.
        fn ack(state: SessionState) -> BfdStateChange {
            change(None, state)
        }

        #[tokio::test]
        async fn burst_for_one_peer_coalesces_to_latest() {
            let (tx, mut rx) = state_change_channel();
            // A large burst for one peer must not grow the channel: it
            // coalesces to a single pending change carrying the latest edge,
            // including that edge's own previous state.
            for _ in 0..1000 {
                tx.send(change(Some(SessionState::Up), SessionState::Down));
                tx.send(change(Some(SessionState::Init), SessionState::Up));
            }
            let got = rx.recv().await.expect("one coalesced change");
            assert_eq!(got.state, SessionState::Up, "latest state wins");
            assert_eq!(
                got.previous,
                Some(SessionState::Init),
                "the surviving edge keeps its own previous state"
            );
            assert!(got.permits_bgp());
            // Exactly one delivery: with the senders dropped, the channel
            // closes rather than yielding queued leftovers.
            drop(tx);
            assert!(rx.recv().await.is_none());
        }

        /// A change taken selectively keeps its wake token for the peer's next
        /// change, so the wake queue stays at one token per peer.
        #[test]
        fn a_selectively_taken_change_reuses_its_wake_token() {
            let (tx, mut rx) = state_change_channel();
            let a = ip("10.0.0.2");
            let mut b_down = change(Some(SessionState::Up), SessionState::Down);
            b_down.peer = ip("10.0.0.3");
            // Repeated takes, as a flapping peer would see across seams.
            for _ in 0..100 {
                tx.send(change(Some(SessionState::Up), SessionState::Down));
                let taken = rx.try_take_if(|_| true).expect("A's Down");
                assert_eq!(
                    (taken.peer, taken.state, taken.previous),
                    (a, SessionState::Down, Some(SessionState::Up))
                );
                assert!(!rx.has_pending_where(a, |_| true), "a taken change is gone");
                assert!(rx.try_take_if(|_| true).is_none());
            }
            assert_eq!(rx.wake.len(), 1, "takes do not accumulate tokens");
            tx.send(change(Some(SessionState::Init), SessionState::Up));
            tx.send(b_down);
            assert_eq!(rx.wake.len(), 2, "one wake token per peer");
            let first = rx.try_recv().expect("A's Up");
            assert_eq!((first.peer, first.state), (a, SessionState::Up));
            let second = rx.try_recv().expect("B's Down");
            assert_eq!(second.peer, ip("10.0.0.3"));
            assert!(rx.try_recv().is_none());
        }

        #[test]
        fn a_bfd_handshake_retry_does_not_erase_an_undelivered_failure() {
            use SessionState::{Down, Init, Up};
            for (states, should_stop) in [
                (&[Up, Down, Init, Down][..], true),
                (&[Down, Init, Down][..], false),
                (&[Init, Up, Down][..], true),
            ] {
                let (tx, mut rx) = state_change_channel();
                for edge in states.windows(2) {
                    tx.send(change(Some(edge[0]), edge[1]));
                }
                let last = rx.try_recv().unwrap();
                assert_eq!(last.state, Down);
                assert_eq!(last.is_genuine_down(false), should_stop, "{states:?}");
                assert!(last.is_genuine_down(true));
            }
        }

        #[test]
        fn a_coalesced_retry_keeps_the_strict_handshake_timeout() {
            use SessionState::{Down, Init};
            let (tx, mut rx) = state_change_channel();
            tx.send(change(Some(Init), Down));
            tx.send(change(Some(Down), Init));
            let retry = rx.try_recv().unwrap();
            assert!(retry.is_genuine_down(true), "{retry:?}");
            assert!(!retry.is_genuine_down(false), "{retry:?}");
        }

        #[test]
        fn a_coalesced_bfd_retry_still_delivers_the_established_failure() {
            use SessionState::{Down, Init, Up};
            // Up→Down then Down→Init before the consumer drains: the retry has
            // not restored BGP's permit, so the drained change must still be
            // the established session's genuine loss, not a handshake edge.
            let (tx, mut rx) = state_change_channel();
            tx.send(change(Some(Up), Down));
            tx.send(change(Some(Down), Init));
            let got = rx.try_recv().unwrap();
            assert!(!got.permits_bgp());
            assert!(got.is_genuine_down(false), "{got:?}");
            assert!(got.is_genuine_down(true), "{got:?}");
            // Once the loss is delivered, a further handshake timeout is not a
            // second failure for a non-strict peer.
            tx.send(change(Some(Init), Down));
            assert!(!rx.try_recv().unwrap().is_genuine_down(false));
        }

        #[tokio::test]
        async fn ack_does_not_mask_pending_genuine_down() {
            let (tx, mut rx) = state_change_channel();
            // A real Up→Down transition, then a reconcile ack for the same
            // session before the consumer drains: the merge must keep the edge
            // and its previous Up, so the consumer still tears BGP down.
            tx.send(change(Some(SessionState::Up), SessionState::Down));
            tx.send(ack(SessionState::Down));
            let got = rx.recv().await.expect("merged change");
            assert_eq!(got.state, SessionState::Down);
            assert_eq!(got.previous, Some(SessionState::Up));
            assert!(got.is_genuine_down(true));
            assert!(got.is_genuine_down(false));
        }

        #[tokio::test]
        async fn ack_does_not_mask_pending_handshake_timeout() {
            let (tx, mut rx) = state_change_channel();
            // An Init→Down timeout that never reached Up is a real edge but not
            // a genuine Down for a non-strict peer. The ack must not erase the
            // edge: its previous state is what decides.
            tx.send(change(Some(SessionState::Init), SessionState::Down));
            tx.send(ack(SessionState::Down));
            let got = rx.recv().await.expect("merged change");
            assert_eq!(got.previous, Some(SessionState::Init));
            assert!(
                got.is_genuine_down(true),
                "strict peers act on a handshake timeout"
            );
            assert!(
                !got.is_genuine_down(false),
                "non-strict teardown requires a previous Up"
            );
        }

        #[tokio::test]
        async fn level_ack_is_never_a_genuine_down() {
            let (tx, mut rx) = state_change_channel();
            tx.send(ack(SessionState::Down));
            let got = rx.recv().await.expect("ack");
            assert_eq!(got.previous, None);
            assert!(!got.permits_bgp());
            assert!(!got.is_genuine_down(true));
            assert!(!got.is_genuine_down(false));
        }

        #[tokio::test]
        async fn remote_admin_down_permits_bgp_without_teardown() {
            let (tx, mut rx) = state_change_channel();
            let mut admin_down = change(Some(SessionState::Up), SessionState::Down);
            admin_down.remote_admin_down = true;
            tx.send(admin_down);
            let got = rx.recv().await.expect("remote AdminDown");
            assert!(got.permits_bgp());
            assert!(!got.is_genuine_down(true));
            assert!(!got.is_genuine_down(false));
        }

        #[tokio::test]
        async fn replacement_ack_does_not_inherit_retired_transition() {
            let (tx, mut rx) = state_change_channel();
            tx.send(change(Some(SessionState::Up), SessionState::AdminDown));
            let mut replacement = ack(SessionState::Down);
            replacement.revision = 1;
            tx.send(replacement.clone());
            assert_eq!(rx.recv().await, Some(replacement));
        }

        #[tokio::test]
        async fn replacement_edge_carries_its_own_previous() {
            let (tx, mut rx) = state_change_channel();
            tx.send(change(Some(SessionState::Up), SessionState::AdminDown));
            let mut replacement = change(Some(SessionState::Init), SessionState::Up);
            replacement.revision = 1;
            tx.send(replacement.clone());
            assert_eq!(rx.recv().await, Some(replacement));
        }

        #[tokio::test]
        async fn distinct_peers_are_not_coalesced_together() {
            let (tx, mut rx) = state_change_channel();
            let mut a = change(Some(SessionState::Up), SessionState::Down);
            let mut b = change(Some(SessionState::Init), SessionState::Up);
            a.peer = ip("10.0.0.2");
            b.peer = ip("10.0.0.3");
            tx.send(a);
            tx.send(b);
            let first = rx.recv().await.expect("first peer");
            let second = rx.recv().await.expect("second peer");
            assert_eq!(first.peer, ip("10.0.0.2"));
            assert_eq!(second.peer, ip("10.0.0.3"));
        }
    }

    /// The runtime's discriminators come from the CSPRNG, not a counter:
    /// across many allocations they are unique, non-zero, and almost never
    /// one apart (about 1,000 / 2^32 expected adjacent pairs).
    #[test]
    fn runtime_discriminators_are_unique_nonzero_and_not_sequential() {
        let mut alloc = rustbgpd_bfd::DiscriminatorAllocator::new();
        let drawn: Vec<u32> = (0..1000)
            .map(|_| {
                alloc
                    .allocate(super::random_discriminator)
                    .expect("allocation succeeds")
            })
            .collect();
        let unique: std::collections::HashSet<_> = drawn.iter().copied().collect();
        assert_eq!(unique.len(), drawn.len());
        assert!(drawn.iter().all(|&d| d != 0));
        let adjacent = drawn
            .windows(2)
            .filter(|pair| pair[1].abs_diff(pair[0]) <= 1)
            .count();
        assert!(adjacent <= 1, "{adjacent} consecutive draws are one apart");
    }

    #[test]
    fn demux_prefers_your_discriminator_then_source() {
        use super::demux_target;
        use std::collections::HashMap;

        let peer_a = ip("10.0.0.2");
        let peer_b = ip("10.0.0.3");
        let by_disc = HashMap::from([(7u32, peer_a), (8u32, peer_b)]);

        // RFC 5880 §6.8.6: a non-zero Your Discriminator selects the session by
        // discriminator, independent of the packet's source address.
        assert_eq!(
            demux_target(&by_disc, ip("203.0.113.9"), 7, false),
            Some(peer_a),
            "your_discriminator routes to its session regardless of source"
        );
        assert_eq!(demux_target(&by_disc, peer_b, 8, true), Some(peer_b));

        // A non-zero Your Discriminator with no matching session is dropped even
        // when a session exists for the source address — the discriminator, not
        // the source, is authoritative once set.
        assert_eq!(demux_target(&by_disc, peer_a, 999, true), None);

        // A zero Your Discriminator (initial bootstrap) falls back to the source
        // address, and only matches when a session for that source exists.
        assert_eq!(demux_target(&by_disc, peer_a, 0, true), Some(peer_a));
        assert_eq!(demux_target(&by_disc, ip("198.51.100.1"), 0, false), None);
    }

    /// Load-bearing proof: removing the remote-cause comparison from
    /// `operator_status_changed` makes both cause-only assertions red, while a
    /// repeated unchanged cause stays quiet.
    #[test]
    fn cause_only_remote_admin_down_assert_and_clear_publish_status() {
        use rustbgpd_bfd::SessionState;

        assert!(super::operator_status_changed(
            SessionState::Down,
            false,
            SessionState::Down,
            true,
        ));
        assert!(super::operator_status_changed(
            SessionState::Down,
            true,
            SessionState::Down,
            false,
        ));
        assert!(!super::operator_status_changed(
            SessionState::Down,
            true,
            SessionState::Down,
            true,
        ));
    }

    // --- Privileged netns integration test (Linux, gated) ---------------
    //
    // Runs the real BFD actor on real UDP sockets inside a network
    // namespace and drives it from a hand-rolled BFD peer (the test
    // itself), proving the full receive path: TTL/Hop-Limit-255 discard
    // (RFC 5881), decode, Your-Discriminator demux, the session FSM reaching Up,
    // and detection-timer expiry when the peer goes silent.
    //
    // Gated by EVPN_LINUX_NETNS=1 (set by the Docker netns harness); the
    // outer invocation re-execs the test binary inside a fresh netns,
    // mirroring `fib_runtime`'s pattern.
    #[cfg(target_os = "linux")]
    mod netns {
        use super::super::linux::{Recv, enable_recv_ttl, recv_one};
        use super::super::{
            BfdRuntimeConfig, BfdSessionParams, BfdStatus, prepare_runtime, spawn_prepared,
        };
        use prometheus::Registry;
        use rustbgpd_bfd::{ControlPacket, Diagnostic, SessionState};
        use rustbgpd_telemetry::BgpMetrics;
        use socket2::{Domain, Protocol, Socket, Type};
        use std::net::{IpAddr, Ipv6Addr, SocketAddr, SocketAddrV6};
        use std::os::fd::AsRawFd;
        use std::process::Command;
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, AtomicI32, AtomicU16, Ordering};
        use std::time::Duration;
        use tokio::sync::{broadcast, watch};
        use tokio_util::sync::CancellationToken;

        const PEER_DISC: u32 = 0x0A0B_0C0D;
        const ACTOR_ADDR: &str = "127.0.0.1";
        const PEER_ADDR: &str = "127.0.0.2";
        const LL_ACTOR_ADDR: &str = "fe80::51";
        const LL_PEER_ADDR: &str = "fe80::52";
        const LL_WRONG_ACTOR_ADDR: &str = "fe80::53";
        const LL_ACTOR_IF: &str = "bfda";
        const LL_PEER_IF: &str = "bfdp";
        const LL_WRONG_ACTOR_IF: &str = "bfdwa";
        const LL_WRONG_PEER_IF: &str = "bfdwp";
        const PORT: u16 = 3784;
        const MULTIHOP_PORT: u16 = 4784;
        /// A never-answered single-hop peer that keeps the UDP/3784 sockets
        /// open beside the multihop ones, so the mode-isolation phase has a
        /// single-hop socket to misdeliver through.
        const SINGLE_HOP_BYSTANDER_ADDR: &str = "127.0.0.3";

        // Multihop responder mode, shared via a watch channel.
        const MH_MODE_TRANSIT: u8 = 0; // reply on 4784 with TTL=1 (transited; must be accepted)
        const MH_MODE_WRONG_SOCKET: u8 = 1; // reply on 3784 with TTL=255 (must be ignored)
        const MH_MODE_SILENT: u8 = 2; // stop replying

        // Peer responder mode, shared via a watch channel.
        const MODE_TTL_BAD: u8 = 0; // reply with TTL=1 (must be discarded)
        const MODE_TTL_GOOD: u8 = 1; // reply with TTL=255 (valid)
        const MODE_SILENT: u8 = 2; // stop replying

        #[derive(Clone, Copy, Debug, Eq, PartialEq)]
        enum LinkLocalResponderMode {
            WrongInterface,
            IntendedInterface,
            Silent,
        }

        fn netns_gate() -> bool {
            std::env::var("EVPN_LINUX_NETNS").as_deref() == Ok("1")
        }

        fn is_inner() -> bool {
            std::env::var("RUSTBGPD_BFD_NETNS_INNER").is_ok()
        }

        fn run(cmd: &str, args: &[&str]) {
            let out = Command::new(cmd).args(args).output().expect("spawn");
            assert!(
                out.status.success(),
                "{cmd} {args:?} failed: {}",
                String::from_utf8_lossy(&out.stderr)
            );
        }

        fn try_run(cmd: &str, args: &[&str]) {
            let _ = Command::new(cmd).args(args).output();
        }

        struct Netns {
            name: String,
        }

        impl Netns {
            fn create(suffix: &str) -> Self {
                let name = format!("rustbgpd-bfd-{suffix}-{}", std::process::id());
                try_run("ip", &["netns", "delete", &name]);
                run("ip", &["netns", "add", &name]);
                // Bring up loopback and assign 127.0.0.1/8 so both the actor
                // (127.0.0.1) and the hand-rolled peer (127.0.0.2) are bindable.
                run(
                    "ip",
                    &["-n", &name, "addr", "add", "127.0.0.1/8", "dev", "lo"],
                );
                run("ip", &["-n", &name, "link", "set", "lo", "up"]);
                Self { name }
            }

            fn create_link_local() -> Self {
                let ns = Self::create("ll");
                for (actor_if, peer_if) in [
                    (LL_ACTOR_IF, LL_PEER_IF),
                    (LL_WRONG_ACTOR_IF, LL_WRONG_PEER_IF),
                ] {
                    run(
                        "ip",
                        &[
                            "-n", &ns.name, "link", "add", actor_if, "type", "veth", "peer",
                            "name", peer_if,
                        ],
                    );
                    run("ip", &["-n", &ns.name, "link", "set", actor_if, "up"]);
                    run("ip", &["-n", &ns.name, "link", "set", peer_if, "up"]);
                }
                for (address, interface) in [
                    (LL_ACTOR_ADDR, LL_ACTOR_IF),
                    (LL_PEER_ADDR, LL_PEER_IF),
                    (LL_WRONG_ACTOR_ADDR, LL_WRONG_ACTOR_IF),
                    (LL_PEER_ADDR, LL_WRONG_PEER_IF),
                ] {
                    run(
                        "ip",
                        &[
                            "-n",
                            &ns.name,
                            "-6",
                            "addr",
                            "add",
                            &format!("{address}/64"),
                            "dev",
                            interface,
                            "nodad",
                        ],
                    );
                }
                ns
            }
        }

        impl Drop for Netns {
            fn drop(&mut self) {
                try_run("ip", &["netns", "delete", &self.name]);
            }
        }

        fn reexec_inner(ns: &Netns, test_name: &str) {
            let exe = std::env::current_exe().expect("self-exe");
            let status = Command::new("ip")
                .args(["netns", "exec", &ns.name])
                .arg(&exe)
                .args(["--exact", "--nocapture", test_name])
                .env("RUSTBGPD_BFD_NETNS_INNER", "1")
                .env("EVPN_LINUX_NETNS", "1")
                .status()
                .expect("spawn inner");
            assert!(status.success(), "inner netns test failed");
        }

        fn peer_socket() -> tokio::net::UdpSocket {
            let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            s.set_reuse_address(true).unwrap();
            let addr: SocketAddr = format!("{PEER_ADDR}:{PORT}").parse().unwrap();
            s.bind(&addr.into()).unwrap();
            s.set_nonblocking(true).unwrap();
            tokio::net::UdpSocket::from_std(s.into()).unwrap()
        }

        /// Transmit socket for the hand-rolled peer, bound to the peer
        /// address on a port inside the RFC 5881 §4 source-port range —
        /// the actor's receive path discards control packets from
        /// out-of-range source ports.
        fn peer_tx_socket() -> tokio::net::UdpSocket {
            let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            let bound = (49152u16..=65535).any(|port| {
                let addr: SocketAddr = format!("{PEER_ADDR}:{port}").parse().unwrap();
                s.bind(&addr.into()).is_ok()
            });
            assert!(bound, "no free peer source port in 49152..=65535");
            s.set_nonblocking(true).unwrap();
            tokio::net::UdpSocket::from_std(s.into()).unwrap()
        }

        /// Multihop peer receive socket on UDP/4784 with `IP_RECVTTL`, so the
        /// responder can read the actor's transmit TTL through `recv_one`.
        fn multihop_peer_rx() -> std::net::UdpSocket {
            let s = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            s.set_reuse_address(true).unwrap();
            let addr: SocketAddr = format!("{PEER_ADDR}:{MULTIHOP_PORT}").parse().unwrap();
            s.bind(&addr.into()).unwrap();
            enable_recv_ttl(s.as_raw_fd(), false).unwrap();
            s.set_nonblocking(true).unwrap();
            s.into()
        }

        /// Hand-rolled multihop peer: answers the actor's UDP/4784 packets
        /// with a transited-looking TTL, or misdelivers the same reply through
        /// the single-hop port, or stays silent.
        async fn multihop_peer_responder(
            rx: std::net::UdpSocket,
            tx_sock: tokio::net::UdpSocket,
            mode_rx: watch::Receiver<u8>,
            observed_ttl: Arc<AtomicI32>,
            stop: CancellationToken,
        ) {
            let multihop_actor: SocketAddr =
                format!("{ACTOR_ADDR}:{MULTIHOP_PORT}").parse().unwrap();
            let single_hop_actor: SocketAddr = format!("{ACTOR_ADDR}:{PORT}").parse().unwrap();
            let mut cur_ttl = 0u32;
            loop {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => return,
                    () = tokio::time::sleep(Duration::from_millis(10)) => {
                        let Recv::Packet(received) = recv_one(rx.as_raw_fd(), true) else {
                            continue;
                        };
                        observed_ttl.store(received.ttl.unwrap_or(-1), Ordering::Relaxed);
                        let actor_disc = received.packet.my_discriminator;
                        if actor_disc == 0 {
                            continue;
                        }
                        let (ttl, dst) = match *mode_rx.borrow() {
                            MH_MODE_TRANSIT => (1, multihop_actor),
                            MH_MODE_WRONG_SOCKET => (255, single_hop_actor),
                            _ => continue,
                        };
                        if ttl != cur_ttl {
                            tx_sock.set_ttl(ttl).unwrap();
                            cur_ttl = ttl;
                        }
                        let _ = tx_sock.send_to(&peer_init(actor_disc), dst).await;
                    }
                }
            }
        }

        fn link_local_peer_rx(scope_id: u32) -> std::net::UdpSocket {
            let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            socket.set_reuse_address(true).unwrap();
            socket.set_only_v6(true).unwrap();
            let peer: Ipv6Addr = LL_PEER_ADDR.parse().unwrap();
            socket
                .bind(&SocketAddrV6::new(peer, PORT, 0, scope_id).into())
                .unwrap();
            enable_recv_ttl(socket.as_raw_fd(), true).unwrap();
            nix::sys::socket::setsockopt(
                &socket,
                nix::sys::socket::sockopt::Ipv6RecvPacketInfo,
                &true,
            )
            .unwrap();
            socket.set_nonblocking(true).unwrap();
            socket.into()
        }

        fn link_local_peer_tx(source_scope: u32) -> tokio::net::UdpSocket {
            let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
            socket.set_only_v6(true).unwrap();
            socket.set_unicast_hops_v6(255).unwrap();
            let source: Ipv6Addr = LL_PEER_ADDR.parse().unwrap();
            let bound = (49152_u16..=65535).any(|port| {
                socket
                    .bind(&SocketAddrV6::new(source, port, 0, source_scope).into())
                    .is_ok()
            });
            assert!(bound, "no free scoped IPv6 BFD source port");
            socket.set_nonblocking(true).unwrap();
            tokio::net::UdpSocket::from_std(socket.into()).unwrap()
        }

        // A control packet from the hand-rolled peer that drives a Down actor
        // to Up: State=Init with a non-zero my/your discriminator pair.
        fn peer_init(your_disc: u32) -> Vec<u8> {
            ControlPacket {
                diagnostic: Diagnostic::None,
                state: SessionState::Init,
                poll: false,
                final_bit: false,
                control_plane_independent: false,
                auth_present: false,
                demand: false,
                multipoint: false,
                detect_mult: 3,
                my_discriminator: PEER_DISC,
                your_discriminator: your_disc,
                desired_min_tx_interval: 100_000,
                required_min_rx_interval: 100_000,
                required_min_echo_rx_interval: 0,
            }
            .encode()
            .to_vec()
        }

        async fn peer_responder(
            sock: tokio::net::UdpSocket,
            tx_sock: tokio::net::UdpSocket,
            mode_rx: watch::Receiver<u8>,
            observed_src_port: Arc<AtomicU16>,
            stop: CancellationToken,
        ) {
            let actor: SocketAddr = format!("{ACTOR_ADDR}:{PORT}").parse().unwrap();
            let mut buf = [0u8; 256];
            let mut actor_disc = 0u32;
            let mut cur_ttl = 0u32;
            loop {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => return,
                    r = sock.recv_from(&mut buf) => {
                        let Ok((n, src)) = r else { continue; };
                        // RFC 5881 §4: record the actor's transmit source port
                        // so the test can assert it is in 49152..=65535.
                        observed_src_port.store(src.port(), Ordering::Relaxed);
                        if let Ok(pkt) = ControlPacket::decode(&buf[..n])
                            && pkt.my_discriminator != 0
                        {
                            actor_disc = pkt.my_discriminator;
                        }
                        let mode = *mode_rx.borrow();
                        if mode == MODE_SILENT || actor_disc == 0 {
                            continue;
                        }
                        let ttl = if mode == MODE_TTL_BAD { 1 } else { 255 };
                        if ttl != cur_ttl {
                            tx_sock.set_ttl(ttl).unwrap();
                            cur_ttl = ttl;
                        }
                        let _ = tx_sock.send_to(&peer_init(actor_disc), actor).await;
                    }
                }
            }
        }

        #[expect(
            clippy::too_many_arguments,
            reason = "netns responder carries both intended and adversarial interface scopes"
        )]
        async fn link_local_peer_responder(
            rx: std::net::UdpSocket,
            good_tx: tokio::net::UdpSocket,
            wrong_tx: tokio::net::UdpSocket,
            peer_scope: u32,
            wrong_peer_scope: u32,
            mode_rx: watch::Receiver<LinkLocalResponderMode>,
            observed_source: Arc<AtomicBool>,
            observed_interface: Arc<AtomicBool>,
            wrong_send_succeeded: Arc<AtomicBool>,
            stop: CancellationToken,
        ) -> Result<(), String> {
            let good_actor = SocketAddr::V6(SocketAddrV6::new(
                LL_ACTOR_ADDR.parse().unwrap(),
                PORT,
                0,
                peer_scope,
            ));
            let wrong_actor = SocketAddr::V6(SocketAddrV6::new(
                LL_WRONG_ACTOR_ADDR.parse().unwrap(),
                PORT,
                0,
                wrong_peer_scope,
            ));
            let expected_source: IpAddr = LL_ACTOR_ADDR.parse().unwrap();
            loop {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => return Ok(()),
                    () = tokio::time::sleep(Duration::from_millis(10)) => {
                        let Recv::Packet(received) = recv_one(rx.as_raw_fd(), false) else {
                            continue;
                        };
                        // `recv_one` admits only Hop-Limit 255 and an RFC 5881
                        // source port. Its pktinfo also proves which veth
                        // received the actor's shared-socket transmit.
                        observed_source.store(received.src == expected_source, Ordering::Relaxed);
                        observed_interface.store(
                            received.ifindex == Some(peer_scope),
                            Ordering::Relaxed,
                        );
                        let actor_disc = received.packet.my_discriminator;
                        if actor_disc == 0
                            || *mode_rx.borrow() == LinkLocalResponderMode::Silent
                        {
                            continue;
                        }
                        let response = peer_init(actor_disc);
                        if *mode_rx.borrow() == LinkLocalResponderMode::WrongInterface {
                            wrong_tx
                                .send_to(&response, wrong_actor)
                                .await
                                .map_err(|error| format!("wrong-interface BFD send failed: {error}"))?;
                            wrong_send_succeeded.store(true, Ordering::Relaxed);
                        } else {
                            good_tx
                                .send_to(&response, good_actor)
                                .await
                                .map_err(|error| format!("intended-interface BFD send failed: {error}"))?;
                        }
                    }
                }
            }
        }

        fn state_of(statuses: &[BfdStatus], peer: IpAddr) -> Option<SessionState> {
            statuses.iter().find(|s| s.peer == peer).map(|s| s.state)
        }

        /// Read the `bfd_session_up{peer}` gauge value from the registry by
        /// encoding to the Prometheus text format (version-stable), or `None`
        /// if the series does not exist yet.
        fn bfd_up_gauge(registry: &Registry, peer: &str) -> Option<i64> {
            use prometheus::Encoder;
            let mut buf = Vec::new();
            prometheus::TextEncoder::new()
                .encode(&registry.gather(), &mut buf)
                .ok()?;
            let text = String::from_utf8(buf).ok()?;
            let needle = format!("bfd_session_up{{peer=\"{peer}\"}}");
            text.lines()
                .find_map(|line| line.strip_prefix(&needle))
                .and_then(|rest| rest.trim().parse::<i64>().ok())
        }

        async fn wait_for(
            rx: &watch::Receiver<Vec<BfdStatus>>,
            peer: IpAddr,
            want: SessionState,
            timeout: Duration,
        ) -> bool {
            let deadline = tokio::time::Instant::now() + timeout;
            loop {
                if state_of(&rx.borrow(), peer) == Some(want) {
                    return true;
                }
                if tokio::time::Instant::now() >= deadline {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }

        /// Poll until `bfd_session_up{peer}` reaches `want`, or the timeout
        /// elapses. The actor runs on its own task, so the gauge appears (and
        /// changes) asynchronously after spawn / state transitions.
        async fn wait_for_gauge(
            registry: &Registry,
            peer: &str,
            want: i64,
            timeout: Duration,
        ) -> bool {
            let deadline = tokio::time::Instant::now() + timeout;
            loop {
                if bfd_up_gauge(registry, peer) == Some(want) {
                    return true;
                }
                if tokio::time::Instant::now() >= deadline {
                    return false;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
        }

        #[tokio::test]
        #[expect(clippy::too_many_lines, reason = "end-to-end netns scenario")]
        async fn session_reaches_up_and_detects_down() {
            if !netns_gate() {
                eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run the privileged BFD netns test");
                return;
            }
            if !is_inner() {
                let ns = Netns::create("v4");
                reexec_inner(
                    &ns,
                    "bfd_runtime::tests::netns::session_reaches_up_and_detects_down",
                );
                return;
            }

            let peer_ip: IpAddr = PEER_ADDR.parse().unwrap();
            let config = BfdRuntimeConfig {
                sessions: vec![BfdSessionParams {
                    revision: 0,
                    peer: peer_ip,
                    peer_label: peer_ip.to_string(),
                    peer_interface: String::new(),
                    scope_id: None,
                    destination: "127.0.0.2:3784".parse().unwrap(),
                    desired_min_tx_us: 100_000,
                    required_min_rx_us: 100_000,
                    detect_mult: 3,
                    strict: false,
                    enabled: true,
                    multihop: false,
                    source: None,
                }],
            };
            let prepared = prepare_runtime(&config).expect("actor sockets open");
            let registry = Registry::new();
            let metrics = BgpMetrics::with_registry(registry.clone());
            let (status_tx, status_rx) = watch::channel(Vec::new());
            let (event_tx, mut event_rx) = broadcast::channel(64);
            let (_desired_tx, desired_rx) = watch::channel(config);
            let (state_change_tx, mut state_change_rx) = super::super::state_change_channel();
            let shutdown = CancellationToken::new();
            let handle = spawn_prepared(
                prepared,
                desired_rx,
                metrics,
                status_tx,
                event_tx,
                state_change_tx,
                shutdown.clone(),
            )
            .expect("actor should start with one session");

            // The up gauge is seeded to 0 at session creation, before any
            // packet exchange — a never-up session must still be observable.
            assert!(
                wait_for_gauge(&registry, PEER_ADDR, 0, Duration::from_secs(2)).await,
                "bfd_session_up should be seeded to 0 for a Down session"
            );

            let (mode_tx, mode_rx) = watch::channel(MODE_TTL_BAD);
            let peer_stop = CancellationToken::new();
            let observed_src_port = Arc::new(AtomicU16::new(0));
            let peer_task = tokio::spawn(peer_responder(
                peer_socket(),
                peer_tx_socket(),
                mode_rx,
                Arc::clone(&observed_src_port),
                peer_stop.clone(),
            ));

            // Phase A — TTL=1 replies must be discarded (RFC 5881 §5): the
            // session must NOT come Up no matter how many we send.
            let came_up = wait_for(
                &status_rx,
                peer_ip,
                SessionState::Up,
                Duration::from_millis(1500),
            )
            .await;
            assert!(
                !came_up,
                "session came Up on TTL≠255 packets — single-hop guard not enforced"
            );

            // Phase B — switch to TTL=255: the session must reach Up.
            mode_tx.send(MODE_TTL_GOOD).unwrap();
            assert!(
                wait_for(
                    &status_rx,
                    peer_ip,
                    SessionState::Up,
                    Duration::from_secs(5)
                )
                .await,
                "session did not reach Up on valid TTL=255 packets"
            );
            assert!(
                wait_for_gauge(&registry, PEER_ADDR, 1, Duration::from_secs(2)).await,
                "bfd_session_up should be 1 once the session is Up"
            );

            // The actor must broadcast a state-change event reaching Up (the
            // signal the unified WatchEvents stream is bridged from).
            let up_event = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match event_rx.recv().await {
                        Ok(ev) if ev.new_state == SessionState::Up => return ev,
                        Ok(_) | Err(broadcast::error::RecvError::Lagged(_)) => {}
                        Err(broadcast::error::RecvError::Closed) => {
                            panic!("BFD event channel closed before Up")
                        }
                    }
                }
            })
            .await
            .expect("actor should broadcast a BFD Up event");
            assert_eq!(up_event.peer, peer_ip);

            // The actor must also deliver a state change to PeerManager
            // (the BGP-coupling channel, ADR-0067 step 4).
            let up_change = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match state_change_rx.recv().await {
                        Some(change) if change.state == SessionState::Up => return change,
                        Some(_) => {}
                        None => panic!("BFD state-change channel closed before Up"),
                    }
                }
            })
            .await
            .expect("actor should deliver a BFD Up state change");
            assert_eq!(up_change.peer, peer_ip);
            // peer_responder sends Init: the local session goes straight from Down to Up.
            assert_eq!(
                up_change.previous,
                Some(SessionState::Down),
                "the Up edge must carry its actual previous state"
            );
            assert!(up_change.permits_bgp());

            // RFC 5881 §4: the actor's transmit source port must be in
            // 49152..=65535. By now the peer has observed several packets.
            let src_port = observed_src_port.load(Ordering::Relaxed);
            assert!(
                (49152u16..=65535).contains(&src_port),
                "actor transmit source port {src_port} outside RFC 5881 range 49152..=65535"
            );

            // Phase C — peer goes silent: detection timer must drive Down.
            mode_tx.send(MODE_SILENT).unwrap();
            assert!(
                wait_for(
                    &status_rx,
                    peer_ip,
                    SessionState::Down,
                    Duration::from_secs(5)
                )
                .await,
                "session did not detect Down after the peer went silent"
            );
            let down_change = tokio::time::timeout(Duration::from_secs(2), async {
                loop {
                    match state_change_rx.recv().await {
                        Some(change) if change.state == SessionState::Down => return change,
                        Some(_) => {}
                        None => panic!("BFD state-change channel closed before Down"),
                    }
                }
            })
            .await
            .expect("actor should deliver a BFD Down state change");
            assert_eq!(down_change.previous, Some(SessionState::Up));
            assert!(
                down_change.is_genuine_down(false),
                "detection-timeout Up→Down is a genuine non-strict teardown"
            );

            peer_stop.cancel();
            let _ = peer_task.await;
            handle.shutdown().await;
        }

        /// RFC 5883 multihop session end to end: UDP/4784 both ways, the
        /// transmit TTL 255 on the wire, transited (TTL≠255) replies
        /// accepted, encapsulation-mode isolation, and detection of loss.
        #[tokio::test]
        #[expect(clippy::too_many_lines, reason = "end-to-end netns scenario")]
        async fn multihop_session_accepts_transit_ttl_on_udp_4784_and_detects_down() {
            if !netns_gate() {
                eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run the privileged BFD netns test");
                return;
            }
            if !is_inner() {
                let ns = Netns::create("mh");
                reexec_inner(
                    &ns,
                    "bfd_runtime::tests::netns::multihop_session_accepts_transit_ttl_on_udp_4784_and_detects_down",
                );
                return;
            }

            let peer_ip: IpAddr = PEER_ADDR.parse().unwrap();
            let bystander_ip: IpAddr = SINGLE_HOP_BYSTANDER_ADDR.parse().unwrap();
            let config = BfdRuntimeConfig {
                sessions: vec![
                    BfdSessionParams {
                        revision: 0,
                        peer: peer_ip,
                        peer_label: peer_ip.to_string(),
                        peer_interface: String::new(),
                        scope_id: None,
                        destination: format!("{PEER_ADDR}:{MULTIHOP_PORT}").parse().unwrap(),
                        desired_min_tx_us: 100_000,
                        required_min_rx_us: 100_000,
                        detect_mult: 3,
                        strict: false,
                        enabled: true,
                        multihop: true,
                        source: Some(ACTOR_ADDR.parse().unwrap()),
                    },
                    BfdSessionParams {
                        revision: 0,
                        peer: bystander_ip,
                        peer_label: bystander_ip.to_string(),
                        peer_interface: String::new(),
                        scope_id: None,
                        destination: format!("{SINGLE_HOP_BYSTANDER_ADDR}:{PORT}")
                            .parse()
                            .unwrap(),
                        desired_min_tx_us: 100_000,
                        required_min_rx_us: 100_000,
                        detect_mult: 3,
                        strict: false,
                        enabled: true,
                        multihop: false,
                        source: None,
                    },
                ],
            };
            let prepared = prepare_runtime(&config).expect("actor sockets open");
            let registry = Registry::new();
            let metrics = BgpMetrics::with_registry(registry.clone());
            let (status_tx, status_rx) = watch::channel(Vec::new());
            let (event_tx, _event_rx) = broadcast::channel(64);
            let (_desired_tx, desired_rx) = watch::channel(config);
            let (state_change_tx, _state_change_rx) = super::super::state_change_channel();
            let shutdown = CancellationToken::new();
            let handle = spawn_prepared(
                prepared,
                desired_rx,
                metrics,
                status_tx,
                event_tx,
                state_change_tx,
                shutdown.clone(),
            )
            .expect("actor should start with two sessions");

            let (mode_tx, mode_rx) = watch::channel(MH_MODE_TRANSIT);
            let peer_stop = CancellationToken::new();
            let observed_ttl = Arc::new(AtomicI32::new(0));
            let peer_task = tokio::spawn(multihop_peer_responder(
                multihop_peer_rx(),
                peer_tx_socket(),
                mode_rx,
                Arc::clone(&observed_ttl),
                peer_stop.clone(),
            ));

            // Phase A — transited replies (TTL=1) on UDP/4784 bring the
            // session Up: no TTL-255 requirement on the multihop socket.
            assert!(
                wait_for(
                    &status_rx,
                    peer_ip,
                    SessionState::Up,
                    Duration::from_secs(5)
                )
                .await,
                "multihop session did not reach Up on TTL=1 replies over UDP/4784"
            );
            assert!(
                wait_for_gauge(&registry, PEER_ADDR, 1, Duration::from_secs(2)).await,
                "bfd_session_up should be 1 once the multihop session is Up"
            );
            assert_eq!(
                observed_ttl.load(Ordering::Relaxed),
                255,
                "multihop transmit TTL must be 255"
            );
            {
                let statuses = status_rx.borrow();
                let multihop = statuses.iter().find(|s| s.peer == peer_ip).expect("status");
                assert!(multihop.multihop, "operator snapshot reports the mode");
                let bystander = statuses
                    .iter()
                    .find(|s| s.peer == bystander_ip)
                    .expect("bystander status");
                assert!(!bystander.multihop);
                assert_eq!(
                    bystander.state,
                    SessionState::Down,
                    "the never-answered single-hop session stays Down"
                );
            }

            // Phase B — peer goes silent: detection drives Down.
            mode_tx.send(MH_MODE_SILENT).unwrap();
            assert!(
                wait_for(
                    &status_rx,
                    peer_ip,
                    SessionState::Down,
                    Duration::from_secs(5)
                )
                .await,
                "multihop session did not detect Down after the peer went silent"
            );

            // Phase C — the same valid reply (TTL=255, our discriminator)
            // delivered through the single-hop socket must not revive a
            // multihop session: encapsulation modes never cross.
            mode_tx.send(MH_MODE_WRONG_SOCKET).unwrap();
            let revived = wait_for(
                &status_rx,
                peer_ip,
                SessionState::Up,
                Duration::from_millis(1500),
            )
            .await;
            assert!(
                !revived,
                "multihop session came Up from packets on the single-hop socket"
            );

            // Phase D — back on UDP/4784 the session recovers.
            mode_tx.send(MH_MODE_TRANSIT).unwrap();
            assert!(
                wait_for(
                    &status_rx,
                    peer_ip,
                    SessionState::Up,
                    Duration::from_secs(5)
                )
                .await,
                "multihop session did not recover on UDP/4784"
            );

            peer_stop.cancel();
            let _ = peer_task.await;
            handle.shutdown().await;
        }

        #[tokio::test]
        #[expect(clippy::too_many_lines, reason = "scoped IPv6 netns scenario")]
        async fn link_local_session_enforces_interface_scope_and_detects_down() {
            if !netns_gate() {
                eprintln!("skipping: set EVPN_LINUX_NETNS=1 to run the privileged BFD netns test");
                return;
            }
            if !is_inner() {
                let ns = Netns::create_link_local();
                reexec_inner(
                    &ns,
                    "bfd_runtime::tests::netns::link_local_session_enforces_interface_scope_and_detects_down",
                );
                return;
            }

            let actor_scope = nix::net::if_::if_nametoindex(LL_ACTOR_IF).unwrap();
            let peer_scope = nix::net::if_::if_nametoindex(LL_PEER_IF).unwrap();
            let wrong_peer_scope = nix::net::if_::if_nametoindex(LL_WRONG_PEER_IF).unwrap();
            let peer_ip: IpAddr = LL_PEER_ADDR.parse().unwrap();

            // Bind the hand-rolled peer specifically to its intended veth.
            // The actor itself still uses one shared wildcard IPv6 socket.
            let peer_rx = link_local_peer_rx(peer_scope);
            let good_tx = link_local_peer_tx(peer_scope);
            let wrong_tx = link_local_peer_tx(wrong_peer_scope);
            let config = BfdRuntimeConfig {
                sessions: vec![BfdSessionParams {
                    revision: 0,
                    peer: peer_ip,
                    peer_label: peer_ip.to_string(),
                    peer_interface: String::new(),
                    scope_id: Some(actor_scope),
                    destination: SocketAddr::V6(SocketAddrV6::new(
                        LL_PEER_ADDR.parse().unwrap(),
                        PORT,
                        0,
                        actor_scope,
                    )),
                    desired_min_tx_us: 100_000,
                    required_min_rx_us: 100_000,
                    detect_mult: 3,
                    strict: false,
                    enabled: true,
                    multihop: false,
                    source: None,
                }],
            };
            let prepared = prepare_runtime(&config).expect("scoped actor sockets open");
            let metrics = BgpMetrics::with_registry(Registry::new());
            let (status_tx, status_rx) = watch::channel(Vec::new());
            let (event_tx, _event_rx) = broadcast::channel(64);
            let (_desired_tx, desired_rx) = watch::channel(config);
            let (state_change_tx, _state_change_rx) = super::super::state_change_channel();
            let shutdown = CancellationToken::new();
            let handle = spawn_prepared(
                prepared,
                desired_rx,
                metrics,
                status_tx,
                event_tx,
                state_change_tx,
                shutdown.clone(),
            )
            .expect("scoped actor starts");

            let (mode_tx, mode_rx) = watch::channel(LinkLocalResponderMode::WrongInterface);
            let peer_stop = CancellationToken::new();
            let observed_source = Arc::new(AtomicBool::new(false));
            let observed_interface = Arc::new(AtomicBool::new(false));
            let wrong_send_succeeded = Arc::new(AtomicBool::new(false));
            let peer_task = tokio::spawn(link_local_peer_responder(
                peer_rx,
                good_tx,
                wrong_tx,
                peer_scope,
                wrong_peer_scope,
                mode_rx,
                Arc::clone(&observed_source),
                Arc::clone(&observed_interface),
                Arc::clone(&wrong_send_succeeded),
                peer_stop.clone(),
            ));

            // Replies use the correct link-local source but arrive through the
            // adversarial veth. Non-zero discriminator knowledge must not let
            // them bypass the configured-interface gate.
            assert!(
                !wait_for(
                    &status_rx,
                    peer_ip,
                    SessionState::Up,
                    Duration::from_millis(1500),
                )
                .await,
                "link-local BFD came Up from the wrong receive interface"
            );
            assert!(
                observed_source.load(Ordering::Relaxed),
                "actor transmit did not use the intended link-local source"
            );
            assert!(
                observed_interface.load(Ordering::Relaxed),
                "actor transmit did not arrive on the intended peer interface with Hop-Limit 255"
            );
            assert!(
                wrong_send_succeeded.load(Ordering::Relaxed),
                "adversarial peer packet was never successfully sent through the wrong interface"
            );

            // Switch only the peer's output interface. The same peer address
            // and packet now arrive with matching IPV6_PKTINFO and reach Up.
            mode_tx
                .send(LinkLocalResponderMode::IntendedInterface)
                .unwrap();
            assert!(
                wait_for(
                    &status_rx,
                    peer_ip,
                    SessionState::Up,
                    Duration::from_secs(5),
                )
                .await,
                "link-local BFD did not reach Up on the configured interface"
            );

            mode_tx.send(LinkLocalResponderMode::Silent).unwrap();
            assert!(
                wait_for(
                    &status_rx,
                    peer_ip,
                    SessionState::Down,
                    Duration::from_secs(5),
                )
                .await,
                "link-local BFD did not detect loss"
            );

            peer_stop.cancel();
            peer_task
                .await
                .expect("link-local responder task join")
                .expect("link-local responder completed without send failures");
            handle.shutdown().await;
        }
    }
}
