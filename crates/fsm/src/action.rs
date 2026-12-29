//! Output actions and negotiated session parameters produced by the FSM.

use std::collections::HashMap;

use bytes::Bytes;
use rustbgpd_wire::{
    AddPathMode, Afi, BgpRole, Capability, GracefulRestartFamily, LlgrFamily, NotificationMessage,
    OpenMessage, Safi,
};

use crate::state::SessionState;

/// Which timer to start or stop.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[non_exhaustive]
pub enum TimerType {
    /// TCP connect-retry timer (exponential backoff).
    ConnectRetry,
    /// Hold timer — reset when the peer sends KEEPALIVE, UPDATE, or
    /// ROUTE-REFRESH; the session drops if it expires.
    Hold,
    /// Keepalive timer — send KEEPALIVE at this interval.
    Keepalive,
}

/// Result of a successful OPEN exchange — the negotiated session parameters.
///
/// `#[non_exhaustive]`: new negotiated capabilities add fields here, so
/// external crates build it from [`NegotiatedSession::default`] and assign
/// the `pub` fields they need rather than using a struct literal.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
#[expect(
    clippy::struct_excessive_bools,
    reason = "negotiated OPEN state is clearer as explicit capability flags"
)]
pub struct NegotiatedSession {
    /// Peer's 4-byte ASN (from capability, or 2-byte fallback).
    pub peer_asn: u32,
    /// Peer's BGP Identifier (router ID).
    pub peer_router_id: std::net::Ipv4Addr,
    /// Negotiated hold time in seconds.
    pub hold_time: u16,
    /// Keepalive interval = `hold_time` / 3 (0 if `hold_time` is 0).
    pub keepalive_interval: u16,
    /// Capabilities the peer advertised.
    pub peer_capabilities: Vec<Capability>,
    /// Locally configured BGP Role advertised in OPEN, if any (RFC 9234).
    pub local_role: Option<BgpRole>,
    /// Peer-advertised BGP Role, if present and valid.
    pub remote_role: Option<BgpRole>,
    /// True when both sides advertised compatible BGP Roles.
    pub role_negotiated: bool,
    /// Whether both sides support 4-octet AS numbers.
    pub four_octet_as: bool,
    /// Address families negotiated between both sides.
    pub negotiated_families: Vec<(Afi, Safi)>,
    /// Whether the peer advertised Graceful Restart with at least one
    /// GR-listed family that was negotiated and is supported for retention.
    pub peer_gr_capable: bool,
    /// Whether the peer set the R-bit (currently in restart state).
    pub peer_restart_state: bool,
    /// Peer's advertised restart time (seconds).
    pub peer_restart_time: u16,
    /// Per-family forwarding state from the peer's GR capability, limited to
    /// negotiated families supported for GR retention.
    pub peer_gr_families: Vec<GracefulRestartFamily>,
    /// Whether the peer advertised Route Refresh capability (RFC 2918).
    pub peer_route_refresh: bool,
    /// Whether the peer advertised Enhanced Route Refresh (RFC 7313).
    pub peer_enhanced_route_refresh: bool,
    /// Whether the peer advertised Extended Messages (RFC 8654); this
    /// implementation always advertises it.
    pub peer_extended_message: bool,
    /// Both speakers advertised Link-Local Next Hop capability 77.
    pub link_local_next_hop: bool,
    /// Per-AFI/SAFI negotiated Extended Next Hop encoding (RFC 8950).
    ///
    /// The key is the NLRI family, and the value is the negotiated next-hop
    /// AFI for that family. This implementation advertises IPv6 next hops for
    /// IPv4 unicast and `VPNv4`; only negotiated families are listed.
    pub extended_nexthop_families: HashMap<(Afi, Safi), Afi>,
    /// Whether both sides advertised the Notification GR N-bit (RFC 8538).
    pub peer_notification_gr: bool,
    /// LLGR retention eligibility, not capability receipt: true when
    /// `peer_llgr_families` is not empty and either `peer_gr_capable` is true
    /// or some listed stale time is non-zero (RFC 9494 §4.2).
    pub peer_llgr_capable: bool,
    /// Families in the peer's LLGR capability that were negotiated and are
    /// supported for retention, including zero-time entries. Empty when the
    /// peer sent no GR capability (RFC 9494 §4.5).
    pub peer_llgr_families: Vec<LlgrFamily>,
    /// Per-AFI/SAFI Add-Path negotiated mode (RFC 7911).
    ///
    /// Only negotiated families where at least one direction is compatible
    /// are included. The mode indicates what *we* can do: `Receive` means we
    /// accept Add-Path from the peer, `Send` means we can send Add-Path,
    /// `Both` means both.
    pub add_path_families: HashMap<(Afi, Safi), AddPathMode>,
    /// Peer-advertised experimental Paths-Limit values; zero entries are
    /// omitted and the first non-zero tuple per family wins.
    pub peer_paths_limits: HashMap<(Afi, Safi), u16>,
    /// Effective outbound Add-Path send cap for each family whose negotiated
    /// mode is `Send` or `Both`: the minimum of `add_path_send_max` (`0`
    /// meaning unlimited) and the peer's Paths-Limit, if present.
    pub effective_add_path_send_limits: HashMap<(Afi, Safi), u32>,
    /// Families for which we negotiated receiving Address-Prefix ORF entries
    /// from the peer (RFC 5291/5292): we advertised Receive and the peer
    /// advertised Send or Both, limited to `negotiated_families`.
    /// Outbound advertisement for these families is gated until the peer
    /// sends a Route Refresh (RFC 5291 §6).
    pub negotiated_orf_recv: Vec<(Afi, Safi)>,
}

impl Default for NegotiatedSession {
    /// A zeroed/empty negotiation: no peer ASN, an unspecified router ID,
    /// no hold time, no advertised capabilities, and every optional feature
    /// flag clear. `Ipv4Addr` and the per-feature collections have no derived
    /// `Default` shape we want, so this is written by hand.
    fn default() -> Self {
        Self {
            peer_asn: 0,
            peer_router_id: std::net::Ipv4Addr::UNSPECIFIED,
            hold_time: 0,
            keepalive_interval: 0,
            peer_capabilities: Vec::new(),
            local_role: None,
            remote_role: None,
            role_negotiated: false,
            four_octet_as: false,
            negotiated_families: Vec::new(),
            peer_gr_capable: false,
            peer_restart_state: false,
            peer_restart_time: 0,
            peer_gr_families: Vec::new(),
            peer_route_refresh: false,
            peer_enhanced_route_refresh: false,
            peer_extended_message: false,
            link_local_next_hop: false,
            extended_nexthop_families: HashMap::new(),
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: Vec::new(),
            add_path_families: HashMap::new(),
            peer_paths_limits: HashMap::new(),
            effective_add_path_send_limits: HashMap::new(),
            negotiated_orf_recv: Vec::new(),
        }
    }
}

/// Output actions produced by the FSM on each transition.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Action {
    /// Send an OPEN message to the peer.
    SendOpen(OpenMessage),
    /// Send a KEEPALIVE message to the peer.
    SendKeepalive,
    /// Send a NOTIFICATION message to the peer, then close.
    SendNotification(NotificationMessage),
    /// Start (or restart) a timer with the given duration in seconds.
    StartTimer(TimerType, u32),
    /// Cancel a running timer.
    StopTimer(TimerType),
    /// Initiate an outbound TCP connection to the peer.
    InitiateTcpConnection,
    /// Tear down the TCP connection.
    CloseTcpConnection,
    /// The FSM transitioned to a new state (for telemetry).
    StateChanged {
        /// Previous FSM state.
        old: SessionState,
        /// New FSM state.
        new: SessionState,
    },
    /// The session is fully established — negotiated parameters enclosed.
    /// Boxed: `NegotiatedSession` is by far the largest `Action` variant, so
    /// inlining it would bloat every `Action` (clippy `large_enum_variant`).
    SessionEstablished(Box<NegotiatedSession>),
    /// Run authoritative session-down cleanup.
    ///
    /// Normally emitted when leaving `Established`. Also emitted by
    /// `AdministrativeReset` in every state and by `BfdDown` in `OpenSent`,
    /// `OpenConfirm`, and `Established`; for those two events it follows the
    /// Cease notification, when one is sent.
    SessionDown,
    /// A timer-expired event arrived for a timer that should not be
    /// running in the current state. The FSM emits this and leaves the
    /// state unchanged instead of treating the stale tick as an FSM error,
    /// so a daemon-side timer-management bug cannot tear down a healthy
    /// session. Daemon-side telemetry hooks this for visibility.
    StaleTimerIgnored {
        /// FSM state when the stale timer arrived.
        state: SessionState,
        /// Which timer the daemon delivered.
        timer: TimerType,
    },
    /// RFC 9234 §4.2 Role-Mismatch observed at OPEN time — emitted alongside
    /// `SendNotification(OpenMessage / ROLE_MISMATCH)` so transport can
    /// label `bgp_role_mismatch_total{peer, local_role, remote_role}`
    /// with the configured local role and (where available) the peer's
    /// advertised role. The notification + close + transition to Idle are
    /// still driven by the surrounding `SendNotification`,
    /// `CloseTcpConnection`, and `StateChanged` actions; this variant is
    /// strictly observability.
    RoleMismatchObserved {
        /// Locally configured role (`None` if we didn't advertise Role).
        local_role: Option<BgpRole>,
        /// What the peer's OPEN carried in its Role capabilities: nothing,
        /// an assigned Role, or only unassigned or wrong-length values.
        /// When the OPEN carries an assigned Role value, the first one is
        /// reported even if unassigned values accompany it, so
        /// `[Customer, 7]` reports `Assigned(Customer)`.
        remote_role: ReceivedRole,
    },
}

/// The Role capability content of a peer's OPEN, as reported by
/// [`Action::RoleMismatchObserved`].
///
/// `#[non_exhaustive]`: a later release may distinguish further cases, so
/// matches outside this crate need a wildcard arm.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ReceivedRole {
    /// The OPEN carries no Role capability (code 9).
    Absent,
    /// The first assigned RFC 9234 Role value in the OPEN, reported even if
    /// unassigned values accompany it.
    Assigned(BgpRole),
    /// The OPEN carries Role capabilities, but none with an assigned value:
    /// each has an unassigned value (5-255) or a length other than 1. Holds
    /// the raw value bytes of the first one.
    Unrecognized(Bytes),
}

impl NegotiatedSession {
    /// Return `(add_path_ipv4, add_path_families)` ready for
    /// [`rustbgpd_wire::UpdateMessage::parse`] and
    /// [`rustbgpd_wire::UpdateMessage::parse_revised`].
    ///
    /// Includes only families negotiated with [`AddPathMode::Receive`] or
    /// [`AddPathMode::Both`], sorted by `(afi, safi)`. Cache the returned
    /// tuple once on [`Action::SessionEstablished`] rather than calling this
    /// per UPDATE.
    #[must_use]
    pub fn add_path_receive_args(&self) -> (bool, Vec<(Afi, Safi)>) {
        let mut families: Vec<(Afi, Safi)> = self
            .add_path_families
            .iter()
            .filter_map(|(&family, &mode)| {
                matches!(mode, AddPathMode::Receive | AddPathMode::Both).then_some(family)
            })
            .collect();
        families.sort_unstable_by_key(|&(afi, safi)| (afi as u16, safi as u8));
        let add_path_ipv4 = families.contains(&(Afi::Ipv4, Safi::Unicast));
        (add_path_ipv4, families)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `Action` variants the daemon's transport executor handles.
    ///
    /// `Action` is `#[non_exhaustive]`, so the executor in
    /// `crates/transport/src/session/fsm.rs` cannot match it exhaustively and
    /// treats any variant it does not name as a no-op. This match is
    /// exhaustive because it lives inside the crate: adding a variant fails
    /// to compile here. Extend this list only together with the change that
    /// teaches that executor the new variant.
    fn executor_variant_name(action: &Action) -> &'static str {
        match action {
            Action::SendOpen(_) => "SendOpen",
            Action::SendKeepalive => "SendKeepalive",
            Action::SendNotification(_) => "SendNotification",
            Action::StartTimer(..) => "StartTimer",
            Action::StopTimer(_) => "StopTimer",
            Action::InitiateTcpConnection => "InitiateTcpConnection",
            Action::CloseTcpConnection => "CloseTcpConnection",
            Action::StateChanged { .. } => "StateChanged",
            Action::SessionEstablished(_) => "SessionEstablished",
            Action::SessionDown => "SessionDown",
            Action::StaleTimerIgnored { .. } => "StaleTimerIgnored",
            Action::RoleMismatchObserved { .. } => "RoleMismatchObserved",
        }
    }

    #[test]
    fn every_action_variant_is_named_for_the_transport_executor() {
        const EXECUTOR_VARIANTS: [&str; 12] = [
            "SendOpen",
            "SendKeepalive",
            "SendNotification",
            "StartTimer",
            "StopTimer",
            "InitiateTcpConnection",
            "CloseTcpConnection",
            "StateChanged",
            "SessionEstablished",
            "SessionDown",
            "StaleTimerIgnored",
            "RoleMismatchObserved",
        ];
        for action in [
            Action::SendKeepalive,
            Action::StartTimer(TimerType::Hold, 90),
            Action::StopTimer(TimerType::ConnectRetry),
            Action::InitiateTcpConnection,
            Action::CloseTcpConnection,
            Action::StateChanged {
                old: SessionState::Idle,
                new: SessionState::Connect,
            },
            Action::SessionDown,
            Action::StaleTimerIgnored {
                state: SessionState::Idle,
                timer: TimerType::Keepalive,
            },
            Action::RoleMismatchObserved {
                local_role: None,
                remote_role: ReceivedRole::Absent,
            },
        ] {
            let name = executor_variant_name(&action);
            assert!(
                EXECUTOR_VARIANTS.contains(&name),
                "{name} is not in the transport executor's variant list"
            );
        }
    }

    #[test]
    fn timer_type_is_ordered_for_btreemap() {
        let mut map = std::collections::BTreeMap::new();
        map.insert(TimerType::Keepalive, 10_u64);
        map.insert(TimerType::ConnectRetry, 5_u64);
        map.insert(TimerType::Hold, 30_u64);
        assert_eq!(
            map.keys().copied().collect::<Vec<_>>(),
            vec![
                TimerType::ConnectRetry,
                TimerType::Hold,
                TimerType::Keepalive
            ]
        );
    }

    #[test]
    fn add_path_receive_args_filters_to_receive_and_both_sorted() {
        let mut neg = NegotiatedSession::default();
        neg.add_path_families
            .insert((Afi::Ipv6, Safi::Unicast), AddPathMode::Both);
        neg.add_path_families
            .insert((Afi::Ipv4, Safi::MplsVpn), AddPathMode::Receive);
        neg.add_path_families
            .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Send);
        assert_eq!(
            neg.add_path_receive_args(),
            (
                false,
                vec![(Afi::Ipv4, Safi::MplsVpn), (Afi::Ipv6, Safi::Unicast)]
            )
        );

        neg.add_path_families
            .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Receive);
        assert_eq!(
            neg.add_path_receive_args(),
            (
                true,
                vec![
                    (Afi::Ipv4, Safi::Unicast),
                    (Afi::Ipv4, Safi::MplsVpn),
                    (Afi::Ipv6, Safi::Unicast),
                ]
            )
        );
    }
}
