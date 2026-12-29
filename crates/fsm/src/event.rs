//! Input events that drive BGP FSM state transitions.

use bytes::Bytes;
use rustbgpd_wire::{Afi, DecodeError, NotificationMessage, OpenMessage, Safi};

/// Input events that drive FSM transitions.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub enum Event {
    // ── Admin ──────────────────────────────────────────
    /// Operator requests the session be started. Ignored outside `Idle`.
    ManualStart,
    /// Operator requests the session be torn down.
    ///
    /// In `OpenSent`, `OpenConfirm`, and `Established`, sends Cease/2
    /// (`Administrative Shutdown`) with `reason` in the data field; in
    /// `Connect` and `Active` tears down silently, and in `Idle` is ignored.
    ManualStop {
        /// Optional pre-encoded RFC 9003 Shutdown Communication data
        /// (including its length octet) carried in Cease/2.
        reason: Option<Bytes>,
    },
    /// Configuration reset that must purge routes retained by Graceful Restart.
    ///
    /// Emits `Action::SessionDown` in every state; in `OpenSent`,
    /// `OpenConfirm`, and `Established` it also sends Cease/4
    /// (`Administrative Reset`) with `reason` in the data field.
    AdministrativeReset {
        /// Optional pre-encoded RFC 9003 Shutdown Communication data
        /// (including its length octet) carried in Cease/4.
        reason: Option<Bytes>,
    },
    /// A genuine BFD Down transition requests session teardown (RFC 9384).
    ///
    /// In `OpenSent`, `OpenConfirm`, and `Established`, sends Cease/10
    /// (`BFD Down`); in `Connect` and `Active` tears down silently, and in
    /// `Idle` is ignored.
    BfdDown,

    // ── Timer ─────────────────────────────────────────
    /// The connect-retry timer has expired.
    ConnectRetryTimerExpires,
    /// The hold timer has expired.
    HoldTimerExpires,
    /// The keepalive timer has expired.
    KeepaliveTimerExpires,

    // ── TCP ───────────────────────────────────────────
    /// Outbound TCP connection succeeded (`connect()`).
    TcpConnectionConfirmed,
    /// Inbound TCP connection accepted.
    TcpConnectionAcknowledged,
    /// TCP connection attempt failed or was reset.
    TcpConnectionFails,

    // ── BGP Messages ──────────────────────────────────
    /// A valid OPEN message was decoded from the peer.
    OpenReceived(OpenMessage),
    /// A valid KEEPALIVE was decoded from the peer.
    KeepaliveReceived,
    /// A NOTIFICATION was decoded from the peer.
    NotificationReceived(NotificationMessage),
    /// A valid UPDATE was processed (routes forwarded to RIB by transport).
    UpdateReceived,
    /// A valid ROUTE-REFRESH was decoded from the peer.
    RouteRefreshReceived {
        /// Address family identifier.
        afi: Afi,
        /// Subsequent address family identifier.
        safi: Safi,
    },
    /// UPDATE validation failed — in `Established`, send the enclosed
    /// NOTIFICATION and tear down.
    UpdateValidationError(NotificationMessage),
    /// The wire decoder failed to parse an incoming message.
    DecodeError(DecodeError),
}

impl Event {
    /// Short name for structured logging / metrics labels.
    #[must_use]
    pub fn name(&self) -> &'static str {
        match self {
            Self::ManualStart => "ManualStart",
            Self::ManualStop { .. } => "ManualStop",
            Self::AdministrativeReset { .. } => "AdministrativeReset",
            Self::BfdDown => "BfdDown",
            Self::ConnectRetryTimerExpires => "ConnectRetryTimerExpires",
            Self::HoldTimerExpires => "HoldTimerExpires",
            Self::KeepaliveTimerExpires => "KeepaliveTimerExpires",
            Self::TcpConnectionConfirmed => "TcpConnectionConfirmed",
            Self::TcpConnectionAcknowledged => "TcpConnectionAcknowledged",
            Self::TcpConnectionFails => "TcpConnectionFails",
            Self::OpenReceived(_) => "OpenReceived",
            Self::KeepaliveReceived => "KeepaliveReceived",
            Self::NotificationReceived(_) => "NotificationReceived",
            Self::UpdateReceived => "UpdateReceived",
            Self::RouteRefreshReceived { .. } => "RouteRefreshReceived",
            Self::UpdateValidationError(_) => "UpdateValidationError",
            Self::DecodeError(_) => "DecodeError",
        }
    }
}
