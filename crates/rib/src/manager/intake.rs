//! Inspect the original FIFO envelope without moving its permit, reply or rows.

use super::{PeerId, Prefix, RibUpdate};
use crate::route::Route;
use crate::update::WireRoutesReceived;

pub(super) fn operation(mut message: &RibUpdate) -> &RibUpdate {
    loop {
        match message {
            RibUpdate::SessionRoutes { routes, .. } => message = routes,
            #[cfg(feature = "bench-internals")]
            RibUpdate::BenchVpnAdmissionWithCredit { update, .. } => message = update,
            _ => return message,
        }
    }
}

pub(super) fn session_end(message: &RibUpdate) -> bool {
    matches!(
        operation(message),
        RibUpdate::PeerDown { .. }
            | RibUpdate::PeerGracefulRestart { .. }
            | RibUpdate::LateSessionEnd(_)
    )
}

/// A request to send one client its current table again. The answer covers
/// the table at dispatch, so later input may pass a waiting request. At an
/// outbound prefix limit that input can also take a free slot first, as if it
/// had arrived first.
pub(super) fn resend(message: &RibUpdate) -> bool {
    matches!(
        operation(message),
        RibUpdate::RouteRefreshRequest { .. }
            | RibUpdate::RefreshPeerOutbound { .. }
            | RibUpdate::OperatorRefreshOutbound { .. }
    )
}

/// One small message that can wait beside the primary FIFO while a build
/// runs, so that it does not hold up everything queued behind it.
pub(super) fn waits_beside_fifo(message: &RibUpdate) -> bool {
    session_end(message) || resend(message)
}

/// A FIFO admission carries the family proof it acquired in lookahead.
pub(super) struct Primary {
    pub(super) update: RibUpdate,
    pub(super) shape: Option<RouteInput>,
    /// Sequence of the parked entry this envelope was taken from.
    pub(super) seq: Option<u64>,
}

impl From<RibUpdate> for Primary {
    fn from(update: RibUpdate) -> Self {
        Self {
            update,
            shape: None,
            seq: None,
        }
    }
}

/// Inspect route families lazily unless a parked admission has already inspected them.
pub(super) struct Input<'a> {
    pub(super) op: &'a RibUpdate,
    shape: std::cell::OnceCell<RouteInput>,
}

impl<'a> Input<'a> {
    pub(super) fn new(message: &'a RibUpdate) -> Self {
        Self {
            op: operation(message),
            shape: std::cell::OnceCell::new(),
        }
    }

    pub(super) fn parked(message: &'a RibUpdate, shape: RouteInput) -> Self {
        Self {
            op: operation(message),
            shape: std::cell::OnceCell::from(shape),
        }
    }

    pub(super) fn cached(&self) -> Option<RouteInput> {
        self.shape.get().copied()
    }

    pub(super) fn routes(&self) -> RouteInput {
        *self.shape.get_or_init(|| RouteInput::inspect(self.op))
    }
}

/// The envelope kind matters even for an empty UPDATE: an empty typed
/// receipt still cannot take the departure's unicast conflict proof.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) enum RouteInput {
    Batch { flowspec: bool, evpn: bool },
    Labeled,
    Vpn,
    Other,
}

#[cfg(test)]
thread_local! {
    pub(super) static BATCH_INSPECTIONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

type UnicastRows<'a> = (PeerId, &'a [Route], &'a [(Prefix, u32)]);

impl RouteInput {
    pub(super) fn inspect(op: &RibUpdate) -> Self {
        match op {
            RibUpdate::RoutesReceived {
                flowspec_announced,
                flowspec_withdrawn,
                evpn_announced,
                evpn_withdrawn,
                ..
            }
            | RibUpdate::WireRoutesReceived(WireRoutesReceived {
                flowspec_announced,
                flowspec_withdrawn,
                evpn_announced,
                evpn_withdrawn,
                ..
            }) => {
                #[cfg(test)]
                BATCH_INSPECTIONS.set(BATCH_INSPECTIONS.get() + 1);
                Self::Batch {
                    flowspec: !flowspec_announced.is_empty() || !flowspec_withdrawn.is_empty(),
                    evpn: !evpn_announced.is_empty() || !evpn_withdrawn.is_empty(),
                }
            }
            RibUpdate::LabeledRoutesReceived { .. } => Self::Labeled,
            RibUpdate::VpnRoutesReceived { .. } => Self::Vpn,
            _ => Self::Other,
        }
    }

    pub(super) fn passes_retained_end(self) -> bool {
        matches!(
            self,
            Self::Batch {
                flowspec: false,
                ..
            } | Self::Labeled
                | Self::Vpn
        )
    }

    pub(super) fn admits_unicast(self) -> bool {
        matches!(
            self,
            Self::Batch {
                flowspec: false,
                evpn: false,
            }
        )
    }

    /// Borrow the rows only after a policy has selected the unicast proof.
    /// Taking its operation separately lets the parked window preserve its
    /// single-layer metering rule while departure inspects nested envelopes.
    pub(super) fn unicast_rows(self, op: &RibUpdate) -> Option<UnicastRows<'_>> {
        if !self.admits_unicast() {
            return None;
        }
        match op {
            RibUpdate::RoutesReceived {
                peer,
                announced,
                withdrawn,
                ..
            }
            | RibUpdate::WireRoutesReceived(WireRoutesReceived {
                peer,
                announced,
                withdrawn,
                ..
            }) => Some((*peer, announced, withdrawn)),
            _ => None,
        }
    }
}
