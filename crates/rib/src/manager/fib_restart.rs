//! The FIB waits for replay independently of outbound EOR grace. A source
//! without GR can still return its routes, so OPEN never releases a hold.

use std::collections::HashMap;

use rustbgpd_wire::{Afi, Safi};
use tokio::sync::watch;

use super::eor_sources::target_of;
use super::{EorGraceTarget, RibManager, SelectionDeferralWaiterConfig};
use crate::PeerId;

const FAMILIES: [(Afi, Safi); 2] = [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];

/// Progress of the first selection for IPv4 (index 0) and IPv6 (index 1).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FibRestartStatus {
    /// At least one expected source has not finished sending the family.
    pub waiting: [bool; 2],
    /// A prepared restart is still selecting routes, even if time expired.
    pub selecting: [bool; 2],
}

#[derive(Debug, Default)]
struct Family {
    // A completed session is valid only until replaced or disconnected.
    sources: HashMap<EorGraceTarget, Option<(PeerId, u64)>>,
    pending: usize,
}

impl Family {
    fn remove(&mut self, target: &EorGraceTarget) {
        if self.pending != 0 && self.sources.remove(target) == Some(None) {
            self.pending -= 1;
        }
    }
}

#[derive(Debug)]
pub(super) struct FibObserver {
    tx: watch::Sender<FibRestartStatus>,
    families: [Family; 2],
}

impl RibManager {
    /// Register enabled sources before processing the first session. A
    /// family that has finished replay never waits for a second session.
    #[must_use]
    pub fn observe_fib_restart(
        &mut self,
        sources: Vec<SelectionDeferralWaiterConfig>,
    ) -> watch::Receiver<FibRestartStatus> {
        let mut families = [Family::default(), Family::default()];
        for source in sources {
            for (family, state) in FAMILIES.into_iter().zip(&mut families) {
                if source.families.contains(&family) {
                    state.sources.insert(source.peer.clone(), None);
                }
            }
        }
        for state in &mut families {
            state.pending = state.sources.len();
        }
        let (tx, rx) = watch::channel(FibRestartStatus::default());
        self.fib_restart = Some(FibObserver { tx, families });
        self.publish_fib_restart();
        rx
    }

    pub(super) fn publish_fib_restart(&mut self) {
        let Some(observer) = &self.fib_restart else {
            return;
        };
        if observer.tx.is_closed() {
            self.fib_restart = None;
            return;
        }
        let status = FibRestartStatus {
            waiting: observer.families.each_ref().map(|state| state.pending != 0),
            selecting: FAMILIES.map(|family| {
                self.selection_deferral
                    .as_ref()
                    .is_some_and(|selection| selection.is_gated(family))
            }),
        };
        observer.tx.send_if_modified(|old| {
            if *old == status {
                return false;
            }
            *old = status;
            true
        });
    }

    pub(super) fn fib_restart_session(&mut self, peer: PeerId, current: Option<u64>) {
        let Some(observer) = &mut self.fib_restart else {
            return;
        };
        for state in &mut observer.families {
            if state.pending != 0
                && let Some(target) = target_of(&state.sources, peer)
                && let Some(done) = state.sources.get_mut(&target)
                && let Some((owner, session)) = *done
                && (owner == peer || current.is_some())
                && Some(session) != current
            {
                *done = None;
                state.pending += 1;
            }
        }
    }

    // The ingress session fence rejected obsolete End-of-RIBs before this call.
    pub(super) fn fib_restart_end_of_rib(&mut self, peer: PeerId, family: (Afi, Safi)) {
        if self.fib_restart.is_none() {
            return;
        }
        if let Some(index) = FAMILIES.iter().position(|&f| f == family)
            && let Some(session) = self.current_session_id(peer)
            && let Some(observer) = &mut self.fib_restart
        {
            let state = &mut observer.families[index];
            if state.pending != 0
                && let Some(target) = target_of(&state.sources, peer)
                && let Some(done) = state.sources.get_mut(&target)
                && done.replace((peer, session)).is_none()
            {
                state.pending -= 1;
                self.publish_fib_restart();
            }
        }
    }

    pub(super) fn fib_restart_source_deleted(&mut self, peer: PeerId, keep_series: bool) {
        self.fib_restart_session(peer, None);
        let Some(observer) = &mut self.fib_restart else {
            return;
        };
        for state in &mut observer.families {
            if let Some(target) = target_of(&state.sources, peer)
                && !(keep_series && matches!(target, EorGraceTarget::Interface(_)))
            {
                state.remove(&target);
            }
        }
        self.publish_fib_restart();
    }

    pub(super) fn fib_restart_interface_deleted(&mut self, target: &EorGraceTarget) {
        let Some(observer) = &mut self.fib_restart else {
            return;
        };
        for state in &mut observer.families {
            state.remove(target);
        }
        self.publish_fib_restart();
    }
}
