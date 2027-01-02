//! Live BMP channel and monitor-view switching for one session.

use rustbgpd_bmp::{BmpEvent, BmpMonitorFilter, PeerDownReason};
use rustbgpd_fsm::SessionState;
use rustbgpd_rib::RibUpdate;
use tokio::sync::{mpsc, oneshot};
use tokio_util::sync::PollSender;

use super::PeerSession;
use crate::handle::PeerCommandError;

impl PeerSession {
    /// Switch this session to a different BMP channel and monitored views
    /// without resetting the BGP session.
    ///
    /// A filter change on the same active channel keeps the existing BMP
    /// stream: no second Peer Up is sent. A transition from no channel or a
    /// different channel closes the old stream, if any, and opens a fresh
    /// Peer Up on an established session.
    fn apply_bmp_views(&mut self, tx: Option<mpsc::Sender<BmpEvent>>, filter: BmpMonitorFilter) {
        let was_active = self.bmp_tx.is_some();
        let same_channel = match (&self.bmp_tx, &tx) {
            (Some(old), Some(new)) => old.same_channel(new),
            (None, None) => true,
            _ => false,
        };

        if was_active && !same_channel {
            self.end_bmp_stream(PeerDownReason::MonitoringStopped);
        }
        self.bmp_tx = tx;
        let active = self.bmp_tx.is_some();
        self.config.bmp_rib_in_pre = active && filter.rib_in_pre;
        self.config.bmp_rib_in_post = active && filter.rib_in_post;
        self.config.bmp_rib_out = active && filter.rib_out_post;
        if active {
            if !same_channel && self.fsm.state() == SessionState::Established {
                self.start_bmp_stream();
            }
            if let Some(epoch) = self.bmp_epoch.as_ref() {
                self.attach_bmp_pre_source(epoch);
            }
        }
    }

    /// What the RIB needs to frame this session's accepted routes, or `None`
    /// while no collector asks for them or no session is up. The next `PeerUp`
    /// then carries it.
    fn live_bmp_context(&self) -> Option<RibUpdate> {
        if !self.config.bmp_rib_in_post || self.fsm.state() != SessionState::Established {
            return None;
        }
        let negotiated = self.negotiated.as_ref()?;
        Some(RibUpdate::SetLiveBmpContext {
            peer: self.rib_peer(),
            session_id: self.session_identity.id,
            connection_id: self.bmp_connection,
            four_octet_as: negotiated.four_octet_as,
            add_path_receive_families: self.add_path_receive_families.clone(),
            negotiated_families: negotiated.negotiated_families.clone(),
        })
    }

    /// Switch the views, and answer once the RIB can frame the accepted
    /// routes. While the RIB mailbox is full only the answer waits. It does
    /// not join `rib_backlog`, which stops reads of the peer's input:
    /// monitoring must not end a BGP session.
    pub(super) fn set_bmp_views(
        &mut self,
        tx: Option<mpsc::Sender<BmpEvent>>,
        filter: BmpMonitorFilter,
        reply: BmpViewsReply,
    ) {
        self.apply_bmp_views(tx, filter);
        self.cancel_bmp_context();
        let Some(context) = self.live_bmp_context() else {
            let _ = reply.send(Ok(()));
            return;
        };
        if self.holds_only_routes() {
            match self.rib_tx.try_send(context) {
                Ok(()) => {
                    let _ = reply.send(Ok(()));
                    return;
                }
                Err(mpsc::error::TrySendError::Closed(_)) => {
                    let _ = reply.send(Err(rib_closed()));
                    return;
                }
                Err(mpsc::error::TrySendError::Full(_)) => {}
            }
        }
        self.pending_bmp_context = Some(Box::new(PendingBmpContext { reply, slot: None }));
    }

    /// The RIB no longer needs the context: give up the place in the mailbox
    /// or its queue, which a message of the session may need, and answer.
    pub(super) fn cancel_bmp_context(&mut self) {
        if let Some(pending) = self.pending_bmp_context.take() {
            let PendingBmpContext { reply, slot } = *pending;
            drop(slot);
            let _ = reply.send(Ok(()));
        }
    }

    /// Whether the run loop waits for a mailbox place for the context. It may
    /// pass held routes, which the collector's table read covers, but it
    /// follows a held `PeerUp` or session end. Until those are sent it gives
    /// up its turn for a place, because they need that place.
    pub(super) fn arm_bmp_context(&mut self) -> bool {
        if self.pending_bmp_context.is_none() {
            return false;
        }
        if self.live_bmp_context().is_none() {
            self.cancel_bmp_context();
            return false;
        }
        let may_pass = self.holds_only_routes();
        if let Some(pending) = &mut self.pending_bmp_context {
            if may_pass {
                (pending.slot).get_or_insert_with(|| PollSender::new(self.rib_tx.clone()));
            } else {
                pending.slot = None;
            }
        }
        may_pass
    }

    /// The mailbox has a place, or is closed: send the context as it is now,
    /// if the RIB still needs it, and answer the switch.
    pub(super) fn send_bmp_context(&mut self, reserved: Result<(), ()>) {
        let Some(pending) = self.pending_bmp_context.take() else {
            return;
        };
        let PendingBmpContext { reply, slot } = *pending;
        let sent = match (self.live_bmp_context(), slot) {
            (Some(context), Some(mut slot)) => {
                reserved.and_then(|()| slot.send_item(context).map_err(|_| ()))
            }
            _ => Ok(()),
        };
        let _ = reply.send(sent.map_err(|()| rib_closed()));
    }
}

type BmpViewsReply = oneshot::Sender<Result<(), PeerCommandError>>;

/// A switch to accepted routes that waits for a place in the RIB mailbox.
pub(super) struct PendingBmpContext {
    reply: BmpViewsReply,
    /// Keeps its turn among the waiting senders between run loop turns.
    slot: Option<PollSender<RibUpdate>>,
}

fn rib_closed() -> PeerCommandError {
    PeerCommandError::CommandFailed("RIB channel closed while enabling post-policy BMP".to_owned())
}

/// Wait for the mailbox place of [`PendingBmpContext`]. Cancel-safe.
pub(super) async fn poll_bmp_context(
    pending: &mut Option<Box<PendingBmpContext>>,
) -> Result<(), ()> {
    match pending.as_mut().and_then(|pending| pending.slot.as_mut()) {
        Some(slot) => std::future::poll_fn(|cx| slot.poll_reserve(cx))
            .await
            .map_err(|_| ()),
        None => std::future::pending().await,
    }
}
