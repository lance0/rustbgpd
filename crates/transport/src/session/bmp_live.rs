//! Live BMP channel and monitor-view switching for one session.

use rustbgpd_bmp::{BmpEvent, BmpMonitorFilter, PeerDownReason};
use rustbgpd_fsm::SessionState;
use rustbgpd_rib::RibUpdate;
use tokio::sync::mpsc;

use super::PeerSession;
use crate::handle::PeerCommandError;

impl PeerSession {
    /// Switch this session to a different BMP channel and monitored views
    /// without resetting the BGP session.
    ///
    /// A filter change on the same active channel keeps the existing BMP
    /// stream: no second Peer Up is sent. A transition from no channel or a
    /// different channel closes the old stream, if any, and opens a fresh
    /// Peer Up on an established session. Enabling post-policy Adj-RIB-In on
    /// an established session stages its live connection context in the RIB
    /// before this command is acknowledged.
    pub(super) fn apply_bmp_views(
        &mut self,
        tx: Option<mpsc::Sender<BmpEvent>>,
        filter: BmpMonitorFilter,
    ) -> Result<(), PeerCommandError> {
        let was_active = self.bmp_tx.is_some();
        let same_channel = match (&self.bmp_tx, &tx) {
            (Some(old), Some(new)) => old.same_channel(new),
            (None, None) => true,
            _ => false,
        };
        let now_post = tx.is_some() && filter.rib_in_post;
        let live_post_context = if now_post && self.fsm.state() == SessionState::Established {
            self.negotiated.as_ref().map(|negotiated| {
                (
                    negotiated.four_octet_as,
                    self.add_path_receive_families.clone(),
                )
            })
        } else {
            None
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
        if let Some((four_octet_as, add_path_receive_families)) = live_post_context {
            // Ok means admitted to the RIB channel or held in this session's
            // FIFO backlog; Err means the RIB channel is closed.
            self.send_to_rib_ahead_of_held_routes(RibUpdate::SetLiveBmpContext {
                peer: self.rib_peer(),
                session_id: self.session_identity.id,
                connection_id: self.bmp_connection,
                four_octet_as,
                add_path_receive_families,
            })
            .map_err(|()| {
                PeerCommandError::CommandFailed(
                    "RIB channel closed while enabling post-policy BMP".to_owned(),
                )
            })?;
        }
        Ok(())
    }
}
