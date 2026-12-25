//! Admission of RIB-to-session envelopes against per-peer row credit and the
//! one-live-operation latch (`crate::outbound_credit`).

use std::sync::{Arc, Weak};

use rustbgpd_telemetry::reason_labels::OutboundCommitRefusal;

use super::RibManager;
use super::distribution::OutboundCommitFailure;
use crate::PeerId;
use crate::outbound_credit::{
    OperationLatch, OutboundCredit, OutboundOperation, PrivateFamilies, row_credit_for,
};

/// One peer's outbound credit and its live whole-table operation, kept
/// across session generations.
#[derive(Default)]
pub(super) struct PeerCredit {
    pub(super) credit: Arc<OutboundCredit>,
    latch: Weak<OperationLatch>,
    /// Keys and families owed to the peer's current session
    /// (`super::outbound_owing`).
    pub(super) owing: Option<Box<super::outbound_owing::PeerOwing>>,
}

impl PeerCredit {
    fn busy(&self) -> bool {
        self.credit.rows() != 0 || self.latch.strong_count() != 0
    }
}

/// The refusal for a peer without credit or with a live operation.
pub(super) const CREDIT_REFUSAL: OutboundCommitFailure =
    OutboundCommitFailure::Refused(OutboundCommitRefusal::OutboundCredit);

impl RibManager {
    /// Fix every peer's ordinary row credit at `rows` instead of sizing it
    /// from the number of registered peers. For tests and bench builds.
    #[cfg(any(test, feature = "bench-internals"))]
    #[must_use]
    pub fn with_outbound_row_credit(mut self, rows: usize) -> Self {
        self.outbound_row_credit_override = Some(rows);
        self
    }

    /// Ensure `peer` has a credit entry.
    /// Its refusal series are exported from registration, at zero, so a
    /// scrape tells a peer never refused from one never sampled.
    pub(super) fn register_outbound_credit(&mut self, peer: PeerId) {
        self.outbound_credit.entry(peer).or_default();
        self.metrics
            .initialize_outbound_commit_refusal_series(&peer.label());
    }

    /// The per-peer row credit at the current number of registered outbound
    /// peers, read at each admission. Every registered peer counts, private
    /// family or not (a grouped peer's OTC diagnostics are charged too), so
    /// the count needs no membership tracking and the credits of the live
    /// peers sum to at most `DAEMON_ROW_CREDIT` (or `P` times the floor).
    /// Envelopes admitted while fewer peers were registered stay charged
    /// until they drop; such a peer is refused until it is back under the
    /// current credit, so that excess only drains.
    pub(super) fn outbound_row_credit(&self) -> usize {
        self.outbound_row_credit_override
            .unwrap_or_else(|| row_credit_for(self.outbound_peers.len()))
    }

    /// Which of `peer`'s families it holds in its own Adj-RIB-Out.
    pub(super) fn private_families(&self, peer: PeerId) -> PrivateFamilies {
        PrivateFamilies {
            unicast: self.grouped_member_of(peer).is_none(),
            vpn: self.vpn_grouped_member_of(peer).is_none(),
            evpn: self.evpn_grouped_member_of(peer).is_none(),
        }
    }

    /// Preflight for a private-family producer, before it stages anything:
    /// whether `peer` already holds its whole credit, so an envelope built
    /// now would be refused. False while closing, when a withdrawal may
    /// still be admitted against capacity alone.
    pub(super) fn outbound_credit_exhausted(&self, peer: PeerId) -> bool {
        !self.outbound_closing
            && self
                .outbound_credit
                .get(&peer)
                .is_some_and(|entry| entry.credit.units() >= self.outbound_row_credit())
    }

    /// Count a preflight refusal like a refused send.
    pub(super) fn refuse_outbound_for_credit(&self, peer: PeerId) {
        let _ = self.outbound_commit_failed(peer, CREDIT_REFUSAL);
    }

    /// Preflight for a per-peer private-family producer: when `peer`'s
    /// credit is exhausted, count the refusal, mark the peer dirty as a
    /// refused send would, and return true so the caller stages nothing.
    ///
    /// Not for a clean peer whose whole-table operation is live: it covers
    /// the peer's table, so the producer stages and the send is refused only
    /// for rows it actually holds, and an empty diff costs no second resync.
    /// A dirty peer owes a resync anyway, so it stages nothing.
    pub(super) fn outbound_preflight_refused(&mut self, peer: PeerId) -> bool {
        // Release's final whole-peer pass covers these keys without an extra delta.
        // Dirty and forced peers fail owing_peer_in_scope, so private-family
        // producers use this preflight instead of recording owed keys.
        if self.selection_release_resync_pending(peer) {
            return true;
        }
        // Keep one channel slot free for a dirty ORR peer's bounded resync
        // tick so steady churn in another private family cannot consume the
        // last slot and starve the pending resync. Skip `selection_partial_caught_up`
        // (the resync tick skips it while a selection hold is active) and
        // shutdown (`outbound_closing` still admits withdrawals).
        if !self.outbound_closing
            && self.peer_orr_vantage.contains_key(&peer)
            && self.dirty_peers.contains(&peer)
            && !self.selection_partial_caught_up(peer)
            && self
                .outbound_peers
                .get(&peer)
                .is_some_and(|tx| tx.capacity() < 2)
        {
            return true;
        }
        if !self.outbound_credit_exhausted(peer)
            || (self.outbound_operation_live(peer) && !self.dirty_peers.contains(&peer))
        {
            return false;
        }
        self.refuse_outbound_for_credit(peer);
        self.mark_dirty_after_family_send_failure(peer, CREDIT_REFUSAL);
        true
    }

    /// Record entry into a private-family staging producer for `peer`
    /// (test hook; a no-op outside tests).
    #[cfg(test)]
    pub(super) fn note_outbound_staging(&mut self, peer: PeerId) {
        *self.outbound_stagings.entry(peer).or_default() += 1;
    }

    #[cfg(not(test))]
    #[expect(clippy::unused_self, reason = "the staging hook records only in tests")]
    pub(super) fn note_outbound_staging(&mut self, _peer: PeerId) {}

    /// Staging-producer entries recorded for `peer`.
    #[cfg(test)]
    pub(super) fn outbound_stagings(&self, peer: PeerId) -> usize {
        self.outbound_stagings.get(&peer).copied().unwrap_or(0)
    }

    /// Admit an ordinary envelope with private rows: while the peer's live
    /// rows are below its credit, or, during shutdown, when the envelope's
    /// private rows withdraw, or announce only keys they also withdraw
    /// (`closing_admissible`). Returns the credit to charge; a peer that
    /// never registered is not tracked.
    pub(super) fn admit_ordinary_credit(
        &self,
        peer: PeerId,
        closing_admissible: impl FnOnce() -> bool,
    ) -> Result<Option<Arc<OutboundCredit>>, OutboundCommitFailure> {
        let Some(entry) = self.outbound_credit.get(&peer) else {
            return Ok(None);
        };
        if entry.credit.units() < self.outbound_row_credit()
            || (self.outbound_closing && closing_admissible())
        {
            Ok(Some(Arc::clone(&entry.credit)))
        } else {
            Err(CREDIT_REFUSAL)
        }
    }

    /// No new envelope may sample the encoder between a reload's policy
    /// and profile steps. Already admitted envelopes own immutable snapshots.
    pub(super) fn export_reload_held(&self, peer: PeerId) -> bool {
        !self.export_reload_holds.is_empty()
            && peer
                .with_endpoint(|key| key.is_some_and(|key| self.export_reload_holds.contains(key)))
    }

    /// Admit a whole-table operation of up to `envelopes` envelopes, nested
    /// markers included: refused while another operation of `peer` is live,
    /// or when the channel has no room at all. With less room than
    /// `envelopes`, it reserves what there is ([`OutboundOperation::reserve`]);
    /// a caller that must be accepted whole checks
    /// [`OutboundOperation::reserved`]. Nothing is sent.
    pub(super) fn begin_outbound_operation(
        &mut self,
        peer: PeerId,
        envelopes: usize,
    ) -> Result<OutboundOperation, OutboundCommitFailure> {
        let Some(sender) = self.outbound_peers.get(&peer) else {
            return Err(OutboundCommitFailure::WriterUnavailable);
        };
        if self.export_reload_held(peer) {
            return Err(CREDIT_REFUSAL);
        }
        let entry = self.outbound_credit.entry(peer).or_default();
        if entry.latch.strong_count() != 0 {
            return Err(CREDIT_REFUSAL);
        }
        let operation =
            OutboundOperation::reserve(sender, envelopes, &self.outbound_latch_released)
                .ok_or(OutboundCommitFailure::WriterUnavailable)?;
        entry.latch = Arc::downgrade(operation.latch());
        Ok(operation)
    }

    /// Preflight before building a complete EVPN feed outside an admitted
    /// operation: while the peer's previous whole-table operation is live a
    /// second feed would be refused, so build none and leave the peer dirty;
    /// its resync builds the feed once the operation drains.
    pub(super) fn complete_feed_deferred(&mut self, peer: PeerId) -> bool {
        if !self.outbound_operation_live(peer) {
            return false;
        }
        self.refuse_outbound_for_credit(peer);
        self.mark_outbound_dirty_inner(peer, false);
        true
    }

    /// The refusal [`Self::begin_outbound_operation`] gives a one-envelope
    /// operation of `peer` whose channel has no room, counted as the
    /// refused send is. `false`, with nothing counted, while the channel
    /// has room, is gone, or carries a live operation (a different refusal).
    pub(super) fn refuse_operation_for_full_writer(&mut self, peer: PeerId) -> bool {
        if !self.outbound_channel_full(peer) || self.outbound_operation_live(peer) {
            return false;
        }
        self.outbound_credit.entry(peer).or_default();
        let _ = self.outbound_commit_failed(peer, OutboundCommitFailure::WriterUnavailable);
        true
    }

    /// Whether a whole-table operation of `peer` is still live.
    pub(super) fn outbound_operation_live(&self, peer: PeerId) -> bool {
        self.outbound_credit
            .get(&peer)
            .is_some_and(|entry| entry.latch.strong_count() != 0)
    }

    /// Daemon shutdown began: from here on an ordinary envelope that only
    /// withdraws needs channel capacity alone, so the withdrawals staged by
    /// the shutdown drains reach the sessions before their Cease.
    pub(super) fn begin_outbound_close(&mut self) {
        self.outbound_closing = true;
        if self.completed_memberless_optional().is_some()
            && self.first_group_build.is_none()
            && !self.optional_destination_retirement_active()
        {
            self.discard_prepared_export_destination();
        }
        self.owing_close_flush();
        self.initial_member_replays.stop_resyncs();
    }

    /// The daemon is closing its sessions ([`crate::RibUpdate::CloseOutbound`]):
    /// give every session a closed channel, as if it had already ended. The
    /// routes of a session that ends now leave the RIB as always, and every
    /// lane that would tell the others finds their channel gone. Updates
    /// already queued stay with their session. A session that comes up later
    /// gets a closed channel in `handle_peer_up`, the only way in for one.
    pub(super) fn close_outbound(&mut self) {
        let closed = tokio::sync::mpsc::channel(1).0;
        for sender in self.outbound_peers.values_mut() {
            *sender = closed.clone();
        }
        for record in self.live_sessions.values_mut().flatten() {
            record.outbound_tx = closed.clone();
        }
        self.outbound_closed = Some(closed);
    }

    /// Forget idle credit of peers no longer registered (a deleted
    /// neighbor). A peer whose envelopes are still live keeps its entry, so
    /// a re-added neighbor counts them; a later deletion sweeps it.
    pub(super) fn forget_idle_outbound_credit(&mut self) {
        let registered = &self.outbound_peers;
        self.outbound_credit
            .retain(|peer, entry| registered.contains_key(peer) || entry.busy());
    }

    /// Publish raw rows, weighted credit and live whole-table operations,
    /// summed over every peer.
    // One pass over the peers per loop iteration; keep running
    // totals in the credit and latch if a profile at thousands of peers
    // shows it.
    pub(super) fn sample_outbound_credit_gauges(&self) {
        let (mut rows, mut extra, mut operations) = (0, 0, 0_usize);
        for entry in self.outbound_credit.values() {
            rows += entry.credit.rows();
            extra += entry.credit.extra();
            operations += usize::from(entry.latch.strong_count() != 0);
        }
        self.metrics.set_rib_outbound_credit(
            i64::try_from(rows).unwrap_or(i64::MAX),
            i64::try_from(rows + extra).unwrap_or(i64::MAX),
            i64::try_from(operations).unwrap_or(i64::MAX),
        );
    }

    /// Live private rows held by `peer`'s envelopes.
    #[cfg(test)]
    pub(super) fn outbound_credit_rows(&self, peer: PeerId) -> usize {
        self.outbound_credit
            .get(&peer)
            .map_or(0, |entry| entry.credit.rows())
    }

    /// `peer`'s credit, to charge it directly.
    #[cfg(test)]
    pub(super) fn outbound_credit_handle(&mut self, peer: PeerId) -> Arc<OutboundCredit> {
        Arc::clone(&self.outbound_credit.entry(peer).or_default().credit)
    }
}
