//! One displaced, still-live writer may own the charged proof for a held move.
//! Store only its owed family bits on the session. Never park a route table.
use crate::PeerId;
use crate::manager::{RibManager, distribution::HeldPolicyPage};
use crate::update::OutboundRouteUpdate;
use rustbgpd_wire::{Afi, Safi};
use tokio::sync::mpsc::Sender;

// Use adjacent IPv4/IPv6 bits for each duty. Selection and pending refresh
// use the same delivery lane again after the surviving writer is installed.
const MARKER: u8 = 1;
const REFRESH: u8 = 4;
const SUPPRESS_REFRESH_MARKER: u8 = 16;

impl RibManager {
    pub(super) fn retire_parked_policy_writer(&mut self, peer: PeerId, id: u64) {
        if self.pending_group_admitted.parked_policy_proof(peer, id) {
            let readiness = self.replacement_readiness.clone();
            self.pending_group_admitted
                .drop_parked_policy_proof(peer, id, &mut |force| {
                    crate::manager::replacement_readiness_checkpoint(&readiness, force);
                });
            self.refresh_group_recovery_gauges();
        }
    }

    pub(super) fn retire_displaced_policy_writer(&mut self, peer: PeerId) {
        if let Some(id) = self
            .live_sessions
            .get(&peer)
            .and_then(|sessions| {
                sessions
                    .iter()
                    .find(|s| s.suspended_policy_duties.is_some())
            })
            .map(|s| s.session_id)
        {
            self.retire_parked_policy_writer(peer, id);
        }
    }

    // PeerUp removes a named predecessor and any reused id before enforcing
    // the two-live-session bound. Retire exactly the parked record it removes.
    pub(super) fn retire_replaced_policy_slot(
        &mut self,
        peer: PeerId,
        new_id: u64,
        named: Option<u64>,
    ) {
        let Some(sessions) = self.live_sessions.get(&peer) else {
            return;
        };
        let removed = |id: u64| id == new_id || Some(id) == named;
        let oldest_evicted = sessions.len() == crate::manager::MAX_LIVE_SESSIONS_PER_PEER
            && !sessions.iter().any(|s| removed(s.session_id));
        let retiring = sessions
            .iter()
            .enumerate()
            .find(|(i, s)| {
                s.suspended_policy_duties.is_some()
                    && (removed(s.session_id) || (oldest_evicted && *i == 0))
            })
            .map(|(_, s)| s.session_id);
        if let Some(id) = retiring {
            self.retire_parked_policy_writer(peer, id);
        }
    }

    pub(super) fn park_displaced_policy_writer(
        &mut self,
        peer: PeerId,
        new_id: u64,
        named: Option<u64>,
        new_tx: &Sender<OutboundRouteUpdate>,
    ) {
        let Some(previous) = self.live_sessions.get(&peer).and_then(|s| s.last()) else {
            return;
        };
        let id = previous.session_id;
        if id == new_id
            || named == Some(id)
            || previous.outbound_tx.is_closed()
            || previous.outbound_tx.same_channel(new_tx)
            || !previous.held_policy_page.iter().any(Option::is_some)
            || self.outbound_session_ids.get(&peer) != Some(&id)
            || !self
                .outbound_peers
                .get(&peer)
                .is_some_and(|tx| tx.same_channel(&previous.outbound_tx))
        {
            return;
        }
        if !self.pending_group_admitted.park_policy_proof(peer, id) {
            return;
        }
        let mut duties = 0u8;
        for (i, afi) in [Afi::Ipv4, Afi::Ipv6].into_iter().enumerate() {
            let f = (afi, Safi::Unicast);
            if self.eor.owes(peer, f) {
                duties |= MARKER << i;
            }
            if self.take_selection_refresh(peer, f)
                || self
                    .pending_refresh
                    .get(&peer)
                    .is_some_and(|set| set.contains(&f))
            {
                duties |= REFRESH << i;
            }
            if self.pending_refresh_suppress_eor.contains(&(peer, f)) {
                duties |= SUPPRESS_REFRESH_MARKER << i;
            }
        }
        self.newest_live_session_mut(peer, id)
            .expect("the displaced session")
            .suspended_policy_duties = Some(duties);
    }

    /// Called after current membership is installed but before an empty
    /// initial proof, its limits or any marker could be committed.
    pub(super) fn resume_parked_policy_writer(&mut self, peer: PeerId, id: u64) -> bool {
        let Some(record) = self.live_sessions.get(&peer).and_then(|s| s.last()) else {
            return false;
        };
        let Some(duties) = record.suspended_policy_duties else {
            return false;
        };
        if record.session_id != id
            || record.outbound_tx.is_closed()
            || !self
                .outbound_peers
                .get(&peer)
                .is_some_and(|tx| tx.same_channel(&record.outbound_tx))
        {
            return false;
        }
        let held = record
            .held_policy_page
            .map(|page| page.is_some_and(HeldPolicyPage::holds_policy));
        let resumed = self.pending_group_admitted.resume_policy_proof(peer, id);
        assert!(
            resumed,
            "the returning writer retained its own complete proof"
        );
        let record = self
            .newest_live_session_mut(peer, id)
            .expect("the returning writer");
        record.suspended_policy_duties = None;
        // This is the same connection, not a fresh empty group registration.
        // Held families restart at the beginning of OLD; other initial rows
        // use the existing open current-page lane and do not freeze live writes.
        for (i, afi) in [Afi::Ipv4, Afi::Ipv6].into_iter().enumerate() {
            let family = (afi, Safi::Unicast);
            if !self.peer_sendable_families[&peer].contains(&family) {
                continue;
            }
            let frozen = held[i] || self.initial_selection_deferred(family);
            let page = if frozen {
                HeldPolicyPage::Old(None)
            } else {
                HeldPolicyPage::CurrentUnheld(None)
            };
            self.newest_live_session_mut(peer, id)
                .expect("returning writer")
                .held_policy_page[i] = Some(page);
            self.queue_held_policy_release(peer, i);
            if held[i] {
                self.pend_held_policy(peer, i);
            }
            // Do not manufacture a new marker for the held operation; only
            // the unaffected family's ordinary registration offers a new one.
            if !held[i] || duties & (MARKER << i) != 0 {
                self.owe_eor(peer, family);
            }
            if duties & (REFRESH << i) != 0 {
                self.selection_deferred_refresh
                    .entry(family)
                    .or_default()
                    .insert(peer);
            }
            if duties & (SUPPRESS_REFRESH_MARKER << i) != 0 {
                self.pending_refresh_suppress_eor.insert((peer, family));
            }
        }
        true
    }
}
