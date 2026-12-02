//! Peer-keyed organization of registration context staged before `PeerUp`.
//!
//! The staging maps keep the previous tuple-key call shape at every
//! insert/remove/consume site, but group entries by peer. A proof read is one
//! outer hash probe plus at most one representative entry for that peer; it
//! never visits another peer's staging and never walks a peer's staged
//! sessions, however many establish concurrently. The common one-session case
//! stays inline (`SmallVec<[…; 1]>`) so grouping adds no per-stage heap block.

use super::PeerId;
use smallvec::SmallVec;

#[cfg(test)]
thread_local! {
    /// Representative samples taken by
    /// [`PendingSessionMap::representative_peer_session`]. Tests pair it with
    /// the returned answer, so skipping the lookup cannot pass by reporting
    /// zero probes.
    static SAMPLES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Read and reset the representative samples taken since the last call.
#[cfg(test)]
pub(super) fn take_peer_samples() -> usize {
    SAMPLES.with(|count| count.replace(0))
}

fn note_sample() {
    #[cfg(test)]
    SAMPLES.with(|count| count.set(count.get() + 1));
}

/// Session-stamped staging entries grouped by peer, preserving the previous
/// `HashMap<(PeerId, u64), V>` call shape at every insert/remove/consume site.
pub(super) struct PendingSessionMap<V> {
    by_peer: std::collections::HashMap<PeerId, SmallVec<[(u64, V); 1]>>,
}

// Manual so a value type without `Default` (the exact-encoder handle) can use
// the map; `derive` would add a `V: Default` bound the storage never needs.
impl<V> Default for PendingSessionMap<V> {
    fn default() -> Self {
        Self {
            by_peer: std::collections::HashMap::new(),
        }
    }
}

impl<V> PendingSessionMap<V> {
    /// Insert (or replace) one session's staged value.
    pub(super) fn insert(&mut self, (peer, session_id): (PeerId, u64), value: V) -> Option<V> {
        let staged = self.by_peer.entry(peer).or_default();
        if let Some((_, current)) = staged.iter_mut().find(|(id, _)| *id == session_id) {
            return Some(std::mem::replace(current, value));
        }
        staged.push((session_id, value));
        None
    }

    /// Remove one session's staged value.
    pub(super) fn remove(&mut self, key: &(PeerId, u64)) -> Option<V> {
        let &(peer, session_id) = key;
        let (value, empty) = {
            let staged = self.by_peer.get_mut(&peer)?;
            let index = staged.iter().position(|(id, _)| *id == session_id)?;
            let (_, value) = staged.swap_remove(index);
            (value, staged.is_empty())
        };
        if empty {
            self.by_peer.remove(&peer);
        }
        Some(value)
    }

    /// One session's staged value.
    pub(super) fn get(&self, key: &(PeerId, u64)) -> Option<&V> {
        let &(peer, session_id) = key;
        self.by_peer
            .get(&peer)?
            .iter()
            .find(|(id, _)| *id == session_id)
            .map(|(_, value)| value)
    }

    /// One representative session id staged for `peer`, if any. Any staged
    /// session refuses a clean read, so the caller needs presence, not the
    /// newest id; taking the first entry keeps the probe constant even under
    /// arbitrarily many staged ids for that peer.
    pub(super) fn representative_peer_session(&self, peer: PeerId) -> Option<u64> {
        let (session_id, _) = self.by_peer.get(&peer)?.first()?;
        note_sample();
        Some(*session_id)
    }

    /// Forget every session staged for `peer` (neighbor deletion).
    pub(super) fn remove_peer(&mut self, peer: PeerId) {
        self.by_peer.remove(&peer);
    }

    #[cfg(test)]
    pub(super) fn contains_peer(&self, peer: PeerId) -> bool {
        self.by_peer.contains_key(&peer)
    }

    #[cfg(test)]
    pub(super) fn contains_key(&self, key: &(PeerId, u64)) -> bool {
        self.get(key).is_some()
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.by_peer.values().map(SmallVec::len).sum()
    }

    #[cfg(test)]
    pub(super) fn is_empty(&self) -> bool {
        self.by_peer.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_support::peer_v4;
    use std::net::Ipv4Addr;

    fn peer(n: u8) -> PeerId {
        peer_v4(Ipv4Addr::new(198, 51, 100, n))
    }

    #[test]
    fn tuple_key_operations_and_peer_removal() {
        let mut staged = PendingSessionMap::default();
        assert!(staged.is_empty());
        assert_eq!(staged.insert((peer(1), 7), "a"), None);
        assert_eq!(staged.insert((peer(1), 8), "b"), None);
        assert_eq!(staged.insert((peer(2), 9), "c"), None);
        assert_eq!(staged.len(), 3);
        assert_eq!(staged.insert((peer(1), 7), "a2"), Some("a"));
        assert_eq!(staged.get(&(peer(1), 7)), Some(&"a2"));
        assert!(staged.contains_key(&(peer(2), 9)));
        assert!(!staged.contains_key(&(peer(2), 7)));
        assert_eq!(staged.representative_peer_session(peer(1)), Some(7));
        assert_eq!(staged.remove(&(peer(1), 7)), Some("a2"));
        assert_eq!(staged.len(), 2);
        staged.remove_peer(peer(1));
        assert_eq!(staged.len(), 1);
        assert!(!staged.contains_peer(peer(1)));
        assert_eq!(staged.representative_peer_session(peer(1)), None);
        // The outer entry is dropped with its last session, not left empty.
        assert_eq!(staged.by_peer.len(), 1);
    }

    #[test]
    fn one_sample_per_peer_regardless_of_unrelated_or_same_peer_staging() {
        let mut staged = PendingSessionMap::default();
        for n in 0..=250 {
            staged.insert((peer(n), u64::from(n)), n);
        }
        for session_id in 1000..2024 {
            staged.insert((peer(1), session_id), 1);
        }
        let _ = take_peer_samples();
        assert_eq!(staged.representative_peer_session(peer(1)), Some(1));
        assert_eq!(
            take_peer_samples(),
            1,
            "a staged peer is sampled once, not once per staged session"
        );
        let _ = take_peer_samples();
        assert_eq!(staged.representative_peer_session(peer(250)), Some(250));
        assert_eq!(take_peer_samples(), 1);
        let _ = take_peer_samples();
        assert_eq!(staged.representative_peer_session(peer(251)), None);
        assert_eq!(take_peer_samples(), 0);
    }
}
