//! Peer-keyed organization of registration context staged before `PeerUp`.
//!
//! The staging maps keep the previous tuple-key call shape at every
//! insert/remove/consume site, but group entries by peer. One peer's staged
//! sessions stay inline until a second distinct session appears, then move to
//! a keyed overflow map. Every operation is one outer hash probe plus at most
//! one keyed probe: a proof read only needs "is anything staged for this
//! peer", never a representative id.

use super::PeerId;
use std::collections::HashMap;

#[cfg(test)]
thread_local! {
    /// Outer staging-table probes made by
    /// [`PendingSessionMap::contains_peer`]. Tests pair it with the returned
    /// answer, so skipping the probe cannot pass by reporting zero work.
    static CONTAINS_PROBES: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Read and reset the outer staging-table probes since the last call.
#[cfg(test)]
pub(super) fn take_contains_probes() -> usize {
    CONTAINS_PROBES.with(|count| count.replace(0))
}

/// The staged sessions of one peer: the common single session inline, a
/// keyed map only when distinct sessions overlap (collision window).
enum StagedSessions<V> {
    One { session_id: u64, value: V },
    Many(HashMap<u64, V>),
}

impl<V> StagedSessions<V> {
    #[cfg(test)]
    fn len(&self) -> usize {
        match self {
            Self::One { .. } => 1,
            Self::Many(staged) => staged.len(),
        }
    }
}

/// Session-stamped staging entries grouped by peer, preserving the previous
/// `HashMap<(PeerId, u64), V>` call shape at every insert/remove/consume site.
pub(super) struct PendingSessionMap<V> {
    by_peer: HashMap<PeerId, StagedSessions<V>>,
}

// Manual so a value type without `Default` (the exact-encoder handle) can use
// the map; `derive` would add a `V: Default` bound the storage never needs.
impl<V> Default for PendingSessionMap<V> {
    fn default() -> Self {
        Self {
            by_peer: HashMap::new(),
        }
    }
}

impl<V> PendingSessionMap<V> {
    /// Insert (or replace) one session's staged value.
    pub(super) fn insert(&mut self, key: (PeerId, u64), value: V) -> Option<V> {
        let (peer, session_id) = key;
        let Some(staged) = self.by_peer.get_mut(&peer) else {
            self.by_peer
                .insert(peer, StagedSessions::One { session_id, value });
            return None;
        };
        if let StagedSessions::Many(map) = staged {
            return map.insert(session_id, value);
        }
        let StagedSessions::One {
            session_id: existing,
            value: current,
        } = std::mem::replace(staged, StagedSessions::Many(HashMap::new()))
        else {
            unreachable!("checked above")
        };
        if existing == session_id {
            *staged = StagedSessions::One {
                session_id: existing,
                value,
            };
            return Some(current);
        }
        let mut map = HashMap::with_capacity(2);
        map.insert(existing, current);
        map.insert(session_id, value);
        *staged = StagedSessions::Many(map);
        None
    }

    /// Remove one session's staged value.
    pub(super) fn remove(&mut self, key: &(PeerId, u64)) -> Option<V> {
        let (peer, session_id) = *key;
        match self.by_peer.remove(&peer)? {
            StagedSessions::One {
                session_id: existing,
                value,
            } => {
                if existing == session_id {
                    Some(value)
                } else {
                    self.by_peer.insert(
                        peer,
                        StagedSessions::One {
                            session_id: existing,
                            value,
                        },
                    );
                    None
                }
            }
            StagedSessions::Many(mut map) => {
                let value = map.remove(&session_id);
                if !map.is_empty() {
                    self.by_peer.insert(peer, StagedSessions::Many(map));
                }
                value
            }
        }
    }

    /// One session's staged value.
    pub(super) fn get_mut(&mut self, key: &(PeerId, u64)) -> Option<&mut V> {
        let (peer, session_id) = *key;
        match self.by_peer.get_mut(&peer)? {
            StagedSessions::One {
                session_id: existing,
                value,
            } => (*existing == session_id).then_some(value),
            StagedSessions::Many(map) => map.get_mut(&session_id),
        }
    }

    /// One session's staged value.
    #[cfg(test)]
    pub(super) fn get(&self, key: &(PeerId, u64)) -> Option<&V> {
        let (peer, session_id) = *key;
        match self.by_peer.get(&peer)? {
            StagedSessions::One {
                session_id: existing,
                value,
            } => (*existing == session_id).then_some(value),
            StagedSessions::Many(map) => map.get(&session_id),
        }
    }

    /// Whether any session is staged for `peer`. Constant work in the peer's
    /// staged-session count and in every other peer's staging.
    pub(super) fn contains_peer(&self, peer: PeerId) -> bool {
        #[cfg(test)]
        CONTAINS_PROBES.with(|count| count.set(count.get() + 1));
        self.by_peer.contains_key(&peer)
    }

    /// Forget every session staged for `peer` (neighbor deletion).
    pub(super) fn remove_peer(&mut self, peer: PeerId) {
        self.by_peer.remove(&peer);
    }

    #[cfg(test)]
    pub(super) fn contains_key(&self, key: &(PeerId, u64)) -> bool {
        self.get(key).is_some()
    }

    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.by_peer.values().map(StagedSessions::len).sum()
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
        assert_eq!(staged.get(&(peer(1), 8)), Some(&"b"));
        assert!(staged.contains_key(&(peer(2), 9)));
        assert!(!staged.contains_key(&(peer(2), 7)));
        assert_eq!(staged.remove(&(peer(1), 7)), Some("a2"));
        assert_eq!(staged.get(&(peer(1), 8)), Some(&"b"));
        assert_eq!(staged.len(), 2);
        staged.remove_peer(peer(1));
        assert_eq!(staged.len(), 1);
        assert!(!staged.contains_peer(peer(1)));
        // The outer entry is dropped with its last session, not left empty.
        assert_eq!(staged.by_peer.len(), 1);
    }

    #[test]
    fn second_session_uses_keyed_overflow_and_never_scans() {
        let staged = &mut PendingSessionMap::default();
        for session_id in 1..=1024 {
            assert_eq!(staged.insert((peer(1), session_id), session_id), None);
        }
        assert_eq!(staged.len(), 1024);
        match staged.by_peer.get(&peer(1)) {
            Some(StagedSessions::Many(map)) => assert_eq!(map.len(), 1024),
            _ => panic!("a second distinct session must use the keyed overflow"),
        }
        for session_id in 1..=1024 {
            assert_eq!(
                staged.get(&(peer(1), session_id)).copied(),
                Some(session_id)
            );
        }
        for session_id in 1..=1024 {
            assert_eq!(
                staged.remove(&(peer(1), session_id)),
                Some(session_id),
                "each distinct id remains addressable in constant work"
            );
        }
        assert!(staged.is_empty());
    }

    #[test]
    fn single_session_probes_are_constant() {
        let mut staged = PendingSessionMap::default();
        for n in 0..=250 {
            staged.insert((peer(n), u64::from(n)), n);
        }
        for session_id in 1000..2024 {
            staged.insert((peer(1), session_id), 1);
        }
        let _ = take_contains_probes();
        assert!(staged.contains_peer(peer(1)));
        assert_eq!(take_contains_probes(), 1);
        let _ = take_contains_probes();
        assert!(!staged.contains_peer(peer(251)));
        assert_eq!(take_contains_probes(), 1);
    }
}
