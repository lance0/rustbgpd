//! Stale expiry visits one peer per poll. Index the earliest deadline per
//! peer; changing one family never rescans another peer, even on tied timers.
use std::collections::{BTreeSet, HashMap};

use rustbgpd_wire::{Afi, Safi};
use smallvec::SmallVec;
use tokio::time::Instant;

use crate::PeerId;

pub(super) trait RetentionKey: Copy + Eq {
    fn owner(self) -> PeerId;
}

impl RetentionKey for PeerId {
    fn owner(self) -> PeerId {
        self
    }
}

impl RetentionKey for (PeerId, Afi, Safi) {
    fn owner(self) -> PeerId {
        self.0
    }
}

type Deadlines<K> = SmallVec<[(K, Instant); 1]>;

pub(super) struct RetentionDeadlines<K> {
    entries: HashMap<PeerId, Deadlines<K>>,
    earliest: BTreeSet<(Instant, PeerId)>,
}

impl<K> Default for RetentionDeadlines<K> {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            earliest: BTreeSet::new(),
        }
    }
}

impl<K: RetentionKey> RetentionDeadlines<K> {
    pub(super) fn first(&self) -> Option<(Instant, PeerId)> {
        self.earliest.first().copied()
    }

    pub(super) fn owners(&self) -> impl Iterator<Item = &PeerId> {
        self.entries.keys()
    }

    pub(super) fn for_peer(&self, peer: PeerId) -> &[(K, Instant)] {
        self.entries.get(&peer).map_or(&[], SmallVec::as_slice)
    }

    pub(super) fn get(&self, key: &K) -> Option<&Instant> {
        self.for_peer(key.owner())
            .iter()
            .find(|(k, _)| k == key)
            .map(|(_, d)| d)
    }

    pub(super) fn contains_key(&self, key: &K) -> bool {
        self.get(key).is_some()
    }

    fn update(&mut self, key: K, next: Option<Instant>) {
        let peer = key.owner();
        let rows = if next.is_some() {
            self.entries.entry(peer).or_default()
        } else if let Some(rows) = self.entries.get_mut(&peer) {
            rows
        } else {
            return;
        };
        let first = |rows: &Deadlines<K>| rows.iter().map(|(_, d)| *d).min();
        let old = first(rows);
        match (rows.iter().position(|(k, _)| *k == key), next) {
            (Some(i), Some(d)) => rows[i].1 = d,
            (None, Some(d)) => rows.push((key, d)),
            (Some(i), None) => {
                rows.swap_remove(i);
            }
            (None, None) => return,
        }
        let new = first(rows);
        if old != new {
            if let Some(d) = old {
                self.earliest.remove(&(d, peer));
            }
            if let Some(d) = new {
                self.earliest.insert((d, peer));
            }
        }
        if rows.is_empty() {
            self.entries.remove(&peer);
        }
    }

    pub(super) fn insert(&mut self, key: K, deadline: Instant) {
        self.update(key, Some(deadline));
    }

    pub(super) fn remove(&mut self, key: &K) {
        self.update(*key, None);
    }

    pub(super) fn remove_peer(&mut self, peer: PeerId) -> bool {
        let Some(rows) = self.entries.remove(&peer) else {
            return false;
        };
        let first = rows
            .iter()
            .map(|(_, d)| *d)
            .min()
            .expect("nonempty peer deadlines");
        self.earliest.remove(&(first, peer));
        true
    }
}

#[cfg(test)]
impl<K: RetentionKey> std::ops::Index<&K> for RetentionDeadlines<K> {
    type Output = Instant;
    fn index(&self, key: &K) -> &Self::Output {
        self.get(key).expect("no such deadline")
    }
}
