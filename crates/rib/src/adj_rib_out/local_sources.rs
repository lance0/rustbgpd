//! Which admitted unicast keys come from an injected route.

use std::sync::Arc;

use super::{
    LocalExportSource, LocalSourceIter, RetirementCheckpoint, RouteRowKey, RouteRows,
    is_unicast_host, unicast_slot,
};
use crate::fast_hash::{FastMap, FastSet};

/// The record every client of one shared policy move starts with.
#[derive(Default)]
pub(crate) struct SharedLocalSources {
    rows: FastMap<RouteRowKey, LocalExportSource>,
    /// Keys and host keys, each `[IPv4, IPv6]`.
    pub(super) counts: [[usize; 2]; 2],
}

impl SharedLocalSources {
    pub(crate) fn insert(&mut self, key: RouteRowKey, source: LocalExportSource) {
        if self.rows.insert(key, source).is_none() {
            let slot = unicast_slot(&key.0);
            self.counts[0][slot] += 1;
            self.counts[1][slot] += usize::from(is_unicast_host(&key.0));
        }
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.rows.is_empty()
    }
}

/// The table's own rows over the shared ones. A shared row that this table
/// has replaced or removed is in `hidden`.
#[derive(Default)]
pub(super) struct LocalSources {
    pub(super) own: RouteRows<LocalExportSource>,
    shared: Option<Arc<SharedLocalSources>>,
    hidden: FastSet<RouteRowKey>,
}

impl LocalSources {
    pub(super) fn len(&self) -> usize {
        let shared = self.shared.as_ref().map_or(0, |shared| shared.rows.len());
        self.own.len() + shared - self.hidden.len()
    }

    pub(super) fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub(super) fn get(&self, key: &RouteRowKey) -> Option<&LocalExportSource> {
        self.own.get(key).or_else(|| self.shared_row(key))
    }

    fn shared_row(&self, key: &RouteRowKey) -> Option<&LocalExportSource> {
        let row = self.shared.as_ref()?.rows.get(key)?;
        (!self.hidden.contains(key)).then_some(row)
    }

    /// Set the row, returning whether the key was or is now absent.
    pub(super) fn set(&mut self, key: RouteRowKey, source: Option<LocalExportSource>) -> bool {
        let shared = self.shared.as_ref().and_then(|rows| rows.rows.get(&key));
        let shadowed = self.shared_row(&key).is_some();
        if source.is_some() && shared == source.as_ref() {
            // The shared row serves again, without a copy.
            let hidden = self.hidden.remove(&key);
            return !self.own.remove(&key) && hidden;
        }
        if shadowed {
            self.hidden.insert(key);
            if (self.shared.as_ref()).is_some_and(|rows| rows.rows.len() == self.hidden.len()) {
                self.shared = None;
                self.hidden = FastSet::default();
            }
        }
        match source {
            Some(source) => self.own.insert(key, source) && !shadowed,
            None => self.own.remove(&key) || shadowed,
        }
    }

    /// Replace every row by the shared ones.
    pub(super) fn share(&mut self, shared: Option<Arc<SharedLocalSources>>) {
        *self = Self {
            shared,
            ..Self::default()
        };
    }

    pub(super) fn clear(&mut self) {
        self.own.clear();
        self.shared = None;
        self.hidden.clear();
    }

    pub(super) fn retire_with(&mut self, checkpoint: &mut impl RetirementCheckpoint) {
        self.own.retire_with(checkpoint);
        self.shared = None;
        self.hidden = FastSet::default();
    }

    pub(super) fn iter(&self) -> impl ExactSizeIterator<Item = (&RouteRowKey, &LocalExportSource)> {
        Iter {
            own: match &self.own {
                RouteRows::Hashed(table) => LocalSourceIter::Hashed(table.iter()),
                RouteRows::Ordered(table) => LocalSourceIter::Ordered(table.iter()),
            },
            shared: self
                .shared
                .iter()
                .flat_map(|shared| &shared.rows)
                .filter(|(key, _)| !self.hidden.contains(key)),
            left: self.len(),
        }
    }
}

struct Iter<O, S> {
    own: O,
    shared: S,
    left: usize,
}

impl<O: Iterator, S: Iterator<Item = O::Item>> Iterator for Iter<O, S> {
    type Item = O::Item;

    fn next(&mut self) -> Option<Self::Item> {
        let next = self.own.next().or_else(|| self.shared.next())?;
        self.left -= 1;
        Some(next)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.left, Some(self.left))
    }
}

impl<O: Iterator, S: Iterator<Item = O::Item>> ExactSizeIterator for Iter<O, S> {}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::net::Ipv4Addr;

    use rustbgpd_wire::{Ipv4Prefix, Prefix};

    use super::*;

    /// Rows over a shared record read like a plain map: set, replaced,
    /// removed and shared again, with the count of each step.
    #[test]
    fn rows_over_a_shared_record_match_a_plain_map() {
        let key = |n: u8| {
            let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, n, 0), 24);
            (Prefix::V4(prefix), 0)
        };
        let source = |path_id, deferral_exempt| LocalExportSource {
            path_id,
            deferral_exempt,
        };
        let mut shared = SharedLocalSources::default();
        let mut plain = BTreeMap::new();
        for n in 0..4 {
            shared.insert(key(n), source(1, true));
            plain.insert(key(n), source(1, true));
        }
        assert_eq!(shared.counts, [[4, 0], [0, 0]]);
        let shared = Arc::new(shared);
        let mut rows = LocalSources::default();
        rows.set(key(9), Some(source(7, false)));
        rows.share(Some(Arc::clone(&shared)));
        let steps = [
            (0, Some(source(2, false))),
            (0, None),
            (0, None),
            (0, Some(source(3, true))),
            (1, None),
            (1, Some(source(4, true))),
            (1, Some(source(5, true))),
            (5, Some(source(6, false))),
            (5, None),
            (6, None),
        ];
        for (step, (n, value)) in steps.into_iter().enumerate() {
            let had = plain.contains_key(&key(n));
            match value {
                Some(value) => plain.insert(key(n), value),
                None => plain.remove(&key(n)),
            };
            let changed = rows.set(key(n), value);
            assert_eq!(changed, had != value.is_some(), "step {step}");
            for n in 0..10 {
                assert_eq!(rows.get(&key(n)), plain.get(&key(n)), "step {step}");
            }
            let listed: BTreeMap<_, _> = rows.iter().map(|(&key, &value)| (key, value)).collect();
            assert_eq!(listed, plain, "step {step}");
            assert_eq!(rows.iter().len(), plain.len(), "step {step}");
            assert_eq!(rows.is_empty(), plain.is_empty());
        }
        for n in 0..4 {
            rows.set(key(n), Some(source(1, true)));
        }
        assert_eq!((rows.own.len(), rows.hidden.len()), (0, 0), "no copies");
        assert_eq!(rows.len(), 4);
        rows.set(key(0), Some(source(2, true)));
        for n in 1..4 {
            assert!(rows.shared.is_some());
            assert!(rows.set(key(n), None));
        }
        assert!(rows.shared.is_none() && rows.hidden.is_empty(), "let go");
        assert_eq!((rows.len(), rows.get(&key(0))), (1, Some(&source(2, true))));
        rows.share(Some(shared));
        assert_eq!((rows.len(), rows.get(&key(0))), (4, Some(&source(1, true))));
        rows.clear();
        assert!(rows.is_empty() && rows.iter().next().is_none());
    }
}
