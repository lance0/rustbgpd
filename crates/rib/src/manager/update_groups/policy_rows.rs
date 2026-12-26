//! Route-keyed group state. A paced first group keeps its ordered
//! tables after publication so adoption never has to rehash a full inventory.

use std::collections::BTreeMap;
use std::hash::Hash;

use rustbgpd_wire::Prefix;

use crate::fast_hash::{AddrMap, ShardedMap};

use super::{PeerId, PolicyLabel};

type Identity = (PeerId, u32);
type Label = Option<PolicyLabel>;

/// One denied path of a group's table.
#[derive(Clone, Debug, Default)]
pub(in crate::manager) struct Denial {
    pub(in crate::manager) label: Label,
    /// The number of the denial, from the manager's one counter. Zero stands
    /// for [`GroupRibOut::installed_denials`](super::GroupRibOut).
    pub(in crate::manager) number: u64,
}

impl Denial {
    pub(super) fn number_or(&self, installed: u64) -> u64 {
        if self.number == 0 {
            installed
        } else {
            self.number
        }
    }
}

/// Staging replaces the entire prefix. Only a second distinct denied path
/// needs a table, and replacing the prefix drops that table again.
#[derive(Clone, Debug, Default)]
pub(in crate::manager) enum GroupDenials {
    #[default]
    Empty,
    One(Identity, Denial),
    Many(AddrMap<Identity, Denial>),
}

impl GroupDenials {
    pub(in crate::manager) fn insert(&mut self, key: Identity, denial: Denial) -> Option<Denial> {
        match self {
            Self::Empty => *self = Self::One(key, denial),
            Self::One(old, prior) if *old == key => return Some(std::mem::replace(prior, denial)),
            Self::One(old, prior) => {
                let mut map = AddrMap::default();
                map.insert(*old, std::mem::take(prior));
                map.insert(key, denial);
                *self = Self::Many(map);
            }
            Self::Many(map) => return map.insert(key, denial),
        }
        None
    }

    pub(in crate::manager) fn len(&self) -> usize {
        match self {
            Self::Empty => 0,
            Self::One(..) => 1,
            Self::Many(map) => map.len(),
        }
    }

    pub(super) fn capacity(&self) -> usize {
        match self {
            Self::Empty | Self::One(..) => 0,
            Self::Many(map) => map.capacity(),
        }
    }

    pub(in crate::manager) fn get(&self, key: &Identity) -> Option<&Denial> {
        match self {
            Self::Empty => None,
            Self::One(k, denial) => (key == k).then_some(denial),
            Self::Many(map) => map.get(key),
        }
    }

    pub(in crate::manager) fn iter(&self) -> impl Iterator<Item = (&Identity, &Denial)> {
        let (one, many) = match self {
            Self::Empty => (None, None),
            Self::One(k, denial) => (Some((k, denial)), None),
            Self::Many(map) => (None, Some(map)),
        };
        one.into_iter().chain(many.into_iter().flatten())
    }

    pub(super) fn iter_mut(&mut self) -> impl Iterator<Item = (&Identity, &mut Denial)> {
        let (one, many) = match self {
            Self::Empty => (None, None),
            Self::One(k, denial) => (Some((&*k, denial)), None),
            Self::Many(map) => (None, Some(map)),
        };
        one.into_iter().chain(many.into_iter().flatten())
    }

    pub(super) fn release(self, checkpoint: &mut impl FnMut()) {
        if let Self::Many(mut map) = self {
            crate::adj_rib_out::release_hash_map(&mut map, checkpoint);
        } else {
            drop(self);
            checkpoint();
        }
    }
}

/// Both PCB retirement and selection release charge each denied path
/// against their page, including a singleton.
pub(in crate::manager) enum RetiringDenials {
    One(std::option::IntoIter<(Identity, Denial)>),
    Many(std::collections::hash_map::IntoIter<Identity, Denial>),
}

impl IntoIterator for GroupDenials {
    type Item = (Identity, Denial);
    type IntoIter = RetiringDenials;

    fn into_iter(self) -> Self::IntoIter {
        match self {
            Self::Empty => RetiringDenials::One(None.into_iter()),
            Self::One(k, v) => RetiringDenials::One(Some((k, v)).into_iter()),
            Self::Many(map) => RetiringDenials::Many(map.into_iter()),
        }
    }
}

impl Iterator for RetiringDenials {
    type Item = (Identity, Denial);

    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::One(iter) => iter.next(),
            Self::Many(iter) => iter.next(),
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::One(iter) => iter.size_hint(),
            Self::Many(iter) => iter.size_hint(),
        }
    }
}

impl ExactSizeIterator for RetiringDenials {}

/// Initial replay counts the group's current denials at enrollment, before
/// a live change can replace a denial whose prefix has not been replayed.
#[derive(Default)]
pub(super) struct DenialCounts {
    // By family (whether IPv6) and label.
    pub(super) labels: BTreeMap<(bool, Label), (u64, BTreeMap<PeerId, u64>)>,
}

impl DenialCounts {
    /// The denials that `peer` counts, without the families that a selection
    /// hold keeps back: the release evaluates and counts those. The caller adds
    /// the injected routes that the hold lets pass.
    pub(super) fn extend_counter_rows(
        &self,
        peer: PeerId,
        held: [bool; 2],
        rows: &mut Vec<(Option<String>, rustbgpd_policy::PolicyAction, u64)>,
    ) {
        for ((v6, label), (total, by_source)) in &self.labels {
            if held[usize::from(*v6)] {
                continue;
            }
            let count = total - by_source.get(&peer).copied().unwrap_or_default();
            if count != 0 {
                rows.push((
                    label.as_deref().map(str::to_owned),
                    rustbgpd_policy::PolicyAction::Deny,
                    count,
                ));
            }
        }
    }

    pub(super) fn add(&mut self, prefix: &Prefix, source: PeerId, label: Label) {
        #[cfg(test)]
        crate::manager::slice_timing::record_work("denial_totals_added", 1);
        let v6 = matches!(prefix, Prefix::V6(_));
        let (total, sources) = self.labels.entry((v6, label)).or_default();
        *total += 1;
        *sources.entry(source).or_default() += 1;
    }

    pub(super) fn remove(&mut self, prefix: &Prefix, source: PeerId, label: Label) {
        #[cfg(test)]
        crate::manager::slice_timing::record_work("denial_totals_removed", 1);
        let key = (matches!(prefix, Prefix::V6(_)), label);
        let std::collections::btree_map::Entry::Occupied(mut entry) = self.labels.entry(key) else {
            unreachable!("counted denial label");
        };
        let (total, sources) = entry.get_mut();
        *total -= 1;
        let own = sources.get_mut(&source).expect("counted denial source");
        *own -= 1;
        if *own == 0 {
            sources.remove(&source);
        }
        if *total == 0 {
            entry.remove();
        }
    }

    pub(super) fn retire_prefix(
        &mut self,
        prefix: &Prefix,
        denials: GroupDenials,
        checkpoint: &mut impl FnMut(),
    ) {
        for ((source, _), denial) in denials {
            checkpoint();
            self.remove(prefix, source, denial.label);
        }
    }
}

#[derive(Debug)]
pub(super) enum PolicyRows<K, V> {
    Sharded(ShardedMap<K, V>),
    Ordered(BTreeMap<K, V>),
}

impl<K, V> Default for PolicyRows<K, V> {
    fn default() -> Self {
        Self::Sharded(ShardedMap::default())
    }
}

impl<K: Hash + Ord, V> PolicyRows<K, V> {
    #[cfg(test)]
    pub(super) fn sharded(&self) -> &ShardedMap<K, V> {
        let Self::Sharded(map) = self else {
            panic!("fixture requires ordinary storage")
        };
        map
    }

    pub(super) fn get(&self, key: &K) -> Option<&V> {
        match self {
            Self::Sharded(map) => map.get(key),
            Self::Ordered(map) => map.get(key),
        }
    }

    pub(super) fn get_mut(&mut self, key: &K) -> Option<&mut V> {
        match self {
            Self::Sharded(map) => map.get_mut(key),
            Self::Ordered(map) => map.get_mut(key),
        }
    }

    pub(super) fn contains_key(&self, key: &K) -> bool {
        self.get(key).is_some()
    }

    pub(super) fn insert(&mut self, key: K, value: V) -> Option<V> {
        match self {
            Self::Sharded(map) => map.insert(key, value),
            Self::Ordered(map) => map.insert(key, value),
        }
    }

    pub(super) fn remove(&mut self, key: &K) -> Option<V> {
        match self {
            Self::Sharded(map) => map.remove(key),
            Self::Ordered(map) => map.remove(key),
        }
    }

    pub(super) fn is_empty(&self) -> bool {
        match self {
            Self::Sharded(map) => map.is_empty(),
            Self::Ordered(map) => map.is_empty(),
        }
    }

    pub(super) fn len(&self) -> usize {
        match self {
            Self::Sharded(map) => map.len(),
            Self::Ordered(map) => map.len(),
        }
    }

    pub(super) fn iter(&self) -> impl Iterator<Item = (&K, &V)> {
        let (sharded, ordered) = match self {
            Self::Sharded(map) => (Some(map.iter()), None),
            Self::Ordered(map) => (None, Some(map.iter())),
        };
        sharded
            .into_iter()
            .flatten()
            .chain(ordered.into_iter().flatten())
    }

    pub(super) fn keys(&self) -> impl Iterator<Item = &K> {
        self.iter().map(|(key, _)| key)
    }

    pub(super) fn values(&self) -> impl Iterator<Item = &V> {
        self.iter().map(|(_, value)| value)
    }

    pub(super) fn release(&mut self, checkpoint: &mut impl FnMut()) {
        self.release_with(checkpoint, |entry, _| drop(entry));
    }

    pub(super) fn release_with<C: FnMut()>(
        &mut self,
        checkpoint: &mut C,
        mut retire: impl FnMut((K, V), &mut C),
    ) {
        match self {
            Self::Sharded(map) => {
                crate::adj_rib_out::release_sharded_map_values(map, checkpoint, retire);
            }
            Self::Ordered(map) => {
                for row in std::mem::take(map) {
                    checkpoint();
                    retire(row, checkpoint);
                }
                checkpoint();
            }
        }
    }

    /// A denied prefix has no advertised slot to drive its retirement.
    pub(super) fn retire_ordered(
        map: &mut BTreeMap<K, V>,
        budget: &mut usize,
        mut retire: impl FnMut(V),
    ) -> bool {
        while *budget > 0
            && let Some((_, row)) = map.pop_first()
        {
            retire(row);
            #[cfg(test)]
            crate::manager::slice_timing::record_work("first_group_retired_denials", 1);
            *budget -= 1;
        }
        map.is_empty()
    }
}

// A paced group must bound growth of each reverse-index set as well as the
// outer map. Ordinary groups keep the compact sharded representation.
impl<K: Ord + Hash, L: Ord + Hash> PolicyRows<K, PolicyRows<L, ()>> {
    #[expect(
        clippy::zero_sized_map_values,
        reason = "an ordered key set shares the PolicyRows representation of the sharded index"
    )]
    pub(super) fn insert_index_key(&mut self, key: K, value: L) {
        let set = match self {
            Self::Sharded(map) => map.get_or_default(key),
            Self::Ordered(map) => map
                .entry(key)
                .or_insert_with(|| PolicyRows::Ordered(BTreeMap::new())),
        };
        set.insert(value, ());
    }
}
