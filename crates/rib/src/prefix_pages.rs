//! Bounded unicast prefix pages.
//!
//! A page holds at most 64 prefixes of the same family and length. Its
//! bitmap maps a prefix to a compact value offset in constant time. B-tree
//! node splits in the page directory do not copy a table of resident routes.
use std::collections::{BTreeMap, btree_map};
use std::hash::BuildHasher;
use std::ops::Bound;

use rustbgpd_wire::Prefix;

use crate::fast_hash::{FastState, SHARDS, Shard, ShardIter, shard_of};

const SLOT_MASK: u32 = 63;
#[cfg(test)]
pub(crate) const PAGE_SIZE: usize = SLOT_MASK as usize + 1;

// Clear exactly the six least-significant network bits, leaving all other
// address bits (including any noncanonical host bits) in the directory key.
fn address(prefix: Prefix) -> (Prefix, u32) {
    match prefix {
        Prefix::V4(mut p) => {
            let shift = 32u32.saturating_sub(u32::from(p.len));
            let ip = u32::from(p.addr);
            p.addr = (ip & !SLOT_MASK.checked_shl(shift).unwrap_or(0)).into();
            (
                Prefix::V4(p),
                ip.checked_shr(shift).unwrap_or(0) & SLOT_MASK,
            )
        }
        Prefix::V6(mut p) => {
            let shift = 128u32.saturating_sub(u32::from(p.len));
            let ip = u128::from(p.addr);
            p.addr = (ip & !u128::from(SLOT_MASK).checked_shl(shift).unwrap_or(0)).into();
            (
                Prefix::V6(p),
                u32::try_from(ip.checked_shr(shift).unwrap_or(0) & u128::from(SLOT_MASK)).unwrap(),
            )
        }
    }
}

#[cfg(test)]
pub(crate) fn page_key(prefix: Prefix) -> Prefix {
    address(prefix).0
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum Region {
    Reserved,
    Page(Prefix),
}

pub(crate) struct Packed<V> {
    occupied: u64,
    position: [u8; 64],
    rows: Vec<(Prefix, V)>,
}

pub(crate) enum Leaf<V> {
    One((Prefix, V)),
    Packed(Box<Packed<V>>),
    // A caller-supplied capacity purchases one hash table before ingest.
    // Distinct keys exceeding its capacity spill to bounded pages and
    // existing reserved rows always remain in place through growth.
    Reserved(Shard<Prefix, V>),
}

impl<V> Leaf<V> {
    pub(crate) fn shard_start(&self, shard: usize) -> usize {
        match self {
            Self::Reserved(t) => t
                .num_buckets()
                .div_ceil(SHARDS)
                .saturating_mul(shard)
                .min(t.num_buckets()),
            _ => 0,
        }
    }
    pub(crate) fn shard_end(&self, shard: usize) -> usize {
        match self {
            Self::Reserved(t) => t
                .num_buckets()
                .div_ceil(SHARDS)
                .saturating_mul(shard + 1)
                .min(t.num_buckets()),
            _ => 64,
        }
    }
    pub(crate) fn has_remaining(&self, next: usize) -> bool {
        match self {
            Self::Reserved(t) => next < t.num_buckets(),
            Self::One(row) => next <= address(row.0).1 as usize,
            Self::Packed(page) => page
                .occupied
                .checked_shr(u32::try_from(next).unwrap())
                .is_some_and(|remaining| remaining != 0),
        }
    }

    // Return the next physical visit and the position just beyond it. For a
    // packed page, one mask lookup skips all unset bits without visiting them.
    pub(crate) fn visit(&self, pos: usize) -> Option<(usize, Option<&(Prefix, V)>)> {
        match self {
            Self::Reserved(t) => (pos < t.num_buckets()).then(|| (pos + 1, t.get_bucket(pos))),
            Self::One(row) => {
                let slot = address(row.0).1 as usize;
                (pos <= slot).then_some((slot + 1, Some(row)))
            }
            Self::Packed(page) => {
                let remaining = page.occupied
                    & u64::MAX
                        .checked_shl(u32::try_from(pos).unwrap())
                        .unwrap_or(0);
                if remaining == 0 {
                    return None;
                }
                let slot = remaining.trailing_zeros();
                let index = usize::from(page.position[slot as usize]);
                Some((slot as usize + 1, Some(&page.rows[index])))
            }
        }
    }

    fn iter(&self) -> LeafIter<'_, V> {
        match self {
            Self::Reserved(table) => LeafIter::Reserved(table.iter()),
            Self::One(row) => LeafIter::Rows(std::slice::from_ref(row).iter()),
            Self::Packed(page) => LeafIter::Rows(page.rows.iter()),
        }
    }
}

enum LeafIter<'a, V> {
    Reserved(hashbrown::hash_table::Iter<'a, (Prefix, V)>),
    Rows(std::slice::Iter<'a, (Prefix, V)>),
}

impl<'a, V> Iterator for LeafIter<'a, V> {
    type Item = &'a (Prefix, V);
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            Self::Reserved(rows) => rows.next(),
            Self::Rows(rows) => rows.next(),
        }
    }
    fn nth(&mut self, n: usize) -> Option<Self::Item> {
        match self {
            Self::Reserved(rows) => rows.nth(n),
            Self::Rows(rows) => rows.nth(n),
        }
    }
    fn size_hint(&self) -> (usize, Option<usize>) {
        match self {
            Self::Reserved(rows) => rows.size_hint(),
            Self::Rows(rows) => rows.size_hint(),
        }
    }
}
impl<V> ExactSizeIterator for LeafIter<'_, V> {}

type Directory<V> = [BTreeMap<Prefix, Leaf<V>>; SHARDS];

pub(crate) struct PrefixPages<V> {
    hasher: FastState,
    pages: Option<Box<Directory<V>>>,
    reserved: Option<Box<Leaf<V>>>,
    len: usize,
}

impl<V> std::ops::Index<&Prefix> for PrefixPages<V> {
    type Output = V;
    fn index(&self, key: &Prefix) -> &Self::Output {
        self.get(key).expect("prefix present")
    }
}

impl<V> Default for PrefixPages<V> {
    fn default() -> Self {
        Self {
            hasher: FastState::default(),
            pages: None,
            reserved: None,
            len: 0,
        }
    }
}

impl<V> PrefixPages<V> {
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        Self {
            reserved: (capacity != 0)
                .then(|| Box::new(Leaf::Reserved(Shard::with_capacity(capacity)))),
            ..Self::default()
        }
    }

    pub(crate) fn get(&self, key: &Prefix) -> Option<&V> {
        if let Some(Leaf::Reserved(table)) = self.reserved.as_deref()
            && let Some((_, value)) = table.find(self.hasher.hash_one(key), |(k, _)| k == key)
        {
            return Some(value);
        }
        let (directory, slot) = address(*key);
        let bit = 1u64 << slot;
        let shard = shard_of::<SHARDS>(self.hasher.hash_one(directory));
        match self.pages.as_deref()?[shard].get(&directory)? {
            Leaf::One((k, v)) => (k == key).then_some(v),
            Leaf::Packed(page) => (page.occupied & bit != 0)
                .then(|| &page.rows[usize::from(page.position[slot as usize])].1),
            Leaf::Reserved(_) => unreachable!("only the explicit reservation is hash-backed"),
        }
    }

    pub(crate) fn insert(&mut self, key: Prefix, value: V) -> Option<V> {
        if let Some(Leaf::Reserved(table)) = self.reserved.as_deref_mut() {
            let hash = self.hasher.hash_one(key);
            if let Some((_, old)) = table.find_mut(hash, |(k, _)| *k == key) {
                return Some(std::mem::replace(old, value));
            }
            if self.len == table.len() && table.len() < table.capacity() {
                table.insert_unique(hash, (key, value), |(k, _)| {
                    #[cfg(test)]
                    crate::test_support::RESERVED_PREFIX_REHASHES
                        .with(|count| count.update(|n| n + 1));
                    self.hasher.hash_one(k)
                });
                self.len += 1;
                return None;
            }
        }
        let (directory, slot) = address(key);
        let bit = 1u64 << slot;
        let shard = shard_of::<SHARDS>(self.hasher.hash_one(directory));
        let pages = self
            .pages
            .get_or_insert_with(|| Box::new(std::array::from_fn(|_| BTreeMap::new())));
        let leaf = match pages[shard].entry(directory) {
            btree_map::Entry::Vacant(entry) => {
                entry.insert(Leaf::One((key, value)));
                self.len += 1;
                return None;
            }
            btree_map::Entry::Occupied(entry) => entry.into_mut(),
        };
        match leaf {
            Leaf::One((stored, old)) if *stored == key => {
                return Some(std::mem::replace(old, value));
            }
            Leaf::One(_) => {
                let packed = Box::new(Packed {
                    occupied: bit,
                    position: [0; 64],
                    rows: Vec::with_capacity(2),
                });
                let Leaf::One(row) = std::mem::replace(leaf, Leaf::Packed(packed)) else {
                    unreachable!()
                };
                let Leaf::Packed(page) = leaf else {
                    unreachable!()
                };
                page.occupied |= 1u64 << address(row.0).1;
                page.position[slot as usize] = 1;
                page.rows.extend([row, (key, value)]);
                #[cfg(test)]
                crate::test_support::PREFIX_ROWS_MOVED.with(|count| count.update(|n| n + 1));
            }
            Leaf::Packed(page) => {
                if page.occupied & bit != 0 {
                    let i = usize::from(page.position[slot as usize]);
                    return Some(std::mem::replace(&mut page.rows[i].1, value));
                }
                #[cfg(test)]
                let (old_addr, old_len) = (page.rows.as_ptr(), page.rows.len());
                page.position[slot as usize] =
                    u8::try_from(page.rows.len()).expect("bounded prefix page");
                page.rows.push((key, value));
                page.occupied |= bit;
                #[cfg(test)]
                crate::test_support::PREFIX_ROWS_MOVED.with(|count| {
                    count.update(|n| n + usize::from(old_addr != page.rows.as_ptr()) * old_len);
                });
            }
            Leaf::Reserved(_) => unreachable!("only the explicit reservation is hash-backed"),
        }
        self.len += 1;
        None
    }

    pub(crate) fn remove(&mut self, key: &Prefix) -> Option<V> {
        if let Some(Leaf::Reserved(table)) = self.reserved.as_deref_mut()
            && let Ok(entry) = table.find_entry(self.hasher.hash_one(key), |(k, _)| k == key)
        {
            self.len -= 1;
            return Some(entry.remove().0.1);
        }
        let (directory, slot) = address(*key);
        let bit = 1u64 << slot;
        let shard = shard_of::<SHARDS>(self.hasher.hash_one(directory));
        let btree_map::Entry::Occupied(mut entry) =
            self.pages.as_deref_mut()?[shard].entry(directory)
        else {
            return None;
        };
        let value = match entry.get_mut() {
            Leaf::One((k, _)) if k != key => return None,
            Leaf::One(_) => {
                let Leaf::One((_, v)) = entry.remove() else {
                    unreachable!()
                };
                v
            }
            Leaf::Packed(page) => {
                if page.occupied & bit == 0 {
                    return None;
                }
                let idx = usize::from(page.position[slot as usize]);
                let (_, v) = page.rows.swap_remove(idx);
                page.occupied &= !bit;
                if let Some((moved, _)) = page.rows.get(idx) {
                    page.position[address(*moved).1 as usize] =
                        u8::try_from(idx).expect("bounded prefix page");
                    #[cfg(test)]
                    crate::test_support::PREFIX_ROWS_MOVED.with(|count| count.update(|n| n + 1));
                }
                if page.rows.len() == 1 {
                    let remaining = page.rows.pop().expect("one remaining prefix");
                    *entry.get_mut() = Leaf::One(remaining);
                    #[cfg(test)]
                    crate::test_support::PREFIX_ROWS_MOVED.with(|count| count.update(|n| n + 1));
                }
                v
            }
            Leaf::Reserved(_) => unreachable!("only the explicit reservation is hash-backed"),
        };
        self.len -= 1;
        Some(value)
    }

    pub(crate) fn next_page(
        &self,
        shard: usize,
        bound: Bound<Region>,
    ) -> Option<(Region, &Leaf<V>)> {
        let start = match bound {
            Bound::Unbounded | Bound::Included(Region::Reserved) => {
                if let Some(page) = self.reserved.as_deref()
                    && page.shard_start(shard) < page.shard_end(shard)
                {
                    return Some((Region::Reserved, page));
                }
                Bound::Unbounded
            }
            Bound::Excluded(Region::Reserved) => Bound::Unbounded,
            Bound::Included(Region::Page(key)) => Bound::Included(key),
            Bound::Excluded(Region::Page(key)) => Bound::Excluded(key),
        };
        self.pages.as_deref()?[shard]
            .range((start, Bound::Unbounded))
            .next()
            .map(|(key, leaf)| (Region::Page(*key), leaf))
    }

    pub(crate) fn last_page(&self, shard: usize) -> Option<Region> {
        self.pages
            .as_deref()
            .and_then(|pages| pages[shard].last_key_value())
            .map(|(key, _)| Region::Page(*key))
            .or_else(|| {
                self.reserved
                    .as_deref()
                    .filter(|p| p.shard_start(shard) < p.shard_end(shard))
                    .map(|_| Region::Reserved)
            })
    }

    fn leaves(&self) -> impl Iterator<Item = &Leaf<V>> {
        self.reserved.as_deref().into_iter().chain(
            self.pages
                .as_deref()
                .into_iter()
                .flatten()
                .flat_map(BTreeMap::values),
        )
    }

    pub(crate) fn len(&self) -> usize {
        self.len
    }
    pub(crate) fn is_empty(&self) -> bool {
        self.len == 0
    }
    pub(crate) fn contains_key(&self, key: &Prefix) -> bool {
        self.get(key).is_some()
    }
    #[cfg(any(test, feature = "bench-internals"))]
    pub(crate) fn capacity(&self) -> usize {
        self.leaves()
            .map(|leaf| match leaf {
                Leaf::One(_) => 1,
                Leaf::Packed(page) => page.rows.capacity(),
                Leaf::Reserved(t) => t.capacity(),
            })
            .sum()
    }
    #[cfg(test)]
    pub(crate) fn buckets(&self) -> usize {
        self.leaves()
            .map(|l| match l {
                Leaf::One(_) => 1,
                Leaf::Packed(page) => page.rows.len(),
                Leaf::Reserved(t) => t.num_buckets(),
            })
            .sum()
    }
    pub(crate) fn keys(&self) -> impl ExactSizeIterator<Item = &Prefix> {
        self.entries().map(|(k, _)| k)
    }
    pub(crate) fn entries(&self) -> impl ExactSizeIterator<Item = &(Prefix, V)> {
        ShardIter::new(self.len, self.leaves().map(Leaf::iter))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix};

    #[test]
    fn page_coordinates_reconstruct_all_lengths_and_noncanonical_addresses() {
        for bits in 0..=128u8 {
            let values = [0, 1, 63, 64, u128::MAX - 1, u128::MAX];
            for ip in values {
                let mut keys = vec![Prefix::V6(Ipv6Prefix {
                    addr: ip.into(),
                    len: bits,
                })];
                if bits <= 32 {
                    keys.push(Prefix::V4(Ipv4Prefix {
                        addr: u32::try_from(ip & u128::from(u32::MAX)).unwrap().into(),
                        len: bits,
                    }));
                }
                for key in keys {
                    let (page, slot) = address(key);
                    let original = match page {
                        Prefix::V4(mut p) => {
                            p.addr = (u32::from(p.addr)
                                | slot.checked_shl(32 - u32::from(p.len)).unwrap_or(0))
                            .into();
                            Prefix::V4(p)
                        }
                        Prefix::V6(mut p) => {
                            p.addr = (u128::from(p.addr)
                                | u128::from(slot)
                                    .checked_shl(128 - u32::from(p.len))
                                    .unwrap_or(0))
                            .into();
                            Prefix::V6(p)
                        }
                    };
                    assert_eq!(key, original);
                }
            }
        }
    }

    #[test]
    fn sparse_ipv6_allocates_payload_arrays_only_for_non_singleton_pages() {
        const COUNT: usize = 4096;
        let mut pages = PrefixPages::default();
        let key = |index: usize, slot: u128| {
            Prefix::V6(Ipv6Prefix::new(
                (u128::try_from(index)
                    .unwrap()
                    .wrapping_mul(0x9e37_79b9_7f4a_7c15)
                    << 40
                    | slot)
                    .into(),
                128,
            ))
        };
        for i in 0..COUNT {
            pages.insert(key(i, 0), i);
        }
        assert_eq!(
            pages
                .leaves()
                .filter(|leaf| matches!(leaf, Leaf::One(_)))
                .count(),
            COUNT
        );
        for i in 0..8 {
            pages.insert(key(i, 1), i);
        }
        assert_eq!(pages.leaves().count(), COUNT);
        assert_eq!(
            pages
                .leaves()
                .filter(|leaf| matches!(leaf, Leaf::Packed(_)))
                .count(),
            8
        );
        assert_eq!(pages.capacity(), COUNT + 8);
        eprintln!(
            "sparse layout bytes: directory key {} singleton-or-packed leaf<u32> {} leaf<(Route,SystemTime)> {} packed header {}. Singleton pages {} packed pages 8",
            size_of::<Prefix>(),
            size_of::<Leaf<u32>>(),
            size_of::<Leaf<(crate::route::Route, std::time::SystemTime)>>(),
            size_of::<Packed<u32>>(),
            COUNT - 8
        );
    }

    #[test]
    fn removing_the_penultimate_prefix_releases_the_packed_page() {
        let mut pages = PrefixPages::default();
        let key = |slot| Prefix::V6(Ipv6Prefix::new(std::net::Ipv6Addr::from(slot), 128));
        let (first, second, third) = (key(1_u128), key(2), key(3));
        pages.insert(first, 11);
        pages.insert(second, 22);
        pages.insert(third, 33);
        assert_eq!(pages.remove(&first), Some(11));
        assert!(matches!(pages.leaves().next(), Some(Leaf::Packed(_))));
        assert_eq!(pages.remove(&second), Some(22));
        assert!(matches!(pages.leaves().next(), Some(Leaf::One((prefix, 33))) if *prefix == third));
        assert_eq!(pages.capacity(), 1);
        assert_eq!(pages.get(&third), Some(&33));
        assert_eq!(pages.remove(&third), Some(33));
        assert!(pages.leaves().next().is_none());
    }

    #[test]
    fn reserved_rows_remain_in_place_through_spill_update_and_delete() {
        let mut table = PrefixPages::with_capacity(16);
        let capacity = table.capacity();
        let before = crate::test_support::RESERVED_PREFIX_REHASHES.get();
        let key = |i: usize| Prefix::V6(Ipv6Prefix::new((i as u128 * 129).into(), 128));
        for i in 0..capacity {
            assert!(table.insert(key(i), i).is_none());
        }
        let addr = std::ptr::from_ref(table.get(&key(0)).unwrap());
        for i in capacity..capacity + 256 {
            table.insert(key(i), i);
        }
        assert_eq!(table.insert(key(0), usize::MAX), Some(0));
        assert_eq!(addr, std::ptr::from_ref(table.get(&key(0)).unwrap()));
        assert_eq!(table.remove(&key(1)), Some(1));
        assert_eq!(table.insert(key(capacity + 1), 22), Some(capacity + 1));
        assert_eq!(table.len(), capacity + 255);
        {
            let mut keys = table.keys();
            assert_eq!(keys.len(), table.len());
            assert!(keys.nth(capacity).is_some());
            assert_eq!(keys.len(), table.len() - capacity - 1);
        }
        for i in 0..capacity + 256 {
            table.remove(&key(i));
        }
        assert!(table.is_empty());
        assert_eq!(crate::test_support::RESERVED_PREFIX_REHASHES.get(), before);
    }
}
