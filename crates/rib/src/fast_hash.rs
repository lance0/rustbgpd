//! The hasher behind the RIB's route-bearing maps, named in one place so a
//! hasher change is a one-line edit. The `HashDoS` rationale for the choice
//! is the block at the top of `adj_rib_in`.

pub(crate) mod evpn;

/// `BuildHasher` for the route-bearing maps. Construct it with
/// `FastState::default()`, never a unit literal, so a seeded hasher can
/// replace it here without touching call sites.
pub(crate) type FastState = rustc_hash::FxBuildHasher;
pub(crate) type FastMap<K, V> = std::collections::HashMap<K, V, FastState>;
pub(crate) type FastSet<T> = std::collections::HashSet<T, FastState>;

/// Entries a [`ShardedMap`] holds in one table before it splits.
pub(crate) const SHARD_SPLIT_AT: usize = 1 << 14;
/// Tables in a split [`ShardedMap`]. At a million VPN routes 16 shards keep
/// each grown shard large enough that the allocator returns the replaced
/// table at once; 64 shards held about 330 MB of replaced tables at the peak
/// of a 1.23M-key load.
pub(crate) const SHARDS: usize = 16;

/// The one hash a [`ShardedMap`] computes per operation. It picks the shard
/// and probes, inserts into and regrows the shard's table, so the two can
/// never disagree.
#[inline]
fn hash_of<Q: std::hash::Hash + ?Sized>(key: &Q) -> u64 {
    use std::hash::BuildHasher;
    FastState::default().hash_one(key)
}

/// Hash an existing entry when its table grows or partitions.
#[inline]
fn rehash_entry<K: std::hash::Hash, V>(entry: &(K, V)) -> u64 {
    #[cfg(test)]
    crate::test_support::REHASHED_KEYS.with(|count| count.set(count.get() + 1));
    hash_of(&entry.0)
}

/// The shard for `hash` once a map of `N` shards is split: a multiplicative
/// mix, then the top log2(`N`) bits. The raw top bits are hashbrown's tag
/// and the raw low bits its bucket index, so neither is used directly.
#[inline]
fn shard_of<const N: usize>(hash: u64) -> usize {
    const {
        assert!(
            N.is_power_of_two() && N > 1,
            "shard count is a power of two"
        );
    };
    usize::try_from(hash.wrapping_mul(0x9e37_79b9_7f4a_7c15) >> (64 - N.trailing_zeros()))
        .expect("shard index fits usize")
}

/// The shard a key occupies once a [`ShardedMap`] is split.
#[cfg(test)]
pub(crate) fn shard_index<Q: std::hash::Hash + ?Sized>(key: &Q) -> usize {
    shard_of::<SHARDS>(hash_of(key))
}

/// Grow `table` through `insert` past one table's split limit and assert that
/// no single insert grew `capacity` by more than [`SHARD_SPLIT_AT`] slots.
/// A plain map that doubles at that size rehashes every entry inside one
/// insert, which at full-table scale stalls the RIB actor for a whole UPDATE.
#[cfg(test)]
pub(crate) fn assert_growth_bounded<T>(
    name: &str,
    table: &mut T,
    insert: impl FnMut(&mut T, u32),
    capacity: impl Fn(&T) -> usize,
) {
    assert_growth_bounded_by(
        name,
        table,
        insert,
        capacity,
        SHARD_SPLIT_AT * 2,
        SHARD_SPLIT_AT,
    );
}

/// [`assert_growth_bounded`] for `count` inserts and a per-insert growth
/// `bound`.
#[cfg(test)]
pub(crate) fn assert_growth_bounded_by<T>(
    name: &str,
    table: &mut T,
    mut insert: impl FnMut(&mut T, u32),
    capacity: impl Fn(&T) -> usize,
    count: usize,
    bound: usize,
) {
    let count = u32::try_from(count).expect("test size fits u32");
    let mut before = capacity(table);
    for i in 0..count {
        insert(table, i);
        let after = capacity(table);
        assert!(
            after.saturating_sub(before) <= bound,
            "{name}: insert {i} grew capacity {before} -> {after}, rehashing the whole table"
        );
        before = after;
    }
}

/// One shard: a hashbrown table of entries probed with [`hash_of`].
pub(crate) type Shard<K, V> = hashbrown::HashTable<(K, V)>;

/// A hash map that splits into fixed hash shards once it is large.
///
/// A plain map doubles by rehashing every entry inside one insert: about
/// 180 ms for a 1M-entry VPN route map, and several such maps can grow in
/// one UPDATE. A split map grows one shard at a time, so an insert rehashes
/// at most about 1/16 of the entries and the total rehash work is unchanged.
/// Each operation hashes its key once; the small, unsplit table is stored
/// inline, so it costs one branch and no indirection over a plain map, and
/// the table pointer's niche keeps the map the size of one table.
/// Iteration order is unspecified, as for any hash map.
///
/// `SPLIT` entries fill the single table before it splits into `N` shards,
/// each sized for `PRESIZE` times its share of the entries.
#[derive(Debug)]
pub(crate) enum ShardedMap<
    K,
    V,
    const SPLIT: usize = SHARD_SPLIT_AT,
    const N: usize = SHARDS,
    const PRESIZE: usize = 1,
> {
    One(Shard<K, V>),
    Split(Box<[Shard<K, V>; N]>),
}

impl<K, V, const SPLIT: usize, const N: usize, const PRESIZE: usize> Default
    for ShardedMap<K, V, SPLIT, N, PRESIZE>
{
    fn default() -> Self {
        Self::One(Shard::new())
    }
}

impl<K, V, const SPLIT: usize, const N: usize, const PRESIZE: usize>
    ShardedMap<K, V, SPLIT, N, PRESIZE>
{
    pub(crate) fn shards(&self) -> &[Shard<K, V>] {
        match self {
            Self::One(one) => std::slice::from_ref(one),
            Self::Split(shards) => &shards[..],
        }
    }

    pub(crate) fn shards_mut(&mut self) -> &mut [Shard<K, V>] {
        match self {
            Self::One(one) => std::slice::from_mut(one),
            Self::Split(shards) => &mut shards[..],
        }
    }

    #[inline]
    fn shard(&self, hash: u64) -> &Shard<K, V> {
        match self {
            Self::One(one) => one,
            Self::Split(shards) => &shards[shard_of::<N>(hash)],
        }
    }

    #[inline]
    fn shard_mut(&mut self, hash: u64) -> &mut Shard<K, V> {
        match self {
            Self::One(one) => one,
            Self::Split(shards) => &mut shards[shard_of::<N>(hash)],
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.shards().iter().map(Shard::len).sum()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.shards().iter().all(Shard::is_empty)
    }

    pub(crate) fn capacity(&self) -> usize {
        self.shards().iter().map(Shard::capacity).sum()
    }

    /// Entries the allocated buckets have room for. `capacity` also drops by
    /// one for each removal that leaves a tombstone, which depends on the
    /// order of the inserts; this changes only when a table is reallocated.
    #[cfg(test)]
    pub(crate) fn allocated_capacity(&self) -> usize {
        // hashbrown fills all but one of up to eight buckets, then 7 in 8.
        let shards = self.shards().iter().map(Shard::num_buckets);
        shards.map(|n| if n <= 8 { n - 1 } else { n / 8 * 7 }).sum()
    }

    /// Keep only the entries `keep` accepts, shard by shard.
    pub(crate) fn retain(&mut self, mut keep: impl FnMut(&K, &mut V) -> bool) {
        for shard in self.shards_mut() {
            shard.retain(|(key, value)| keep(key, value));
        }
    }

    /// Take the entries of up to `buckets` buckets out, from `*next` (shard,
    /// bucket) on, and hand each bucket's entry to `take` until it returns
    /// false. Returns false when no bucket is left. The map must not change
    /// in any other way between two calls.
    pub(crate) fn take_buckets(
        &mut self,
        next: &mut (usize, usize),
        buckets: usize,
        mut take: impl FnMut(Option<(K, V)>) -> bool,
    ) -> bool {
        if next.0 >= self.shards().len() {
            return false;
        }
        for _ in 0..buckets {
            let Some(shard) = self.shards_mut().get_mut(next.0) else {
                break;
            };
            let entry = shard.get_bucket_entry(next.1).ok();
            let entry = entry.map(|entry| entry.remove().0);
            next.1 += 1;
            if next.1 >= shard.num_buckets() {
                *next = (next.0 + 1, 0);
            }
            if !take(entry) {
                break;
            }
        }
        true
    }

    /// Remove every entry, keeping the shard tables' allocations.
    pub(crate) fn clear(&mut self) {
        self.shards_mut().iter_mut().for_each(Shard::clear);
    }

    pub(crate) fn iter(&self) -> impl ExactSizeIterator<Item = (&K, &V)> {
        let shards = self.shards().iter();
        ShardIter::new(
            self.len(),
            shards.map(|shard| shard.iter().map(|(k, v)| (k, v))),
        )
    }

    pub(crate) fn iter_mut(&mut self) -> impl ExactSizeIterator<Item = (&K, &mut V)> {
        let len = self.len();
        let shards = self.shards_mut().iter_mut();
        ShardIter::new(
            len,
            shards.map(|shard| shard.iter_mut().map(|(k, v)| (&*k, v))),
        )
    }

    pub(crate) fn keys(&self) -> impl ExactSizeIterator<Item = &K> {
        self.iter().map(|(key, _)| key)
    }

    pub(crate) fn values(&self) -> impl ExactSizeIterator<Item = &V> {
        self.iter().map(|(_, value)| value)
    }
}

impl<K: std::hash::Hash, V, const SPLIT: usize, const N: usize, const PRESIZE: usize>
    ShardedMap<K, V, SPLIT, N, PRESIZE>
{
    pub(crate) fn with_capacity(capacity: usize) -> Self {
        if capacity < SPLIT {
            return Self::One(Shard::with_capacity(capacity));
        }
        let per_shard = capacity.div_ceil(N);
        Self::Split(Box::new(std::array::from_fn(|_| {
            Shard::with_capacity(per_shard)
        })))
    }

    /// Split before an insert would grow the single table past the limit.
    #[inline]
    fn split_if_full(&mut self) {
        if matches!(self, Self::One(one) if one.len() >= SPLIT) {
            self.split();
        }
    }

    /// Whether the next `insert(key, ..)` can move existing entries in the
    /// given shard. A physical bucket cursor must rewind before that insert.
    pub(crate) fn insert_may_move_buckets(&self, key: &K, shard_index: usize) -> bool {
        let shard = match self {
            Self::One(one) => {
                // insert checks the split threshold even for a replacement.
                if one.len() >= SPLIT {
                    return true;
                }
                one
            }
            Self::Split(shards) => {
                if shard_of::<N>(hash_of(key)) != shard_index {
                    return false;
                }
                &shards[shard_index]
            }
        };
        // hashbrown's entry reserves one slot before looking up the key.
        // When growth room runs out it may compact tombstones in place,
        // rebuild at the same bucket count, or grow, so comparing bucket
        // counts across an insert would miss a relocation.
        shard.len() == shard.capacity()
    }

    /// Whether the next `insert(key, ..)` can move entries of the shard it
    /// writes. The other shards never move.
    pub(crate) fn insert_may_move_own_shard(&self, key: &K) -> bool {
        let shard = match self {
            Self::One(_) => 0,
            Self::Split(_) => shard_of::<N>(hash_of(key)),
        };
        self.insert_may_move_buckets(key, shard)
    }

    /// Move a single table's entries into the shards. Inserts split at
    /// `SPLIT`, so this moves at most that many entries.
    fn split(&mut self) {
        let Self::One(one) = self else {
            return;
        };
        let one = std::mem::take(one);
        let per_shard = one.len().saturating_mul(PRESIZE).div_ceil(N);
        let mut shards: Box<[Shard<K, V>; N]> =
            Box::new(std::array::from_fn(|_| Shard::with_capacity(per_shard)));
        for entry in one {
            let hash = rehash_entry(&entry);
            shards[shard_of::<N>(hash)].insert_unique(hash, entry, rehash_entry);
        }
        *self = Self::Split(shards);
    }
}

impl<K: Eq + std::hash::Hash, V, const SPLIT: usize, const N: usize, const PRESIZE: usize>
    ShardedMap<K, V, SPLIT, N, PRESIZE>
{
    #[inline]
    pub(crate) fn get<Q>(&self, key: &Q) -> Option<&V>
    where
        K: std::borrow::Borrow<Q>,
        Q: std::hash::Hash + Eq + ?Sized,
    {
        self.get_key_value(key).map(|(_, value)| value)
    }

    /// The stored key and value equal to `key`.
    #[inline]
    pub(crate) fn get_key_value<Q>(&self, key: &Q) -> Option<(&K, &V)>
    where
        K: std::borrow::Borrow<Q>,
        Q: std::hash::Hash + Eq + ?Sized,
    {
        let hash = hash_of(key);
        self.shard(hash)
            .find(hash, |(stored, _)| stored.borrow() == key)
            .map(|(stored, value)| (stored, value))
    }

    #[inline]
    pub(crate) fn get_mut<Q>(&mut self, key: &Q) -> Option<&mut V>
    where
        K: std::borrow::Borrow<Q>,
        Q: std::hash::Hash + Eq + ?Sized,
    {
        let hash = hash_of(key);
        self.shard_mut(hash)
            .find_mut(hash, |(stored, _)| stored.borrow() == key)
            .map(|(_, value)| value)
    }

    #[inline]
    pub(crate) fn contains_key<Q>(&self, key: &Q) -> bool
    where
        K: std::borrow::Borrow<Q>,
        Q: std::hash::Hash + Eq + ?Sized,
    {
        self.get_key_value(key).is_some()
    }

    #[inline]
    pub(crate) fn insert(&mut self, key: K, value: V) -> Option<V> {
        self.split_if_full();
        let hash = hash_of(&key);
        let shard = self.shard_mut(hash);
        compact_if_tombstone_full(shard);
        match shard.entry(hash, |(stored, _)| *stored == key, rehash_entry) {
            hashbrown::hash_table::Entry::Occupied(mut entry) => {
                Some(std::mem::replace(&mut entry.get_mut().1, value))
            }
            hashbrown::hash_table::Entry::Vacant(entry) => {
                entry.insert((key, value));
                None
            }
        }
    }

    /// The value for `key`, inserting `V::default()` when it is absent.
    #[inline]
    pub(crate) fn get_or_default(&mut self, key: K) -> &mut V
    where
        V: Default,
    {
        self.get_or_insert_with(key, V::default)
    }

    pub(crate) fn get_or_insert_with(&mut self, key: K, value: impl FnOnce() -> V) -> &mut V {
        self.split_if_full();
        let hash = hash_of(&key);
        let shard = self.shard_mut(hash);
        compact_if_tombstone_full(shard);
        let entry = shard
            .entry(hash, |(stored, _)| *stored == key, rehash_entry)
            .or_insert_with(|| (key, value()));
        &mut entry.into_mut().1
    }

    #[inline]
    pub(crate) fn remove<Q>(&mut self, key: &Q) -> Option<V>
    where
        K: std::borrow::Borrow<Q>,
        Q: std::hash::Hash + Eq + ?Sized,
    {
        self.remove_if(key, |_| true)
    }

    /// Update a value and optionally remove it without probing the shard again.
    #[inline]
    pub(crate) fn remove_if<Q>(&mut self, key: &Q, remove: impl FnOnce(&mut V) -> bool) -> Option<V>
    where
        K: std::borrow::Borrow<Q>,
        Q: std::hash::Hash + Eq + ?Sized,
    {
        let hash = hash_of(key);
        let mut entry = self
            .shard_mut(hash)
            .find_entry(hash, |(stored, _)| stored.borrow() == key)
            .ok()?;
        remove(&mut entry.get_mut().1).then(|| entry.remove().0.1)
    }

    /// Pre-grow for a batch inserting `keys`, so committing it never
    /// rehashes. Missing keys are counted per destination shard, so a skewed
    /// batch gets headroom where it lands and no other shard over-reserves.
    /// A batch that takes the map past one table splits it first, and a
    /// regrown table moves its entries one at a time between checkpoints, so
    /// no step moves more than one shard's entries.
    pub(crate) fn reserve_with(
        &mut self,
        keys: impl IntoIterator<Item = K>,
        checkpoint: &mut impl FnMut(),
    ) {
        self.reserve_missing_with(
            keys,
            |map, key| (!map.contains_key(&key)).then(|| hash_of(&key)),
            checkpoint,
        );
    }
}

impl<K: std::hash::Hash, V, const SPLIT: usize, const N: usize, const PRESIZE: usize>
    ShardedMap<K, V, SPLIT, N, PRESIZE>
{
    /// A fingerprint alone cannot determine membership. Let the owner
    /// check the full key and supply the hash only for missing rows.
    fn reserve_missing_with<Q>(
        &mut self,
        keys: impl IntoIterator<Item = Q>,
        missing_hash: impl Fn(&Self, Q) -> Option<u64>,
        checkpoint: &mut impl FnMut(),
    ) -> usize {
        let mut missing = [0_usize; N];
        let mut total = 0_usize;
        for key in keys {
            checkpoint();
            if let Some(hash) = missing_hash(self, key) {
                missing[shard_of::<N>(hash)] += 1;
                total += 1;
            }
        }
        if self.len().saturating_add(total) >= SPLIT {
            self.split();
            checkpoint();
        }
        match self.shards_mut() {
            [single] => reserve_shard(single, total, checkpoint),
            shards => {
                for (shard, additional) in shards.iter_mut().zip(missing) {
                    reserve_shard(shard, additional, checkpoint);
                }
            }
        }
        total
    }
}

impl<K: std::hash::Hash, V, const SPLIT: usize, const N: usize, const PRESIZE: usize>
    ShardedMap<K, V, SPLIT, N, PRESIZE>
{
    /// Pre-grow for a batch of up to `additional` new keys that are not
    /// known yet. A split map gives each shard an even share, so a skewed
    /// batch can still regrow one shard, which moves only that shard.
    pub(crate) fn reserve_count_with(&mut self, additional: usize, checkpoint: &mut impl FnMut()) {
        if self.len().saturating_add(additional) >= SPLIT {
            self.split();
            checkpoint();
        }
        match self.shards_mut() {
            [single] => reserve_shard(single, additional, checkpoint),
            shards => {
                let share = additional.div_ceil(N);
                for shard in shards {
                    reserve_shard(shard, share, checkpoint);
                }
            }
        }
    }
}

/// If `shard` has no growth room left only because of deletion tombstones,
/// rebuild it at the same bucket count instead of letting hashbrown double it.
#[inline]
pub(super) fn compact_if_tombstone_full<K: std::hash::Hash, V>(shard: &mut Shard<K, V>) {
    if shard.len() == shard.capacity() {
        compact_tombstone_full_shard(shard);
    }
}

#[cold]
#[inline(never)]
fn compact_tombstone_full_shard<K: std::hash::Hash, V>(shard: &mut Shard<K, V>) {
    let buckets = shard.num_buckets();
    if buckets < 16 {
        return;
    }
    let full = (buckets / 8) * 7;
    let next = shard.len().saturating_add(1);
    // hashbrown's `reserve_rehash` already rehashes in place when
    // `new_items <= full / 2`, and doubles above that. Rebuild at the same
    // bucket count when at least 1/8 of full capacity is free so steady churn
    // at 50%..87.5% of full capacity reclaims tombstones instead of doubling.
    if next <= full / 2 || next > full - full / 8 {
        return;
    }
    #[cfg(test)]
    crate::test_support::SAME_SIZE_REBUILDS.with(|count| count.set(count.get() + 1));
    let mut replacement = Shard::with_capacity(full);
    for entry in std::mem::take(shard) {
        let hash = rehash_entry(&entry);
        replacement.insert_unique(hash, entry, rehash_entry);
    }
    *shard = replacement;
}

/// Rebuild `shard` with room for `additional` more entries, moving entries
/// one at a time between checkpoints.
fn reserve_shard<K: std::hash::Hash, V>(
    shard: &mut Shard<K, V>,
    additional: usize,
    checkpoint: &mut impl FnMut(),
) {
    let required = shard
        .len()
        .checked_add(additional)
        .expect("sharded map exceeds addressable capacity");
    if shard.capacity() >= required {
        return;
    }
    let old = std::mem::take(shard);
    let mut replacement = Shard::with_capacity(required);
    let mut entries = old.into_iter();
    for entry in entries.by_ref() {
        checkpoint();
        let hash = rehash_entry(&entry);
        replacement.insert_unique(hash, entry, rehash_entry);
        checkpoint();
    }
    checkpoint();
    drop(entries);
    checkpoint();
    *shard = replacement;
}

/// Walks a [`ShardedMap`] shard by shard with an exact remaining count, so
/// a collector reserves the whole map once instead of growing per shard.
struct ShardIter<S, I> {
    shards: S,
    current: Option<I>,
    remaining: usize,
}

impl<S, I> ShardIter<S, I> {
    fn new(len: usize, shards: S) -> Self {
        Self {
            shards,
            current: None,
            remaining: len,
        }
    }
}

impl<S: Iterator<Item = I>, I: ExactSizeIterator> Iterator for ShardIter<S, I> {
    type Item = I::Item;

    fn next(&mut self) -> Option<I::Item> {
        loop {
            if let Some(item) = self.current.as_mut().and_then(Iterator::next) {
                self.remaining -= 1;
                return Some(item);
            }
            self.current = Some(self.shards.next()?);
        }
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }

    /// Skips whole shards by their length instead of stepping through them.
    fn nth(&mut self, mut n: usize) -> Option<I::Item> {
        loop {
            let Some(current) = self.current.as_mut() else {
                self.current = Some(self.shards.next()?);
                continue;
            };
            let len = current.len();
            if n < len {
                self.remaining -= n + 1;
                return current.nth(n);
            }
            n -= len;
            self.remaining -= len;
            self.current = None;
        }
    }
}

impl<S: Iterator<Item = I>, I: ExactSizeIterator> ExactSizeIterator for ShardIter<S, I> {}

impl<S: std::iter::FusedIterator<Item = I>, I: ExactSizeIterator> std::iter::FusedIterator
    for ShardIter<S, I>
{
}

impl<K, Q, V, const SPLIT: usize, const N: usize, const PRESIZE: usize> std::ops::Index<&Q>
    for ShardedMap<K, V, SPLIT, N, PRESIZE>
where
    K: Eq + std::hash::Hash + std::borrow::Borrow<Q>,
    Q: Eq + std::hash::Hash + ?Sized,
{
    type Output = V;

    fn index(&self, key: &Q) -> &V {
        self.get(key).expect("key present in ShardedMap")
    }
}

/// `FxHasher` with 128-bit words, which in practice means `Ipv6Addr`,
/// hashed through Fx's byte-string path, as `Ipv6Prefix` hashes its
/// address. Core hashes an `Ipv6Addr` as one native-endian `u128`, and Fx
/// only carries input bits upward, so sequentially numbered IPv6 peers
/// (`::1`, `::2`, ...) otherwise share one hashbrown control byte and one
/// starting bucket. Every other write is forwarded unchanged.
#[derive(Default)]
pub struct AddrHasher(rustc_hash::FxHasher);

impl std::hash::Hasher for AddrHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        self.0.write(bytes);
    }
    #[inline]
    fn write_u8(&mut self, i: u8) {
        self.0.write_u8(i);
    }
    #[inline]
    fn write_u16(&mut self, i: u16) {
        self.0.write_u16(i);
    }
    #[inline]
    fn write_u32(&mut self, i: u32) {
        self.0.write_u32(i);
    }
    #[inline]
    fn write_u64(&mut self, i: u64) {
        self.0.write_u64(i);
    }
    #[inline]
    fn write_u128(&mut self, i: u128) {
        self.0.write(&i.to_ne_bytes());
    }
    #[inline]
    fn write_usize(&mut self, i: usize) {
        self.0.write_usize(i);
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0.finish()
    }
}

/// `BuildHasher` for maps keyed by a peer or next-hop address.
pub(crate) type AddrState = std::hash::BuildHasherDefault<AddrHasher>;
pub(crate) type AddrMap<K, V> = std::collections::HashMap<K, V, AddrState>;

/// Changed-customer ASN set carried by `rustbgpd_rpki`'s published
/// `AspaTableUpdate`. Its hasher belongs to that crate's public API, so it
/// does not follow `FastState`.
pub(crate) type AspaAsnSet = rustc_hash::FxHashSet<u32>;

#[cfg(test)]
mod tests {
    use std::collections::{HashMap, HashSet};
    use std::hash::BuildHasher;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::time::Instant;

    use rustbgpd_wire::{Ipv6Prefix, Prefix, RouteDistinguisher, VpnPrefix, VpnRouteKey};

    use super::{AddrState, FastMap, FastState, SHARD_SPLIT_AT, SHARDS, ShardedMap};

    /// The defaults are the general-purpose layout every existing map uses.
    #[test]
    fn sharded_map_defaults_are_the_general_purpose_layout() {
        fn general(_: &ShardedMap<u32, u32, 16_384, 16, 1>) {}
        general(&ShardedMap::<u32, u32>::default());
        assert_eq!((SHARD_SPLIT_AT, SHARDS), (1 << 14, 16));
        let mut map = ShardedMap::<u32, u32>::default();
        for i in 0..=u32::try_from(SHARD_SPLIT_AT).unwrap() {
            map.insert(i, i);
        }
        assert_eq!(map.shards().len(), SHARDS);
    }

    #[test]
    fn allocated_capacity_matches_a_table_without_tombstones() {
        for entries in [0, 1, 4, 8, 15, 100, 1_792, 1_793, SHARD_SPLIT_AT] {
            let map = ShardedMap::<u32, u32>::with_capacity(entries);
            assert_eq!(map.allocated_capacity(), map.capacity(), "{entries}");
        }
    }

    #[test]
    fn bucket_cursor_detects_replacement_split_and_same_size_tombstone_rehash() {
        #[derive(Clone, Copy, PartialEq, Eq)]
        struct Colliding(u32);
        impl std::hash::Hash for Colliding {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                state.write_u32(0);
            }
        }

        // Fill a contiguous probe cluster. Removing from its interior leaves
        // DELETED control bytes rather than returning insert capacity.
        let mut map = ShardedMap::<Colliding, u32>::with_capacity(56);
        let full = u32::try_from(map.capacity()).unwrap();
        for n in 0..full {
            map.insert(Colliding(n), n);
        }
        let buckets = map.shards()[0].num_buckets();
        for n in 0..=full / 2 {
            assert_eq!(map.remove(&Colliding(n)), Some(n));
        }
        let survivor = Colliding(full - 1);
        assert_eq!(
            map.capacity(),
            map.len(),
            "tombstones retain all growth room"
        );
        assert_eq!(map.allocated_capacity(), full as usize);
        assert!(map.insert_may_move_buckets(&survivor, 0));
        assert_eq!(map.insert(survivor, 93), Some(full - 1));
        assert_eq!(map.shards()[0].num_buckets(), buckets);
        assert!(map.capacity() > map.len(), "replacement rehashed in place");
        assert!(!map.insert_may_move_buckets(&survivor, 0));

        let mut small = ShardedMap::<u32, u32, 4, 2>::default();
        for n in 0..4 {
            small.insert(n, n);
        }
        assert!(small.insert_may_move_buckets(&0, 0));
        assert_eq!(small.insert(0, 9), Some(0));
        assert_eq!(
            small.shards().len(),
            2,
            "replacement split the original shard"
        );
    }

    const RD: RouteDistinguisher = RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 1]);

    /// Field-for-field stand-in for the derived `Hash` of a `VpnRouteKey`:
    /// the RD, the variant discriminant as `isize`, the address through its
    /// own `Hash`, then the length.
    #[derive(PartialEq, Eq, Hash)]
    struct DerivedVpnKey<A> {
        route_distinguisher: RouteDistinguisher,
        discriminant: isize,
        addr: A,
        len: u8,
    }

    /// Sequential `VPNv6` keys under one RD, varying the address at `shift`.
    fn sequential_vpnv6_keys(count: u64, len: u8, shift: u32) -> Vec<VpnRouteKey> {
        (0..count)
            .map(|i| VpnRouteKey {
                route_distinguisher: RD,
                prefix: VpnPrefix::v6(
                    Ipv6Addr::from(0x2001_0db8_u128 << 96 | u128::from(i) << shift),
                    len,
                )
                .unwrap(),
            })
            .collect()
    }

    /// hashbrown takes its control byte from the top seven hash bits and
    /// its starting group from the low bits. Sequential /128 and /64 keys
    /// must spread across both, or every lookup walks one long probe chain.
    #[test]
    fn sequential_ipv6_prefixes_spread_hashbrown_tag_and_bucket_bits() {
        const KEYS: u64 = 4096;
        for (len, shift) in [(128, 0), (64, 64)] {
            let hashes: Vec<u64> = (0..KEYS)
                .map(|i| {
                    let addr = Ipv6Addr::from(0x2001_0db8_u128 << 96 | u128::from(i) << shift);
                    FastState::default().hash_one(Prefix::V6(Ipv6Prefix::new(addr, len)))
                })
                .collect();
            let tags = hashes.iter().map(|h| h >> 57).collect::<HashSet<_>>();
            let starts = hashes
                .iter()
                .map(|h| h & (KEYS - 1))
                .collect::<HashSet<_>>();
            // Uniform hashing gives all 128 tags and about 63% of the
            // 4096 starting buckets; the old derived hash gave 1 and 4.
            assert!(tags.len() >= 120, "/{len}: {} distinct tags", tags.len());
            assert!(
                starts.len() >= 2300,
                "/{len}: {} distinct starting buckets",
                starts.len()
            );
        }
    }

    /// The VPN analogue of the test above: sequential `VPNv6` /128 and /64
    /// keys under one RD must spread across hashbrown's tag and bucket bits.
    #[test]
    fn sequential_vpnv6_keys_spread_hashbrown_tag_and_bucket_bits() {
        const KEYS: u64 = 4096;
        for (len, shift) in [(128, 0), (64, 64)] {
            let mut tags = HashSet::new();
            let mut per_start: HashMap<u64, u32> = HashMap::new();
            for key in sequential_vpnv6_keys(KEYS, len, shift) {
                let hash = FastState::default().hash_one(key);
                tags.insert(hash >> 57);
                *per_start.entry(hash & (KEYS - 1)).or_default() += 1;
            }
            let max_per_start = per_start.values().copied().max().unwrap_or(0);
            // Uniform hashing gives all 128 tags, about 63% of the starting
            // buckets and a busiest bucket of about 7 keys; the derived hash
            // gave 1 tag, 4 starting buckets and 1,024 keys in one bucket.
            assert!(tags.len() >= 120, "/{len}: {} distinct tags", tags.len());
            assert!(
                per_start.len() >= 2300,
                "/{len}: {} distinct starting buckets",
                per_start.len()
            );
            assert!(
                max_per_start <= 16,
                "/{len}: {max_per_start} keys share one starting bucket"
            );
        }
    }

    /// Per-source maps key sequentially numbered IPv6 peers (`::1`, `::2`,
    /// ...), alone or with an Add-Path ID. They must spread across
    /// hashbrown's tag and bucket bits; core's `u128` hash under plain Fx
    /// gives 1 tag and 1 starting bucket, so every lookup walks all keys.
    #[test]
    fn sequential_ipv6_peers_spread_hashbrown_tag_and_bucket_bits() {
        const KEYS: u64 = 4096;
        let peer = |i: u64| IpAddr::V6(Ipv6Addr::from(0x2001_0db8_u128 << 96 | u128::from(i)));
        let hashes: [Vec<u64>; 2] = [
            (1..=KEYS)
                .map(|i| AddrState::default().hash_one(peer(i)))
                .collect(),
            (1..=KEYS)
                .map(|i| AddrState::default().hash_one((peer(i), 0_u32)))
                .collect(),
        ];
        for (shape, hashes) in ["IpAddr", "(IpAddr, u32)"].iter().zip(hashes) {
            let tags = hashes.iter().map(|h| h >> 57).collect::<HashSet<_>>();
            let mut per_start: HashMap<u64, u32> = HashMap::new();
            for h in &hashes {
                *per_start.entry(h & (KEYS - 1)).or_default() += 1;
            }
            let max_per_start = per_start.values().copied().max().unwrap_or(0);
            assert!(tags.len() >= 120, "{shape}: {} distinct tags", tags.len());
            assert!(
                per_start.len() >= 2300,
                "{shape}: {} distinct starting buckets",
                per_start.len()
            );
            assert!(
                max_per_start <= 16,
                "{shape}: {max_per_start} keys share one starting bucket"
            );
        }
    }

    /// `AddrState` changes only 128-bit words: IPv4 peers and prefix keys
    /// hash exactly as under `FastState`.
    #[test]
    fn addr_state_matches_fast_state_without_u128_words() {
        for i in 0..256u32 {
            let v4 = IpAddr::V4(Ipv4Addr::from(0x0a00_0000 | i));
            assert_eq!(
                AddrState::default().hash_one((v4, i)),
                FastState::default().hash_one((v4, i))
            );
            let v6 = Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::from(0x2001_0db8_u128 << 96 | u128::from(i)),
                128,
            ));
            assert_eq!(
                AddrState::default().hash_one(v6),
                FastState::default().hash_one(v6)
            );
        }
    }

    /// The manual `VpnPrefix` hash keeps VPN-IPv4 hash values identical to
    /// the derived form; only VPN-IPv6 changes.
    #[test]
    fn vpnv4_key_hash_matches_derived_form() {
        let state = FastState::default();
        for i in 0..256u32 {
            let addr = Ipv4Addr::from(0x0a00_0000 | i << 8);
            let key = VpnRouteKey {
                route_distinguisher: RD,
                prefix: VpnPrefix::v4(addr, 24).unwrap(),
            };
            let derived = DerivedVpnKey {
                route_distinguisher: RD,
                discriminant: 0,
                addr,
                len: 24,
            };
            assert_eq!(state.hash_one(key), state.hash_one(derived));
        }
    }

    fn vpnv4_key(i: u32) -> VpnRouteKey {
        VpnRouteKey {
            route_distinguisher: RD,
            prefix: VpnPrefix::v4(Ipv4Addr::from(0x0a00_0000 + i), 32).unwrap(),
        }
    }

    /// Inserts split the map at the limit; afterwards an insert grows at most
    /// one shard, so no insert rehashes more than one shard's entries.
    #[test]
    fn sharded_map_splits_once_then_grows_one_shard_per_insert() {
        let total = u32::try_from(SHARD_SPLIT_AT * 4).unwrap();
        let mut map = ShardedMap::<_, _>::default();
        for i in 0..total {
            let capacities: Vec<usize> = map.shards().iter().map(super::Shard::capacity).collect();
            let was_split = map.shards().len() == SHARDS;
            assert!(map.insert(vpnv4_key(i), i).is_none());
            if !was_split {
                continue;
            }
            let grown = map
                .shards()
                .iter()
                .zip(&capacities)
                .filter(|(shard, before)| shard.capacity() != **before)
                .count();
            assert!(grown <= 1, "insert {i} grew {grown} shards");
        }
        assert_eq!(map.shards().len(), SHARDS);
        assert_eq!(map.len(), usize::try_from(total).unwrap());
        assert!(
            map.shards()
                .iter()
                .all(|shard| shard.len() < SHARD_SPLIT_AT / 2)
        );
        for i in 0..total {
            assert_eq!(map.get(&vpnv4_key(i)), Some(&i));
        }
        assert_eq!(map.remove(&vpnv4_key(7)), Some(7));
        assert!(map.get(&vpnv4_key(7)).is_none());
        *map.get_or_default(vpnv4_key(7)) += 70;
        assert_eq!(map[&vpnv4_key(7)], 70);
        assert_eq!(map.iter().count(), map.len());
    }

    /// Sharded iteration reports its exact remaining length, so collectors
    /// reserve once, and `nth` skips shards without changing the order.
    #[test]
    fn bucket_pages_take_every_entry_once() {
        for rows in [0, 1, 300, 40_000_u32] {
            let mut map: ShardedMap<u32, u32> = ShardedMap::default();
            for row in 0..rows {
                map.insert(row, row);
            }
            for row in (0..rows).step_by(3) {
                map.remove(&row);
            }
            let (mut next, mut taken) = ((0, 0), Vec::new());
            loop {
                let (mut visited, before) = (0, taken.len());
                let more = map.take_buckets(&mut next, 64, |entry| {
                    visited += 1;
                    taken.extend(entry.map(|(key, _)| key));
                    taken.len() < before + 16
                });
                assert!(visited <= 64 && taken.len() <= before + 16);
                if !more {
                    break;
                }
            }
            taken.sort_unstable();
            let left: Vec<_> = (0..rows).filter(|row| row % 3 != 0).collect();
            assert_eq!(taken, left);
            assert!(map.is_empty());
        }
    }

    #[test]
    fn sharded_map_iterators_report_exact_size_and_skip_shards() {
        let total = SHARD_SPLIT_AT * 4 + 3;
        let mut map = ShardedMap::<_, _>::default();
        let mut reference = FastMap::default();
        for i in 0..u32::try_from(total).unwrap() {
            map.insert(vpnv4_key(i), i);
            reference.insert(vpnv4_key(i), i);
        }
        assert_eq!(map.shards().len(), SHARDS);
        let mut iter = map.iter();
        assert_eq!(iter.size_hint(), (total, Some(total)));
        for _ in 0..1000 {
            iter.next();
        }
        assert_eq!(iter.len(), total - 1000);
        assert_eq!(map.keys().len(), total);
        assert_eq!(map.values().size_hint(), (total, Some(total)));
        // An exact hint lets `collect` allocate once; a lower bound of one
        // shard grows the vector and leaves spare capacity.
        let keys: Vec<_> = map.keys().collect();
        assert_eq!(keys.capacity(), total);
        let order: Vec<_> = map.iter().collect();
        assert_eq!(order.len(), reference.len());
        assert!(
            order
                .iter()
                .all(|(key, value)| reference.get(*key) == Some(*value))
        );
        for (start, step) in [(0, 0), (5, 1), (4000, 9000), (1, total - 3), (total - 1, 0)] {
            let mut iter = map.iter();
            assert_eq!(iter.nth(start), order.get(start).copied());
            assert_eq!(iter.len(), total - start - 1);
            assert_eq!(iter.nth(step), order.get(start + 1 + step).copied());
            assert_eq!(iter.len(), total.saturating_sub(start + step + 2));
        }
        let mut past = map.iter();
        assert_eq!(past.nth(total), None);
        assert_eq!((past.len(), past.next()), (0, None));
        let sum =
            |map: &ShardedMap<VpnRouteKey, u32>| map.values().copied().map(u64::from).sum::<u64>();
        drop((iter, past, keys, order));
        let before = sum(&map);
        let mut mutable = map.iter_mut();
        assert_eq!(mutable.len(), total);
        *mutable.nth(total / 2).unwrap().1 += 1;
        assert_eq!(mutable.len(), total - total / 2 - 1);
        drop(mutable);
        assert_eq!(sum(&map), before + 1);
    }

    /// Each shard still spreads sequential VPN keys across hashbrown's tag
    /// and bucket bits, and the shards stay balanced.
    #[test]
    fn sharded_map_shards_spread_sequential_vpn_keys() {
        const KEYS: u64 = 1 << 18;
        let v6 = sequential_vpnv6_keys(KEYS, 128, 0);
        let v4: Vec<_> = (0..u32::try_from(KEYS).unwrap()).map(vpnv4_key).collect();
        for (family, keys) in [("v4", v4), ("v6", v6)] {
            let mut map = ShardedMap::<_, _>::default();
            for key in keys {
                map.insert(key, ());
            }
            for shard in map.shards() {
                let expected = KEYS / u64::try_from(SHARDS).unwrap();
                let len = u64::try_from(shard.len()).unwrap();
                assert!(
                    len.abs_diff(expected) < expected / 8,
                    "{family}: shard of {len}"
                );
                let buckets = u64::try_from(shard.len().next_power_of_two()).unwrap();
                let mut tags = HashSet::new();
                let mut starts = HashSet::new();
                for (key, ()) in shard {
                    let hash = FastState::default().hash_one(key);
                    tags.insert(hash >> 57);
                    starts.insert(hash & (buckets - 1));
                }
                assert!(tags.len() >= 120, "{family}: {} distinct tags", tags.len());
                // Uniform hashing reaches 1 - e^(-len/buckets) of the buckets.
                let float = |n: usize| f64::from(u32::try_from(n).unwrap());
                let buckets = float(usize::try_from(buckets).unwrap());
                let uniform = buckets * (1.0 - (-float(shard.len()) / buckets).exp());
                assert!(
                    float(starts.len()) >= uniform * 0.9,
                    "{family}: {} starting buckets, uniform {uniform:.0}",
                    starts.len()
                );
            }
        }
    }

    /// Timed lookups over 200k sequential `VPNv6` keys under one RD, derived
    /// versus manual hash. Run with
    /// `cargo test --release -p rustbgpd-rib vpnv6_lookup_timing -- --ignored --nocapture`.
    #[test]
    #[ignore = "timing diagnostic; run in release with --nocapture"]
    fn vpnv6_lookup_timing() {
        fn median_lookup_ns<K: std::hash::Hash + Eq>(keys: &[K]) -> f64 {
            let map: FastMap<&K, u32> = keys.iter().zip(0..).collect();
            let mut runs: Vec<f64> = (0..7)
                .map(|_| {
                    let start = Instant::now();
                    let hits = keys.iter().filter(|k| map.contains_key(k)).count();
                    let elapsed = start.elapsed();
                    assert_eq!(std::hint::black_box(hits), keys.len());
                    elapsed.as_secs_f64() * 1e9 / f64::from(u32::try_from(keys.len()).unwrap())
                })
                .collect();
            runs.sort_by(f64::total_cmp);
            runs[runs.len() / 2]
        }
        const KEYS: u64 = 200_000;
        for (len, shift) in [(128, 0), (64, 64)] {
            let manual = sequential_vpnv6_keys(KEYS, len, shift);
            let derived: Vec<_> = manual
                .iter()
                .map(|key| match key.prefix {
                    VpnPrefix::V6 { addr, len } => DerivedVpnKey {
                        route_distinguisher: key.route_distinguisher,
                        discriminant: 1,
                        addr,
                        len,
                    },
                    VpnPrefix::V4 { .. } => unreachable!(),
                })
                .collect();
            let derived_ns = median_lookup_ns(&derived);
            let manual_ns = median_lookup_ns(&manual);
            println!(
                "/{len}: {KEYS} keys, median ns/lookup derived {derived_ns:.1}, manual {manual_ns:.1}"
            );
        }
    }

    #[test]
    fn steady_churn_above_half_full_keeps_shard_capacity_and_bounds_rebuilds() {
        // 37,250 standing routes (~2,328/shard) shifted in 3,750-route
        // announce-then-withdraw epochs (2,562 peak/shard, 71.5% of 3,584 full
        // capacity): matches the EVPN reflector soak's churn pattern.
        const STANDING: u32 = 37_250;
        const SHIFT: u32 = 3_750;
        const ROUNDS: u32 = 120;
        let mut map = ShardedMap::<u32, u32>::default();
        for key in 0..STANDING {
            map.insert(key, key);
        }
        let initial_allocated = map.allocated_capacity();
        assert_eq!(map.shards().len(), SHARDS);
        assert_eq!(initial_allocated, SHARDS * 3_584);

        let before_rebuilds = crate::test_support::SAME_SIZE_REBUILDS.get();
        let before_rehashed = crate::test_support::REHASHED_KEYS.get();
        let mut head = 0_u32;
        let mut tail = STANDING;
        for _ in 0..ROUNDS {
            for _ in 0..SHIFT {
                assert_eq!(map.insert(tail, tail), None);
                tail += 1;
            }
            for _ in 0..SHIFT {
                assert_eq!(map.remove(&head), Some(head));
                head += 1;
            }
        }
        let rebuilds = crate::test_support::SAME_SIZE_REBUILDS.get() - before_rebuilds;
        let rehashed = crate::test_support::REHASHED_KEYS.get() - before_rehashed;

        assert_eq!(map.len(), STANDING as usize);
        assert_eq!(
            map.allocated_capacity(),
            initial_allocated,
            "steady churn at constant size doubled one or more shards"
        );
        // Each rebuild frees at least 1/8 of full capacity (448 slots at
        // 4,096 buckets; >1,000 slots at 2,562 peak rows), bounding rebuilds
        // tightly relative to churned inserts (450,000 here).
        let churned = usize::try_from(SHIFT * ROUNDS).unwrap();
        assert!(
            rebuilds > 0 && rebuilds <= churned / 1_000,
            "unexpected rebuild count {rebuilds} ({rehashed} rehashed keys) over {churned} churned inserts"
        );
    }

    #[test]
    fn tombstone_rebuild_boundary_preserves_cursor_guard_and_still_doubles_when_near_full() {
        #[derive(Clone, Copy, PartialEq, Eq)]
        struct Colliding(u32);
        impl std::hash::Hash for Colliding {
            fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
                state.write_u32(0);
            }
        }

        // 64 buckets => full capacity 56, half 28, rebuild limit 49 (7/8 of 56).
        let mut map = ShardedMap::<Colliding, u32>::with_capacity(56);
        let buckets = map.shards()[0].num_buckets();
        assert_eq!(buckets, 64);
        for key in 0..56_u32 {
            map.insert(Colliding(key), key);
        }
        // Remove 16 interior entries from the contiguous probe cluster so all 16
        // leave DELETED tombstones: len=40, capacity=40 (growth_left=0).
        for key in 0..16_u32 {
            assert_eq!(map.remove(&Colliding(key)), Some(key));
        }
        assert_eq!(map.len(), 40);
        assert_eq!(map.capacity(), 40, "tombstones consume all growth room");

        // Next insert sits at 41 of 56 (> half=28, <= 7/8=49): must flag cursor
        // rewind and rebuild at the same 64-bucket allocation instead of doubling.
        let fresh = Colliding(100);
        assert!(map.insert_may_move_buckets(&fresh, 0));
        assert_eq!(map.insert(fresh, 100), None);
        assert_eq!(
            map.shards()[0].num_buckets(),
            buckets,
            "shard doubled at len=40 of 56"
        );
        assert_eq!(map.capacity(), 56);
        assert!(!map.insert_may_move_buckets(&Colliding(101), 0));

        // Growing past 7/8 of full capacity (49 -> 50) must still double once
        // growth room runs out rather than thrashing in place.
        let mut next = 101_u32;
        while map.len() < 56 {
            map.insert(Colliding(next), next);
            next += 1;
        }
        assert_eq!(map.shards()[0].num_buckets(), buckets);
        // Remove 3 interior entries (len=53, next=54 > 49) -> growth_left=0,
        // above 7/8 limit, so the next insert doubles to 128 buckets.
        for key in 16..19_u32 {
            assert_eq!(map.remove(&Colliding(key)), Some(key));
        }
        assert_eq!(map.capacity(), map.len());
        map.insert(Colliding(next), next);
        assert_eq!(map.shards()[0].num_buckets(), buckets * 2);
    }
}
