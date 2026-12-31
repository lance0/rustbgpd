//! VRP (Validated ROA Payload) table and origin validation.
//!
//! The [`VrpTable`] ingests a set of [`VrpEntry`] values and implements RFC 6811
//! origin validation: given a route's prefix and origin ASN, it classifies the
//! route as `Valid`, `Invalid`, or `NotFound`.
//!
//! Internally the table is a **family-split, prefix-length-bucketed index**: one
//! bucket per possible prefix length (33 for IPv4, 129 for IPv6), each a list of
//! `(network, auths)` groups sorted by masked network address. Validation walks
//! only the non-empty ancestor lengths and searches each populated bucket
//! through a small top-bit start index, narrowing long buckets to a short range
//! — at most 33 (v4) / 129 (v6) lists, versus an O(n) scan of the whole table.
//! Origin validation needs *every* covering ancestor (a
//! less-specific Valid VRP must win even when a more-specific covering VRP fails
//! ASN or maxLength), so an all-ancestors walk is required — a longest-prefix
//! match alone would misclassify.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use rustbgpd_wire::{Prefix, RpkiValidation};
use smallvec::SmallVec;

mod vrp_list;
pub use vrp_list::{VRP_LIST_SCAN_BUDGET, VrpListMatch, VrpListPage};

/// One authorization within a `(prefix_len, network)` group: an origin ASN and
/// the maximum prefix length it may announce.
#[derive(Debug, Clone, PartialEq, Eq)]
struct VrpAuth {
    origin_asn: u32,
    max_len: u8,
}

/// VRPs sharing one masked network at a given prefix length. The common case is
/// a single authorization, inlined by `SmallVec`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct VrpGroup<N> {
    network: N,
    auths: SmallVec<[VrpAuth; 1]>,
}

/// Start offsets for the top `bits` of the network address in one bucket.
/// Empty when the bucket is too small to benefit from an index.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
struct BucketIndex {
    bits: u8,
    starts: Vec<usize>,
}

const INDEX_MAX_BITS: u8 = 16;
const INDEX_MIN_PER_SLOT: usize = 8;

trait IndexedNetwork: Copy + Ord {
    fn index_slot(self, bits: u8) -> usize;
}

impl IndexedNetwork for u32 {
    #[inline]
    fn index_slot(self, bits: u8) -> usize {
        (self >> (32 - u32::from(bits))) as usize
    }
}

impl IndexedNetwork for u128 {
    #[inline]
    fn index_slot(self, bits: u8) -> usize {
        (self >> (128 - u32::from(bits))) as usize
    }
}

impl BucketIndex {
    fn build<N: IndexedNetwork>(groups: &[VrpGroup<N>], prefix_len: u8) -> Self {
        let target = groups.len() / INDEX_MIN_PER_SLOT;
        if target < 2 {
            return Self::default();
        }
        let bits = u8::try_from(usize::BITS - 1 - target.leading_zeros())
            .unwrap_or(u8::MAX)
            .min(INDEX_MAX_BITS)
            .min(prefix_len);
        if bits == 0 {
            return Self::default();
        }
        let slots = 1usize << bits;
        let mut starts = vec![0usize; slots + 1];
        for group in groups {
            starts[group.network.index_slot(bits) + 1] += 1;
        }
        for slot in 0..slots {
            starts[slot + 1] += starts[slot];
        }
        Self { bits, starts }
    }

    #[inline]
    fn lookup<N: IndexedNetwork>(&self, bucket: &[VrpGroup<N>], network: N) -> Option<usize> {
        if bucket.len() == 1 {
            return (bucket[0].network == network).then_some(0);
        }
        if self.starts.is_empty() {
            return bucket
                .binary_search_by_key(&network, |group| group.network)
                .ok();
        }
        let slot = network.index_slot(self.bits);
        let (lo, hi) = (self.starts[slot], self.starts[slot + 1]);
        if lo == hi {
            return None;
        }
        bucket[lo..hi]
            .binary_search_by_key(&network, |group| group.network)
            .ok()
            .map(|index| lo + index)
    }
}

/// One effective VRP that covers a route prefix.
///
/// Duplicate `(network, prefix_len, origin_asn)` authorizations are collapsed
/// by [`VrpTable`] and the greatest `max_len` is retained, so every returned
/// row is the effective authorization used by origin validation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoveringVrp {
    /// Canonical VRP network address.
    pub prefix: IpAddr,
    /// VRP prefix length.
    pub prefix_len: u8,
    /// Greatest effective maximum prefix length for this prefix and origin.
    pub max_len: u8,
    /// Authorized origin AS number. AS0 rows remain visible for diagnostics.
    pub origin_asn: u32,
    /// Whether this row matches the queried origin ASN and route length:
    /// true when the row's origin equals the queried nonzero ASN and the route
    /// length is at most `max_len`.
    pub authorizes: bool,
}

/// Bounded covering-VRP diagnostic result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoveringVrps {
    /// Deterministically ordered effective covering VRPs.
    pub rows: Vec<CoveringVrp>,
    /// Effective covering rows omitted by the bound.
    pub omitted: u64,
}

/// Maximum number of rows [`VrpTable::covering_vrps`] returns; larger
/// `limit` values are clamped to this bound.
pub const MAX_COVERING_VRPS: usize = 256;

/// A single Validated ROA Payload entry from an RPKI cache.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct VrpEntry {
    /// Network address (IPv4 or IPv6). Host bits are cleared when the entry is
    /// added to a [`VrpTable`].
    pub prefix: IpAddr,
    /// Prefix length of the ROA in bits. [`VrpTable::new`] skips IPv4 entries
    /// above 32 and IPv6 entries above 128.
    pub prefix_len: u8,
    /// Maximum prefix length authorized by the ROA in bits. [`VrpTable::new`]
    /// does not check it; a value above the family width acts like that width.
    pub max_len: u8,
    /// Authorized origin AS number. A VRP with AS 0 never matches a route
    /// (RFC 6811 §2), but remains visible in covering-VRP rows.
    pub origin_asn: u32,
}

impl PartialOrd for VrpEntry {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// Orders by address family (IPv4 before IPv6), address bytes, `prefix_len`,
/// `max_len`, then `origin_asn`.
impl Ord for VrpEntry {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        // Sort by address family, then address bytes, then prefix_len, max_len, origin_asn
        fn addr_sort_key(addr: &IpAddr) -> (u8, [u8; 16]) {
            match addr {
                IpAddr::V4(v4) => {
                    let mut buf = [0u8; 16];
                    buf[..4].copy_from_slice(&v4.octets());
                    (4, buf)
                }
                IpAddr::V6(v6) => (6, v6.octets()),
            }
        }
        let (af_a, bytes_a) = addr_sort_key(&self.prefix);
        let (af_b, bytes_b) = addr_sort_key(&other.prefix);
        af_a.cmp(&af_b)
            .then(bytes_a.cmp(&bytes_b))
            .then(self.prefix_len.cmp(&other.prefix_len))
            .then(self.max_len.cmp(&other.max_len))
            .then(self.origin_asn.cmp(&other.origin_asn))
    }
}

/// Mask an IPv4 address to its leading `len` bits (`len <= 32`).
impl VrpEntry {
    /// This entry with host bits cleared, as validation reads it. RTR v1
    /// accepts Prefix PDUs with host bits set; keying a cache's records by
    /// the canonical prefix keeps a withdrawal from missing its
    /// announcement over the same network.
    pub(crate) fn canonical(self) -> Self {
        let prefix = match self.prefix {
            IpAddr::V4(addr) if self.prefix_len <= 32 => {
                IpAddr::V4(Ipv4Addr::from(mask_v4(addr, self.prefix_len)))
            }
            IpAddr::V6(addr) if self.prefix_len <= 128 => {
                IpAddr::V6(Ipv6Addr::from(mask_v6(addr, self.prefix_len)))
            }
            other => other,
        };
        Self { prefix, ..self }
    }
}

fn mask_v4(addr: Ipv4Addr, len: u8) -> u32 {
    let bits = u32::from(addr);
    if len == 0 {
        0
    } else {
        bits & (u32::MAX << (32 - len))
    }
}

/// Mask an IPv6 address to its leading `len` bits (`len <= 128`).
fn mask_v6(addr: Ipv6Addr, len: u8) -> u128 {
    let bits = u128::from(addr);
    if len == 0 {
        0
    } else {
        bits & (u128::MAX << (128 - len))
    }
}

/// Immutable VRP table for fast RFC 6811 origin validation.
///
/// Built once from a set of entries, then shared via `Arc`. Storage is a
/// family-split, prefix-length-bucketed index (see the module docs); `v4` has 33
/// buckets (lengths `0..=32`), `v6` has 129 (`0..=128`), each sorted by network.
/// `v4_count`/`v6_count` are the exact-deduped counts of valid *input* entries
/// (the source for the `rpki_vrp_count` metric), taken before host-bit masking
/// and duplicate-origin compression; they are tracked separately from the
/// index, which compresses duplicate authorizations.
pub struct VrpTable {
    version: u64,
    v4_count: usize,
    v6_count: usize,
    v4: Vec<Vec<VrpGroup<u32>>>,
    v6: Vec<Vec<VrpGroup<u128>>>,
    v4_index: Vec<BucketIndex>,
    v6_index: Vec<BucketIndex>,
    v4_lengths: Vec<u8>,
    v6_lengths: Vec<u8>,
}

#[cfg(test)]
thread_local! {
    /// Auth entries read by `validate`'s per-group probe and by
    /// `covering_vrps`'s row walk, for the O(log N + limit) work-count
    /// test. Linear scans read one per visited auth; the binary-search
    /// probe reads one per matching group at most.
    pub(crate) static AUTH_SCAN_VISITS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// True when the group's auths authorize `origin_asn` for `route_len`.
/// Auths are ascending by origin ASN and compressed to one entry per
/// origin (RFC 6482 duplicate collapse), so one binary search per
/// matching group finds the origin and only its max-length needs
/// checking. Reads one auth per matching group, not one per entry.
fn group_authorizes(group: &VrpGroup<impl Copy>, origin_asn: u32, route_len: u8) -> bool {
    if let [auth] = group.auths.as_slice() {
        #[cfg(test)]
        AUTH_SCAN_VISITS.with(|visits| visits.set(visits.get() + 1));
        return auth.origin_asn == origin_asn && route_len <= auth.max_len;
    }
    group
        .auths
        .binary_search_by_key(&origin_asn, |auth| {
            #[cfg(test)]
            AUTH_SCAN_VISITS.with(|visits| visits.set(visits.get() + 1));
            auth.origin_asn
        })
        .is_ok_and(|index| route_len <= group.auths[index].max_len)
}

/// Compress sorted `(asn, max_len)` pairs for one network into `VrpAuth`s,
/// collapsing duplicate origin ASNs to the largest `max_len` (RFC 6482: a
/// shorter duplicate maxLength grants no additional authorization).
fn compress_auths(sorted: &[(u32, u8)]) -> SmallVec<[VrpAuth; 1]> {
    let mut auths: SmallVec<[VrpAuth; 1]> = SmallVec::new();
    for &(origin_asn, max_len) in sorted {
        if let Some(last) = auths.last_mut()
            && last.origin_asn == origin_asn
        {
            last.max_len = last.max_len.max(max_len);
        } else {
            auths.push(VrpAuth {
                origin_asn,
                max_len,
            });
        }
    }
    auths
}

/// Build one family's buckets from `(prefix_len, network, asn, max_len)` items.
/// Sorts `items` ascending so each `(len, network)` run is contiguous (and
/// network-ordered within its bucket), then groups and compresses each run.
fn build_buckets<N: Copy + PartialEq>(
    n_buckets: usize,
    mut items: Vec<(u8, N, u32, u8)>,
) -> Vec<Vec<VrpGroup<N>>>
where
    (u8, N, u32, u8): Ord,
{
    items.sort_unstable();
    let mut buckets: Vec<Vec<VrpGroup<N>>> = vec![Vec::new(); n_buckets];
    let mut i = 0;
    while i < items.len() {
        let (len, network, ..) = items[i];
        let start = i;
        while i < items.len() && items[i].0 == len && items[i].1 == network {
            i += 1;
        }
        let pairs: SmallVec<[(u32, u8); 1]> =
            items[start..i].iter().map(|&(_, _, a, m)| (a, m)).collect();
        buckets[len as usize].push(VrpGroup {
            network,
            auths: compress_auths(&pairs),
        });
    }
    buckets
}

fn build_indices<N: IndexedNetwork>(buckets: &[Vec<VrpGroup<N>>]) -> Vec<BucketIndex> {
    buckets
        .iter()
        .enumerate()
        .map(|(len, bucket)| {
            BucketIndex::build(
                bucket,
                u8::try_from(len).expect("VRP bucket count fits in u8"),
            )
        })
        .collect()
}

fn build_lengths<N>(buckets: &[Vec<VrpGroup<N>>]) -> Vec<u8> {
    buckets
        .iter()
        .enumerate()
        .filter(|(_, bucket)| !bucket.is_empty())
        .map(|(len, _)| u8::try_from(len).expect("VRP bucket count fits in u8"))
        .collect()
}

impl VrpTable {
    /// Build a new VRP table from a set of entries.
    ///
    /// Valid entries are sorted and exact-deduplicated for the count metrics;
    /// malformed entries (`prefix_len > 32` for IPv4 / `> 128` for IPv6) are
    /// skipped and not counted so bucket indexing cannot panic. Host bits in
    /// `prefix` are masked off before indexing. The index then compresses
    /// duplicate origin ASNs per network to the largest `max_len`; `max_len`
    /// itself is not range-checked.
    #[must_use]
    pub fn new(mut entries: Vec<VrpEntry>) -> Self {
        entries.sort();
        entries.dedup();

        let version = vrp_list::next_table_version();
        let mut v4_items: Vec<(u8, u32, u32, u8)> = Vec::new();
        let mut v6_items: Vec<(u8, u128, u32, u8)> = Vec::new();
        for e in entries {
            match e.prefix {
                IpAddr::V4(addr) if e.prefix_len <= 32 => {
                    v4_items.push((
                        e.prefix_len,
                        mask_v4(addr, e.prefix_len),
                        e.origin_asn,
                        e.max_len,
                    ));
                }
                IpAddr::V6(addr) if e.prefix_len <= 128 => {
                    v6_items.push((
                        e.prefix_len,
                        mask_v6(addr, e.prefix_len),
                        e.origin_asn,
                        e.max_len,
                    ));
                }
                _ => {} // malformed prefix length — skip
            }
        }

        let v4_count = v4_items.len();
        let v6_count = v6_items.len();
        let v4 = build_buckets(33, v4_items);
        let v4_index = build_indices(&v4);
        let v6 = build_buckets(129, v6_items);
        let v6_index = build_indices(&v6);
        let v4_lengths = build_lengths(&v4);
        let v6_lengths = build_lengths(&v6);
        Self {
            version,
            v4_count,
            v6_count,
            v4,
            v6,
            v4_index,
            v6_index,
            v4_lengths,
            v6_lengths,
        }
    }

    /// Validate a route prefix + origin ASN per RFC 6811 §2.
    ///
    /// A VRP *covers* the route when its prefix contains the route prefix
    /// (network containment, `vrp.prefix_len <= route_len`). `max_len` does
    /// **not** affect coverage — it only gates the `Valid` decision.
    ///
    /// 1. No covering VRP → `NotFound`.
    /// 2. A covering VRP with matching non-zero `origin_asn` and
    ///    `route_len <= max_len` → `Valid` (RFC 6811 §2: no route can be
    ///    matched by a VRP whose ASN is zero).
    /// 3. Covering VRP(s) exist but none yields `Valid` — wrong `origin_asn`,
    ///    `origin_asn == 0`, or the route is more specific than every covering
    ///    VRP's `max_len` → `Invalid` (NOT `NotFound`).
    ///
    /// Walks ancestor lengths `0..=route_len`, binary-searching one bucket per
    /// length; a bucket hit is itself the containment proof (mask + exact network
    /// match).
    #[must_use]
    pub fn validate(&self, prefix: &Prefix, origin_asn: u32) -> RpkiValidation {
        self.validate_origin(prefix, Some(origin_asn))
    }

    /// Validate a route prefix with an optional RFC 6811 §2 origin ASN.
    ///
    /// Returns `NotFound` if no VRP covers the prefix, `Valid` if a covering
    /// VRP matches a nonzero origin ASN and `max_len`, and `Invalid` otherwise.
    ///
    /// When `origin_asn` is `None` (RFC 6811 §2 origin `NONE`, e.g., a path
    /// whose final segment is an `AS_SET`) or `Some(0)` (RFC 6811 §2: no
    /// route can be matched by a VRP whose ASN is zero), no VRP can authorize
    /// the route: any covering VRP yields `Invalid`, and the absence of any
    /// covering VRP yields `NotFound`.
    #[must_use]
    pub fn validate_origin(&self, prefix: &Prefix, origin_asn: Option<u32>) -> RpkiValidation {
        let authorizing_asn = origin_asn.filter(|&asn| asn != 0);
        let mut has_covering = false;
        match prefix {
            Prefix::V4(v4) => {
                let addr = v4.addr;
                let route_len = v4.len.min(32);
                for &len in &self.v4_lengths {
                    if len > route_len {
                        break;
                    }
                    let network = mask_v4(addr, len);
                    let bucket = &self.v4[len as usize];
                    if let Some(idx) = self.v4_index[len as usize].lookup(bucket, network) {
                        has_covering = true;
                        let Some(asn) = authorizing_asn else {
                            return RpkiValidation::Invalid;
                        };
                        if group_authorizes(&bucket[idx], asn, v4.len) {
                            return RpkiValidation::Valid;
                        }
                    }
                }
            }
            Prefix::V6(v6) => {
                let addr = v6.addr;
                let route_len = v6.len.min(128);
                for &len in &self.v6_lengths {
                    if len > route_len {
                        break;
                    }
                    let network = mask_v6(addr, len);
                    let bucket = &self.v6[len as usize];
                    if let Some(idx) = self.v6_index[len as usize].lookup(bucket, network) {
                        has_covering = true;
                        let Some(asn) = authorizing_asn else {
                            return RpkiValidation::Invalid;
                        };
                        if group_authorizes(&bucket[idx], asn, v6.len) {
                            return RpkiValidation::Valid;
                        }
                    }
                }
            }
        }

        if has_covering {
            RpkiValidation::Invalid
        } else {
            RpkiValidation::NotFound
        }
    }

    /// Return a bounded, deterministic view of effective VRPs covering a route.
    ///
    /// Authorizing rows are retained first in descending prefix-length order.
    /// Remaining rows follow in descending prefix-length and ascending-ASN
    /// order. `limit` is capped at [`MAX_COVERING_VRPS`], so at most that many
    /// rows are returned and `omitted` counts the rest. AS0 rows remain visible
    /// but never authorize a route; with `origin_asn` zero no row authorizes.
    #[must_use]
    pub fn covering_vrps(&self, prefix: &Prefix, origin_asn: u32, limit: usize) -> CoveringVrps {
        let limit = limit.min(MAX_COVERING_VRPS);
        let mut rows = Vec::with_capacity(limit);
        let mut total = 0_u64;

        macro_rules! visit_family {
            ($route:expr, $buckets:expr, $indices:expr, $lengths:expr, $mask:ident, $addr:ident) => {{
                let route_len = $route.len;
                let family_max =
                    u8::try_from($buckets.len() - 1).expect("VRP family bucket count fits in u8");
                let search_len = route_len.min(family_max);

                // There is at most one effective matching-origin row per
                // ancestor prefix. Retain every authorizer before considering
                // non-authorizers; IPv6 therefore has at most 129 of them.
                for &len in $lengths.iter().rev().filter(|&&len| len <= search_len) {
                    let network = $mask($route.addr, len);
                    let bucket = &$buckets[len as usize];
                    if let Some(index) = $indices[len as usize].lookup(bucket, network) {
                        let group = &bucket[index];
                        if origin_asn != 0
                            && let Ok(auth_index) = group
                                .auths
                                .binary_search_by_key(&origin_asn, |auth| auth.origin_asn)
                            && route_len <= group.auths[auth_index].max_len
                        {
                            let auth = &group.auths[auth_index];
                            total += 1;
                            if rows.len() < limit {
                                rows.push(CoveringVrp {
                                    prefix: IpAddr::$addr(group.network.into()),
                                    prefix_len: len,
                                    max_len: auth.max_len,
                                    origin_asn: auth.origin_asn,
                                    authorizes: true,
                                });
                            }
                        }
                    }
                }

                // Auth vectors are already ascending by ASN and compressed to
                // their greatest maxLength. Walking prefix lengths downward
                // supplies the remaining deterministic ordering without a
                // collect-all/sort-all path.
                for &len in $lengths.iter().rev().filter(|&&len| len <= search_len) {
                    let network = $mask($route.addr, len);
                    let bucket = &$buckets[len as usize];
                    if let Some(index) = $indices[len as usize].lookup(bucket, network) {
                        let group = &bucket[index];
                        // One entry per origin (compression), and the first
                        // pass already counted the group's authorizer when it
                        // authorizes this route; the second pass must not
                        // count it again.
                        let authorizer_index = (origin_asn != 0)
                            .then(|| {
                                group
                                    .auths
                                    .binary_search_by_key(&origin_asn, |auth| auth.origin_asn)
                                    .ok()
                            })
                            .flatten()
                            .filter(|&index| route_len <= group.auths[index].max_len);
                        for (auth_index, auth) in group.auths.iter().enumerate() {
                            #[cfg(test)]
                            AUTH_SCAN_VISITS.with(|visits| visits.set(visits.get() + 1));
                            if Some(auth_index) == authorizer_index {
                                continue;
                            }
                            if rows.len() < limit {
                                total += 1;
                                rows.push(CoveringVrp {
                                    prefix: IpAddr::$addr(group.network.into()),
                                    prefix_len: len,
                                    max_len: auth.max_len,
                                    origin_asn: auth.origin_asn,
                                    authorizes: false,
                                });
                            } else {
                                // Row set full: this group's remainder adds
                                // to `total` in bulk, and every later group
                                // is bulk-counted the same way — no
                                // per-entry reads after the limit.
                                let remain = group.auths.len()
                                    - auth_index
                                    - usize::from(authorizer_index.is_some_and(|i| i > auth_index));
                                total += remain as u64;
                                break;
                            }
                        }
                    }
                }
            }};
        }

        match prefix {
            Prefix::V4(route) => {
                visit_family!(route, self.v4, self.v4_index, self.v4_lengths, mask_v4, V4);
            }
            Prefix::V6(route) => {
                visit_family!(route, self.v6, self.v6_index, self.v6_lengths, mask_v6, V6);
            }
        }

        CoveringVrps {
            rows,
            omitted: total.saturating_sub(limit as u64),
        }
    }

    /// Total number of exact-deduped valid input entries (malformed entries
    /// are not counted and duplicate origin ASNs are not compressed).
    #[must_use]
    pub fn len(&self) -> usize {
        self.v4_count + self.v6_count
    }

    /// Whether the table has no valid VRP entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.v4_count == 0 && self.v6_count == 0
    }

    /// Number of exact-deduped valid IPv4 input entries.
    #[must_use]
    pub fn v4_count(&self) -> usize {
        self.v4_count
    }

    /// Number of exact-deduped valid IPv6 input entries.
    #[must_use]
    pub fn v6_count(&self) -> usize {
        self.v6_count
    }
}

impl std::fmt::Debug for VrpTable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VrpTable")
            .field("v4_count", &self.v4_count)
            .field("v6_count", &self.v6_count)
            .field("version", &self.version)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use rustbgpd_wire::{Ipv4Prefix, Ipv6Prefix};

    use super::*;

    fn v4_vrp(addr: Ipv4Addr, prefix_len: u8, max_len: u8, asn: u32) -> VrpEntry {
        VrpEntry {
            prefix: IpAddr::V4(addr),
            prefix_len,
            max_len,
            origin_asn: asn,
        }
    }

    fn v6_vrp(addr: Ipv6Addr, prefix_len: u8, max_len: u8, asn: u32) -> VrpEntry {
        VrpEntry {
            prefix: IpAddr::V6(addr),
            prefix_len,
            max_len,
            origin_asn: asn,
        }
    }

    fn v4_prefix(addr: Ipv4Addr, len: u8) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(addr, len))
    }

    fn v6_prefix(addr: Ipv6Addr, len: u8) -> Prefix {
        Prefix::V6(Ipv6Prefix::new(addr, len))
    }

    // ── Basic validation ─────────────────────────────────────────

    #[test]
    fn exact_match_valid() {
        let table = VrpTable::new(vec![v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001)]);
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 0, 0), 24), 65001),
            RpkiValidation::Valid
        );
    }

    #[test]
    fn rfc_family_vrp_compares_all_four_origin_octets() {
        let addr = Ipv4Addr::new(192, 0, 2, 0);
        let prefix = v4_prefix(addr, 24);
        let table = VrpTable::new(vec![v4_vrp(addr, 24, 24, 0x0001_fde9)]);
        assert_eq!(table.validate(&prefix, 0x0001_fde9), RpkiValidation::Valid);
        assert_eq!(table.validate(&prefix, 0xfde9), RpkiValidation::Invalid);
    }

    #[test]
    fn exact_match_origin_mismatch_invalid() {
        let table = VrpTable::new(vec![v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001)]);
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 0, 0), 24), 65002),
            RpkiValidation::Invalid
        );
    }

    #[test]
    fn no_coverage_not_found() {
        let table = VrpTable::new(vec![v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001)]);
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(192, 168, 0, 0), 24), 65001),
            RpkiValidation::NotFound
        );
    }

    #[test]
    fn empty_table_not_found() {
        let table = VrpTable::new(vec![]);
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 0, 0), 24), 65001),
            RpkiValidation::NotFound
        );
    }

    // ── Max-length coverage ──────────────────────────────────────

    #[test]
    fn max_len_covers_more_specific() {
        // VRP: 10.0.0.0/16 max_len=24 AS65001
        let table = VrpTable::new(vec![v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 16, 24, 65001)]);
        // /24 within max_len → Valid
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 1, 0), 24), 65001),
            RpkiValidation::Valid
        );
    }

    #[test]
    fn max_len_exceeded_invalid() {
        // VRP: 10.0.0.0/16 max_len=24 AS65001
        let table = VrpTable::new(vec![v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 16, 24, 65001)]);
        // /25 exceeds max_len=24 but IS covered by 10.0.0.0/16 → Invalid, not
        // NotFound (RFC 6811 §2: a covering VRP exists, none yields Valid). Even
        // the authorized origin AS65001 may not announce more specific than
        // max_len.
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 1, 0), 25), 65001),
            RpkiValidation::Invalid
        );
        // A different origin on the same over-specific covered route is likewise
        // Invalid (covered, no Valid).
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 1, 0), 25), 65999),
            RpkiValidation::Invalid
        );
    }

    #[test]
    fn ancestor_valid_beats_specific_mismatch() {
        // The most-specific covering VRP fails (wrong ASN), but a less-specific
        // covering VRP authorizes the route → Valid. RFC 6811: ANY covering VRP
        // that matches makes the route Valid, not only the most specific — this
        // is why origin validation needs every covering ancestor, not LPM.
        let table = VrpTable::new(vec![
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65002), // specific, wrong ASN
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 8, 24, 65001),  // general, right ASN
        ]);
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 0, 0), 24), 65001),
            RpkiValidation::Valid
        );
    }

    #[test]
    fn max_len_exact_boundary() {
        // VRP: 10.0.0.0/16 max_len=24 AS65001
        let table = VrpTable::new(vec![v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 16, 24, 65001)]);
        // /16 within max_len → Valid (route len == VRP prefix len)
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 0, 0), 16), 65001),
            RpkiValidation::Valid
        );
    }

    // ── Multiple VRPs ────────────────────────────────────────────

    #[test]
    fn multiple_vrps_any_match_valid() {
        // Two VRPs cover 10.0.0.0/24: AS65001 and AS65002
        let table = VrpTable::new(vec![
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001),
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65002),
        ]);
        // AS65002 matches one VRP → Valid
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 0, 0), 24), 65002),
            RpkiValidation::Valid
        );
    }

    #[test]
    fn multiple_vrps_none_match_invalid() {
        let table = VrpTable::new(vec![
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001),
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65002),
        ]);
        // AS65003 doesn't match any → Invalid (covering VRPs exist)
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 0, 0), 24), 65003),
            RpkiValidation::Invalid
        );
    }

    #[test]
    fn overlapping_vrps_different_max_len() {
        // VRP1: 10.0.0.0/16 max_len=20 AS65001
        // VRP2: 10.0.0.0/16 max_len=24 AS65002
        let table = VrpTable::new(vec![
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 16, 20, 65001),
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 16, 24, 65002),
        ]);
        // /24 route: both VRPs cover it by network containment. VRP2 authorizes
        // AS65002 up to max_len=24, so the /24 is within scope → Valid.
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 1, 0), 24), 65002),
            RpkiValidation::Valid
        );
        // Same /24 for AS65001: VRP1 covers and matches the ASN but only
        // authorizes up to max_len=20, so the /24 exceeds its scope; VRP2 covers
        // but is a different origin. Covered, none authorizes → Invalid.
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 1, 0), 24), 65001),
            RpkiValidation::Invalid
        );
    }

    // ── IPv6 ─────────────────────────────────────────────────────

    #[test]
    fn ipv6_exact_match_valid() {
        let table = VrpTable::new(vec![v6_vrp("2001:db8::".parse().unwrap(), 32, 48, 65001)]);
        assert_eq!(
            table.validate(&v6_prefix("2001:db8:1::".parse().unwrap(), 48), 65001),
            RpkiValidation::Valid
        );
    }

    #[test]
    fn ipv6_origin_mismatch_invalid() {
        let table = VrpTable::new(vec![v6_vrp("2001:db8::".parse().unwrap(), 32, 48, 65001)]);
        assert_eq!(
            table.validate(&v6_prefix("2001:db8:1::".parse().unwrap(), 48), 65002),
            RpkiValidation::Invalid
        );
    }

    #[test]
    fn ipv6_no_coverage() {
        let table = VrpTable::new(vec![v6_vrp("2001:db8::".parse().unwrap(), 32, 48, 65001)]);
        assert_eq!(
            table.validate(&v6_prefix("2001:db9::".parse().unwrap(), 32), 65001),
            RpkiValidation::NotFound
        );
    }

    #[test]
    fn ipv6_host_route_max_len() {
        // VRP covers /48 with max_len=128 — a /128 host route matches (the v6
        // shift-by-128 boundary in the masking helper must not misbehave).
        let table = VrpTable::new(vec![v6_vrp(
            "2001:db8:1::".parse().unwrap(),
            48,
            128,
            65001,
        )]);
        assert_eq!(
            table.validate(&v6_prefix("2001:db8:1::1".parse().unwrap(), 128), 65001),
            RpkiValidation::Valid
        );
    }

    #[test]
    fn ipv6_max_len_exceeded_invalid() {
        // Mirror of the v4 max-len fix on v6: /64 covered by /32 max_len=48 → Invalid.
        let table = VrpTable::new(vec![v6_vrp("2001:db8::".parse().unwrap(), 32, 48, 65001)]);
        assert_eq!(
            table.validate(&v6_prefix("2001:db8:1::".parse().unwrap(), 64), 65001),
            RpkiValidation::Invalid
        );
    }

    // ── Mixed IPv4 + IPv6 ────────────────────────────────────────

    #[test]
    fn mixed_table_validates_correct_family() {
        let table = VrpTable::new(vec![
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001),
            v6_vrp("2001:db8::".parse().unwrap(), 32, 48, 65002),
        ]);
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 0, 0), 24), 65001),
            RpkiValidation::Valid
        );
        assert_eq!(
            table.validate(&v6_prefix("2001:db8:1::".parse().unwrap(), 48), 65002),
            RpkiValidation::Valid
        );
        // Same family, wrong origin: covered but unauthorized.
        assert_eq!(
            table.validate(&v6_prefix("2001:db8:1::".parse().unwrap(), 48), 65001),
            RpkiValidation::Invalid
        );

        // A VRP in one family never covers a route in the other.
        let v4_only = VrpTable::new(vec![v4_vrp(Ipv4Addr::new(198, 51, 100, 0), 24, 24, 64_496)]);
        let v6_only = VrpTable::new(vec![v6_vrp("2001:db8::".parse().unwrap(), 32, 32, 64_497)]);
        assert_eq!(
            v4_only.validate(&v6_prefix("2001:db8::".parse().unwrap(), 32), 64_496),
            RpkiValidation::NotFound
        );
        assert_eq!(
            v6_only.validate(&v4_prefix(Ipv4Addr::new(198, 51, 100, 0), 24), 64_497),
            RpkiValidation::NotFound
        );
    }

    // ── Binary-search validation and bulk-tail work counts ──────

    /// The auth-entry read count must be O(log N + limit), not one read
    /// per stored origin: one group under the route's covering prefix
    /// carries 100,000 distinct origins. `validate` reads one auth per
    /// binary-search probe step; `covering_vrps` reads one auth per
    /// row-walked or skipped entry while the bounded row set fills, then
    /// one bulk count per group. Red proof: with the parent's linear
    /// scans restored behind the same counter, `validate` reads ~50,000
    /// entries (half, the scan stops at the matching origin) and
    /// `covering_vrps` reads all 100,001 (log kept in the work notes).
    #[test]
    fn validate_and_covering_vrps_visit_o_log_n_plus_limit_auths() {
        let entries: Vec<_> = (1..=100_000u32)
            .map(|asn| v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 8, 32, asn))
            .collect();
        let table = VrpTable::new(entries);
        let route = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 2, 3), 24));

        AUTH_SCAN_VISITS.with(|visits| visits.set(0));
        let verdict = table.validate(&route, 50_000);
        assert_eq!(verdict, RpkiValidation::Valid);
        let validate_visits = AUTH_SCAN_VISITS.with(std::cell::Cell::get);
        // ce_log2(100,001) probe-key reads for the one matching group.
        assert!(
            validate_visits <= 20,
            "validate read {validate_visits} auths for one matching group"
        );

        AUTH_SCAN_VISITS.with(|visits| visits.set(0));
        let covered = table.covering_vrps(&route, 50_000, 256);
        let covering_visits = AUTH_SCAN_VISITS.with(std::cell::Cell::get);
        assert_eq!(covered.rows.len(), 256);
        // Total rows: the one authorizer plus 99,999 non-authorizers.
        assert_eq!(covered.omitted, 100_000 - 256);
        // Loop 1 probes ~17 keys; loop 2 walks one entry per row until
        // the set fills (256), then one bulk count per remaining group.
        assert!(
            covering_visits <= 20 + 256 + 2,
            "covering_vrps read {covering_visits} auths; the tail must be bulk-counted"
        );
    }

    /// The row-walk shape is unchanged: descending prefix length,
    /// ascending ASN inside a group, the authorizer first when it
    /// authorizes, and `omitted` counts everything the bounded row set
    /// left out.
    #[test]
    fn covering_vrps_rows_stay_deterministic_after_the_bulk_tail() {
        let entries = vec![
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 8, 32, 65001),
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 8, 32, 65002),
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 8, 24, 65003),
            v4_vrp(Ipv4Addr::new(10, 1, 0, 0), 16, 24, 65004),
        ];
        let table = VrpTable::new(entries);
        let route = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 2, 3), 24));
        // The authorizer opens the row set. Remaining rows follow in
        // descending prefix-length order, so the /16 group's 65004 comes
        // before the /8's remaining 65002 and 65003 (65003 stays a
        // non-authorizer: its max_len of 24 is below the route length).
        let covered = table.covering_vrps(&route, 65001, 8);
        assert_eq!(covered.omitted, 0);
        let origins: Vec<u32> = covered.rows.iter().map(|row| row.origin_asn).collect();
        assert_eq!(origins, vec![65001, 65004, 65002, 65003]);
        assert!(covered.rows[0].authorizes);
        assert!(!covered.rows[1].authorizes);
        assert!(!covered.rows[2].authorizes);
        assert_eq!(covered.rows[1].prefix_len, 16);
        assert_eq!(covered.rows[2].prefix_len, 8);
    }

    /// The pre-change linear scans, reimplemented verbatim as references
    /// for the differential test. They read one auth per visited entry,
    /// by design.
    fn linear_validate(table: &VrpTable, prefix: &Prefix, origin_asn: u32) -> RpkiValidation {
        let mut has_covering = false;
        match prefix {
            Prefix::V4(v4) => {
                let route_len = v4.len.min(32);
                for len in 0..=route_len {
                    let network = mask_v4(v4.addr, len);
                    let bucket = &table.v4[len as usize];
                    if let Ok(idx) = bucket.binary_search_by_key(&network, |g| g.network) {
                        has_covering = true;
                        if origin_asn != 0
                            && bucket[idx]
                                .auths
                                .iter()
                                .any(|a| a.origin_asn == origin_asn && v4.len <= a.max_len)
                        {
                            return RpkiValidation::Valid;
                        }
                    }
                }
            }
            Prefix::V6(v6) => {
                let route_len = v6.len.min(128);
                for len in 0..=route_len {
                    let network = mask_v6(v6.addr, len);
                    let bucket = &table.v6[len as usize];
                    if let Ok(idx) = bucket.binary_search_by_key(&network, |g| g.network) {
                        has_covering = true;
                        if origin_asn != 0
                            && bucket[idx]
                                .auths
                                .iter()
                                .any(|a| a.origin_asn == origin_asn && v6.len <= a.max_len)
                        {
                            return RpkiValidation::Valid;
                        }
                    }
                }
            }
        }
        if has_covering {
            RpkiValidation::Invalid
        } else {
            RpkiValidation::NotFound
        }
    }

    /// The old two-pass walk for the v4 family: authorizers while
    /// descending prefix lengths, then every non-authorizing auth.
    fn linear_covering_v4(
        table: &VrpTable,
        route: Ipv4Prefix,
        origin_asn: u32,
        limit: usize,
    ) -> CoveringVrps {
        let limit = limit.min(MAX_COVERING_VRPS);
        let route_len = route.len;
        let mut rows = Vec::with_capacity(limit);
        let mut total = 0_u64;
        for len in (0..=route_len).rev() {
            let network = mask_v4(route.addr, len);
            let bucket = &table.v4[len as usize];
            if let Ok(index) = bucket.binary_search_by_key(&network, |group| group.network) {
                let group = &bucket[index];
                if origin_asn != 0
                    && let Ok(auth_index) = group
                        .auths
                        .binary_search_by_key(&origin_asn, |auth| auth.origin_asn)
                    && route_len <= group.auths[auth_index].max_len
                {
                    let auth = &group.auths[auth_index];
                    total += 1;
                    if rows.len() < limit {
                        rows.push(CoveringVrp {
                            prefix: IpAddr::V4(group.network.into()),
                            prefix_len: len,
                            max_len: auth.max_len,
                            origin_asn: auth.origin_asn,
                            authorizes: true,
                        });
                    }
                }
            }
        }
        for len in (0..=route_len).rev() {
            let network = mask_v4(route.addr, len);
            let bucket = &table.v4[len as usize];
            if let Ok(index) = bucket.binary_search_by_key(&network, |group| group.network) {
                let group = &bucket[index];
                for auth in &group.auths {
                    let authorizes = origin_asn != 0
                        && auth.origin_asn == origin_asn
                        && route_len <= auth.max_len;
                    if authorizes {
                        continue;
                    }
                    total += 1;
                    if rows.len() < limit {
                        rows.push(CoveringVrp {
                            prefix: IpAddr::V4(group.network.into()),
                            prefix_len: len,
                            max_len: auth.max_len,
                            origin_asn: auth.origin_asn,
                            authorizes: false,
                        });
                    }
                }
            }
        }
        CoveringVrps {
            rows,
            omitted: total.saturating_sub(limit as u64),
        }
    }

    #[test]
    fn binary_search_validation_matches_the_linear_reference() {
        // Deterministic LCG keeps the test seedless and repeatable:
        // `next(None)` is a raw u32 draw; `next(Some(n))` is bounded by n
        // through the checked conversion the production code uses.
        let mut next = {
            let mut state = 0x5EED_1234_u64;
            move |bound: Option<u8>| -> u32 {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let draw = (state >> 33) as u32;
                match bound {
                    None => draw,
                    Some(limit) => u32::from(
                        u8::try_from(draw % u32::from(limit)).expect("bounded by the argument"),
                    ),
                }
            }
        };
        // Ensure the authorize and the non-authorize hits, and the AS0
        // origin (never authorizes) all get exercised.
        let draw_origin = |next: &mut dyn FnMut(Option<u8>) -> u32, tick: &mut u32| -> u32 {
            *tick += 1;
            match *tick % 12 {
                0 => 0,
                m if m % 4 == 0 => 64_512 + next(None) % 8,
                _ => 64_500 + next(None) % 90,
            }
        };
        // Randomized v4 tables with duplicate origins per ASN and, in
        // the third round pattern, an AS0 row that stays visible but
        // never authorizes. Verdicts and exact covering rows/omitted
        // must match the references everywhere.
        for round in 0..300u32 {
            let mut entries = Vec::new();
            for _ in 0..=next(Some(40)) {
                let asn = 64_512 + next(None) % 8;
                for _ in 0..=next(Some(3)) {
                    entries.push(v4_vrp(
                        Ipv4Addr::from((next(None) % 0x0100_0000) | 0x0A00_0000),
                        8 + u8::try_from(next(Some(9))).expect("bounded"),
                        8 + u8::try_from(next(Some(25))).expect("bounded"),
                        asn,
                    ));
                }
            }
            if round % 4 == 1 {
                entries.push(v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 8, 32, 0));
            }
            let table = VrpTable::new(entries);
            let mut tick = round * 60;
            for _ in 0..60 {
                let Prefix::V4(route) = Prefix::V4(Ipv4Prefix::new(
                    Ipv4Addr::from((next(None) % 0x0100_0000) | 0x0A00_0000),
                    8 + u8::try_from(next(Some(25))).expect("bounded"),
                )) else {
                    unreachable!("constructed v4");
                };
                let origin = draw_origin(&mut next, &mut tick);
                let got = table.validate(&Prefix::V4(route), origin);
                let want = linear_validate(&table, &Prefix::V4(route), origin);
                assert_eq!(got, want, "round {round}: verdict for {route:?} {origin}");
                let got = table.covering_vrps(&Prefix::V4(route), origin, 6);
                let want = linear_covering_v4(&table, route, origin, 6);
                assert_eq!(
                    (got.rows, got.omitted),
                    (want.rows, want.omitted),
                    "round {round}: covering rows for {route:?} {origin}"
                );
                let got = table.covering_vrps(&Prefix::V4(route), origin, 200);
                let want = linear_covering_v4(&table, route, origin, 200);
                assert_eq!(
                    (got.rows, got.omitted),
                    (want.rows, want.omitted),
                    "round {round}: wide limit covering for {route:?} {origin}"
                );
            }
        }
    }

    /// The v6 family's validate verdicts must match the linear reference
    /// too (the covering reference covers the v4 family only).
    #[test]
    fn binary_search_validation_matches_the_linear_reference_v6() {
        let mut next = {
            let mut state = 0x5EED_9876_u64;
            move |bound: Option<u8>| -> u32 {
                state = state
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                let draw = (state >> 33) as u32;
                match bound {
                    None => draw,
                    Some(limit) => u32::from(
                        u8::try_from(draw % u32::from(limit)).expect("bounded by the argument"),
                    ),
                }
            }
        };
        let v6_addr = |next: &mut dyn FnMut(Option<u8>) -> u32| {
            Ipv6Addr::new(
                0x2001,
                0xdb8,
                u16::try_from(next(None) % 0x1_0000).expect("bounded below 2^16"),
                u16::try_from(next(None) % 0x1_0000).expect("bounded below 2^16"),
                0,
                0,
                0,
                0,
            )
        };
        for round in 0..75 {
            let mut entries = Vec::new();
            for _ in 0..=next(Some(40)) {
                let asn = 64_512 + next(None) % 8;
                for _ in 0..=next(Some(3)) {
                    entries.push(v6_vrp(
                        v6_addr(&mut next),
                        32 + u8::try_from(next(Some(9))).expect("bounded"),
                        32 + u8::try_from(next(Some(25))).expect("bounded"),
                        asn,
                    ));
                }
            }
            let table = VrpTable::new(entries);
            for _ in 0..60 {
                let route = Prefix::V6(Ipv6Prefix::new(
                    v6_addr(&mut next),
                    32 + u8::try_from(next(Some(25))).expect("bounded"),
                ));
                let origin = if next(None) % 12 == 0 {
                    0
                } else if next(None) % 4 == 0 {
                    64_512 + next(None) % 8
                } else {
                    64_500 + next(None) % 90
                };
                let got = table.validate(&route, origin);
                let want = linear_validate(&table, &route, origin);
                assert_eq!(got, want, "round {round}: verdict for {route:?} {origin}");
            }
        }
    }

    // ── Constructor ──────────────────────────────────────────────

    #[test]
    fn deduplication() {
        let table = VrpTable::new(vec![
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001),
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001),
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001),
        ]);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn len_and_is_empty() {
        let empty = VrpTable::new(vec![]);
        assert!(empty.is_empty());
        assert_eq!(empty.len(), 0);

        let non_empty = VrpTable::new(vec![v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001)]);
        assert!(!non_empty.is_empty());
        assert_eq!(non_empty.len(), 1);
    }

    #[test]
    fn v4_v6_counts() {
        let table = VrpTable::new(vec![
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001),
            v4_vrp(Ipv4Addr::new(10, 1, 0, 0), 24, 24, 65001),
            v6_vrp("2001:db8::".parse().unwrap(), 32, 48, 65001),
        ]);
        assert_eq!(table.v4_count(), 2);
        assert_eq!(table.v6_count(), 1);
        assert_eq!(table.len(), 3);
    }

    // ── Prefix containment edge cases ────────────────────────────

    #[test]
    fn vrp_with_zero_prefix_len_covers_all() {
        let table = VrpTable::new(vec![v4_vrp(Ipv4Addr::UNSPECIFIED, 0, 32, 65001)]);
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(192, 168, 1, 0), 24), 65001),
            RpkiValidation::Valid
        );
    }

    #[test]
    fn host_route_max_len() {
        // VRP covers /24 with max_len=32 — a /32 host route should match
        let table = VrpTable::new(vec![v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 32, 65001)]);
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 0, 1), 32), 65001),
            RpkiValidation::Valid
        );
    }

    #[test]
    fn route_less_specific_than_vrp_not_covered() {
        // VRP: 10.0.0.0/24 — route 10.0.0.0/16 is NOT covered (VRP is more specific)
        let table = VrpTable::new(vec![v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65001)]);
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 0, 0), 16), 65001),
            RpkiValidation::NotFound
        );
    }

    // ── Address masking helper ───────────────────────────────────

    #[test]
    fn mask_v4_truncates_host_bits() {
        assert_eq!(
            mask_v4(Ipv4Addr::new(10, 0, 1, 5), 16),
            u32::from(Ipv4Addr::new(10, 0, 0, 0))
        );
        assert_eq!(
            mask_v4(Ipv4Addr::new(10, 0, 1, 0), 24),
            u32::from(Ipv4Addr::new(10, 0, 1, 0))
        );
        // /0 masks to 0; /32 keeps every bit (shift-boundary guards).
        assert_eq!(mask_v4(Ipv4Addr::new(192, 168, 1, 1), 0), 0);
        assert_eq!(
            mask_v4(Ipv4Addr::new(192, 168, 1, 1), 32),
            u32::from(Ipv4Addr::new(192, 168, 1, 1))
        );
    }

    #[test]
    fn mask_v6_truncates_host_bits() {
        let a: Ipv6Addr = "2001:db8:1::1".parse().unwrap();
        assert_eq!(
            mask_v6(a, 32),
            u128::from("2001:db8::".parse::<Ipv6Addr>().unwrap())
        );
        assert_eq!(mask_v6(a, 0), 0);
        assert_eq!(mask_v6(a, 128), u128::from(a));
    }

    // ── Index build behavior ─────────────────────────────────────

    #[test]
    fn maxlen_compression_keeps_largest() {
        // Two distinct deduped VRPs for the same network + origin differ only in
        // max_len. The index compresses them to the largest max_len, but the
        // count metric still reflects the deduped *input* (2), not the 1 auth.
        let table = VrpTable::new(vec![
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 16, 24, 65001),
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 16, 20, 65001),
        ]);
        assert_eq!(table.v4_count(), 2);
        // /24 is within the largest (24) max_len → Valid.
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 1, 0), 24), 65001),
            RpkiValidation::Valid
        );
    }

    #[test]
    fn malformed_prefix_len_skipped() {
        // prefix_len beyond the family width is dropped (no panic) and not counted.
        let table = VrpTable::new(vec![
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 33, 33, 65001),
            v6_vrp("2001:db8::".parse().unwrap(), 129, 129, 65002),
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 24, 24, 65003), // valid, kept
        ]);
        assert_eq!(table.v4_count(), 1);
        assert_eq!(table.v6_count(), 0);
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(10, 0, 0, 0), 24), 65003),
            RpkiValidation::Valid
        );
    }

    #[test]
    fn covering_vrps_handles_v4_v6_zero_and_max_length() {
        let table = VrpTable::new(vec![
            v4_vrp(Ipv4Addr::UNSPECIFIED, 0, 32, 65000),
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 8, 16, 65001),
            v4_vrp(Ipv4Addr::new(10, 1, 0, 0), 16, 16, 65001),
            v6_vrp(Ipv6Addr::UNSPECIFIED, 0, 128, 65002),
            v6_vrp("2001:db8::".parse().unwrap(), 32, 48, 65003),
        ]);

        let v4 = table.covering_vrps(
            &v4_prefix(Ipv4Addr::new(10, 1, 2, 3), 24),
            65001,
            MAX_COVERING_VRPS,
        );
        assert_eq!(v4.omitted, 0);
        assert_eq!(
            v4.rows
                .iter()
                .map(|row| (row.prefix_len, row.origin_asn, row.authorizes))
                .collect::<Vec<_>>(),
            vec![(16, 65001, false), (8, 65001, false), (0, 65000, false)]
        );

        let v6 = table.covering_vrps(
            &v6_prefix("2001:db8:1::1".parse().unwrap(), 48),
            65003,
            MAX_COVERING_VRPS,
        );
        assert_eq!(
            v6.rows
                .iter()
                .map(|row| (row.prefix, row.prefix_len, row.authorizes))
                .collect::<Vec<_>>(),
            vec![
                (IpAddr::V6("2001:db8::".parse().unwrap()), 32, true),
                (IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0, false),
            ]
        );
    }

    #[test]
    fn covering_vrps_collapses_duplicates_and_is_input_order_independent() {
        let entries = vec![
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 8, 16, 65003),
            v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 8, 24, 65003),
            v4_vrp(Ipv4Addr::new(10, 1, 0, 0), 16, 24, 65002),
            v4_vrp(Ipv4Addr::new(10, 1, 0, 0), 16, 24, 65001),
        ];
        let mut reversed = entries.clone();
        reversed.reverse();
        let prefix = v4_prefix(Ipv4Addr::new(10, 1, 2, 3), 24);
        let first = VrpTable::new(entries).covering_vrps(&prefix, 65002, 256);
        let second = VrpTable::new(reversed).covering_vrps(&prefix, 65002, 256);

        assert_eq!(first, second);
        assert_eq!(
            first
                .rows
                .iter()
                .map(|row| { (row.prefix_len, row.origin_asn, row.max_len, row.authorizes,) })
                .collect::<Vec<_>>(),
            vec![
                (16, 65002, 24, true),
                (16, 65001, 24, false),
                (8, 65003, 24, false)
            ]
        );
    }

    #[test]
    fn covering_vrps_keeps_as0_visible_but_non_authorizing() {
        let table = VrpTable::new(vec![
            v4_vrp(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 0),
            v4_vrp(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 64496),
        ]);
        let prefix = v4_prefix(Ipv4Addr::new(192, 0, 2, 7), 24);

        let as0 = table.covering_vrps(&prefix, 0, 256);
        assert!(as0.rows.iter().any(|row| row.origin_asn == 0));
        assert!(as0.rows.iter().all(|row| !row.authorizes));
        assert_eq!(table.validate(&prefix, 0), RpkiValidation::Invalid);
        assert_eq!(
            table.validate_origin(&prefix, Some(0)),
            RpkiValidation::Invalid
        );

        let ordinary = table.covering_vrps(&prefix, 64496, 256);
        assert_eq!(ordinary.rows[0].origin_asn, 64496);
        assert!(ordinary.rows[0].authorizes);
        assert!(ordinary.rows.iter().any(|row| row.origin_asn == 0));
    }

    #[test]
    fn as0_vrp_never_authorizes_origin_zero() {
        let v4_covered = v4_prefix(Ipv4Addr::new(192, 0, 2, 0), 24);
        let v4_uncovered = v4_prefix(Ipv4Addr::new(198, 51, 100, 0), 24);
        let v6_covered = v6_prefix("2001:db8:1::".parse().unwrap(), 48);
        let v6_uncovered = v6_prefix("2001:db8:2::".parse().unwrap(), 48);
        let table = VrpTable::new(vec![
            v4_vrp(Ipv4Addr::new(192, 0, 2, 0), 24, 24, 0),
            v6_vrp("2001:db8:1::".parse().unwrap(), 48, 48, 0),
        ]);

        assert_eq!(table.validate(&v4_covered, 0), RpkiValidation::Invalid);
        assert_eq!(
            table.validate_origin(&v4_covered, Some(0)),
            RpkiValidation::Invalid
        );
        assert_eq!(table.validate(&v4_uncovered, 0), RpkiValidation::NotFound);
        assert_eq!(table.validate(&v6_covered, 0), RpkiValidation::Invalid);
        assert_eq!(
            table.validate_origin(&v6_covered, Some(0)),
            RpkiValidation::Invalid
        );
        assert_eq!(table.validate(&v6_uncovered, 0), RpkiValidation::NotFound);
    }

    #[test]
    fn covering_vrp_bounds_and_omitted_are_exact() {
        let mut entries = (1..=10_000)
            .map(|asn| v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 8, 24, asn))
            .collect::<Vec<_>>();
        entries.push(v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 8, 24, 65_000));
        let table = VrpTable::new(entries);
        let prefix = v4_prefix(Ipv4Addr::new(10, 1, 2, 3), 24);

        for (requested, expected_len, expected_omitted) in [
            (255, 255, 9_746),
            (256, 256, 9_745),
            (257, 256, 9_745),
            (10_000, 256, 9_745),
        ] {
            let result = table.covering_vrps(&prefix, 65_000, requested);
            assert_eq!(result.rows.len(), expected_len);
            assert_eq!(result.omitted, expected_omitted);
            assert_eq!(result.rows[0].origin_asn, 65_000);
            assert!(result.rows[0].authorizes);
        }
    }

    #[test]
    fn covering_vrp_truncation_does_not_change_validation_verdict() {
        let mut entries = (1..=300)
            .map(|asn| v4_vrp(Ipv4Addr::new(203, 0, 113, 0), 24, 24, asn))
            .collect::<Vec<_>>();
        entries.push(v4_vrp(Ipv4Addr::new(203, 0, 113, 0), 24, 24, 64_496));
        let table = VrpTable::new(entries);
        let prefix = v4_prefix(Ipv4Addr::new(203, 0, 113, 99), 24);

        assert_eq!(table.validate(&prefix, 64_496), RpkiValidation::Valid);
        assert_eq!(table.validate(&prefix, 64_497), RpkiValidation::Invalid);
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(198, 51, 100, 1), 24), 64_496),
            RpkiValidation::NotFound
        );
        let bounded = table.covering_vrps(&prefix, 64_496, 1);
        assert_eq!(bounded.rows.len(), 1);
        assert_eq!(bounded.omitted, 300);
        assert!(bounded.rows[0].authorizes);
    }

    #[test]
    fn overlapping_vrp_lengths_leave_gap_invalid() {
        // RFC 9582 §4.3.2.3: 203.0.113.0/24 maxLength 26 plus a /28
        // maxLength 28. The /27 is covered but unauthorized; the /28 is
        // authorized by its own VRP.
        let table = VrpTable::new(vec![
            v4_vrp(Ipv4Addr::new(203, 0, 113, 0), 24, 26, 64_496),
            v4_vrp(Ipv4Addr::new(203, 0, 113, 0), 28, 28, 64_496),
        ]);
        for (len, expected) in [
            (24, RpkiValidation::Valid),
            (25, RpkiValidation::Valid),
            (26, RpkiValidation::Valid),
            (27, RpkiValidation::Invalid),
            (28, RpkiValidation::Valid),
            (29, RpkiValidation::Invalid),
        ] {
            let prefix = v4_prefix(Ipv4Addr::new(203, 0, 113, 0), len);
            assert_eq!(table.validate(&prefix, 64_496), expected, "len={len}");
            assert_eq!(
                table.validate(&prefix, 64_497),
                RpkiValidation::Invalid,
                "other origin len={len}"
            );
        }
        assert_eq!(
            table.validate(&v4_prefix(Ipv4Addr::new(203, 0, 112, 0), 23), 64_496),
            RpkiValidation::NotFound
        );
    }

    #[test]
    fn canonical_clears_host_bits_and_preserves_invalid_lengths() {
        let v6 = VrpEntry {
            prefix: IpAddr::V6("2001:db8::1".parse().unwrap()),
            prefix_len: 64,
            max_len: 128,
            origin_asn: 65001,
        };
        let canonical = v6.clone().canonical();
        assert_eq!(canonical.prefix, IpAddr::V6("2001:db8::".parse().unwrap()));
        assert_eq!(
            (
                canonical.prefix_len,
                canonical.max_len,
                canonical.origin_asn
            ),
            (64, 128, 65001)
        );
        assert_eq!(canonical.clone().canonical(), canonical);

        let v4 = VrpEntry {
            prefix: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 129)),
            prefix_len: 25,
            max_len: 28,
            origin_asn: 64_496,
        };
        let canonical = v4.clone().canonical();
        assert_eq!(canonical.prefix, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 128)));
        assert_eq!(
            (
                canonical.prefix_len,
                canonical.max_len,
                canonical.origin_asn
            ),
            (25, 28, 64_496)
        );
        assert_eq!(canonical.clone().canonical(), canonical);

        for (prefix, prefix_len) in [
            (IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 33),
            (IpAddr::V6("2001:db8::1".parse().unwrap()), 129),
        ] {
            let malformed = VrpEntry {
                prefix,
                prefix_len,
                max_len: prefix_len,
                origin_asn: 64_496,
            };
            assert_eq!(malformed.clone().canonical(), malformed);
        }
    }

    fn unindexed_reference(table: &VrpTable) -> VrpTable {
        VrpTable {
            version: table.version,
            v4_count: table.v4_count,
            v6_count: table.v6_count,
            v4: table.v4.clone(),
            v6: table.v6.clone(),
            v4_index: vec![BucketIndex::default(); table.v4.len()],
            v6_index: vec![BucketIndex::default(); table.v6.len()],
            v4_lengths: (0..=u8::try_from(table.v4.len() - 1).expect("bucket count fits in u8"))
                .collect(),
            v6_lengths: (0..=u8::try_from(table.v6.len() - 1).expect("bucket count fits in u8"))
                .collect(),
        }
    }

    fn indexed_fixture() -> (VrpTable, VrpTable) {
        let mut state = 0x5EED_C0DE_u64;
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 32) as u32
        };
        let mut entries = Vec::new();
        for i in 0..4_096u32 {
            let len = 8 + u8::try_from(next() % 17).expect("bounded");
            let max_len = len + u8::try_from(next() % u32::from(33 - len)).expect("bounded");
            let asn = if i % 11 == 0 { 0 } else { 64_500 + next() % 50 };
            entries.push(v4_vrp(Ipv4Addr::from(next()), len, max_len, asn));
            if i % 5 == 0 {
                entries.push(v4_vrp(Ipv4Addr::new(10, 1, 2, 3), len, max_len, asn));
            }
        }
        entries.push(v4_vrp(Ipv4Addr::new(10, 0, 0, 0), 0, 32, 65001));
        entries.push(v4_vrp(Ipv4Addr::new(10, 1, 2, 3), 32, 32, 65002));
        for i in 0..4_096u32 {
            let len = 32 + u8::try_from(next() % 33).expect("bounded");
            let max_len = len + u8::try_from(next() % u32::from(129 - len)).expect("bounded");
            let asn = if i % 13 == 0 { 0 } else { 64_500 + next() % 50 };
            let addr = Ipv6Addr::from(
                (u128::from(next()) << 96)
                    | (u128::from(next()) << 64)
                    | (u128::from(next()) << 32)
                    | u128::from(next()),
            );
            entries.push(v6_vrp(addr, len, max_len, asn));
            if i % 7 == 0 {
                entries.push(v6_vrp("2001:db8:1::".parse().unwrap(), len, max_len, asn));
            }
        }
        entries.push(v6_vrp(Ipv6Addr::UNSPECIFIED, 0, 128, 65001));
        entries.push(v6_vrp("2001:db8::1".parse().unwrap(), 128, 128, 65002));
        let table = VrpTable::new(entries);
        // Several occupied slots, so lookups also start inside a bucket.
        let split =
            |index: &BucketIndex| index.starts.windows(2).filter(|w| w[0] < w[1]).count() > 2;
        assert!(table.v4_index.iter().any(split));
        assert!(table.v6_index.iter().any(split));
        let reference = unindexed_reference(&table);
        (table, reference)
    }

    #[test]
    fn indexed_lookup_matches_the_full_bucket_reference() {
        let (table, reference) = indexed_fixture();
        let mut state = 0x1234_5678_u64;
        let mut next = || {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            (state >> 32) as u32
        };
        let origins = [Some(0), None, Some(1), Some(64_500), Some(65_001)];
        for round in 0..400u32 {
            let len = u8::try_from(next() % 33).expect("bounded");
            let route = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(next()), len));
            let origin = origins[round as usize % origins.len()];
            assert_eq!(
                table.validate_origin(&route, origin),
                reference.validate_origin(&route, origin),
                "v4 round {round}"
            );
            if let Some(asn) = origin {
                assert_eq!(table.validate(&route, asn), reference.validate(&route, asn));
            }
            for limit in [0, 4, 256] {
                let got = table.covering_vrps(&route, origin.unwrap_or(1), limit);
                let want = reference.covering_vrps(&route, origin.unwrap_or(1), limit);
                assert_eq!(
                    got.rows, want.rows,
                    "v4 covering round {round} limit {limit}"
                );
                assert_eq!(got.omitted, want.omitted);
            }

            let len = 16 + u8::try_from(next() % 113).expect("bounded");
            let addr = Ipv6Addr::from(
                (u128::from(next()) << 96) | (u128::from(next()) << 64) | u128::from(next()),
            );
            let route = Prefix::V6(Ipv6Prefix::new(addr, len));
            assert_eq!(
                table.validate_origin(&route, origin),
                reference.validate_origin(&route, origin),
                "v6 round {round}"
            );
            if let Some(asn) = origin {
                assert_eq!(table.validate(&route, asn), reference.validate(&route, asn));
            }
            for limit in [4, 256] {
                let got = table.covering_vrps(&route, origin.unwrap_or(1), limit);
                let want = reference.covering_vrps(&route, origin.unwrap_or(1), limit);
                assert_eq!(
                    got.rows, want.rows,
                    "v6 covering round {round} limit {limit}"
                );
                assert_eq!(got.omitted, want.omitted);
            }
        }
    }

    /// Every stored network is found, also at the edges of its slot, and its
    /// neighbors give the same answer as a search of the whole bucket.
    #[test]
    fn indexed_lookup_finds_every_stored_network() {
        let (table, reference) = indexed_fixture();
        let check = |route: Prefix, origin| {
            assert_eq!(
                table.validate(&route, origin),
                reference.validate(&route, origin),
                "{route:?}"
            );
            let got = table.covering_vrps(&route, origin, 256);
            assert_eq!(got, reference.covering_vrps(&route, origin, 256));
            got.rows.len()
        };
        for &len in &table.v4_lengths {
            for group in &table.v4[usize::from(len)] {
                let origin = group.auths[0].origin_asn;
                let size = 1_u32.checked_shl(32 - u32::from(len)).unwrap_or(0);
                assert!(check(v4_prefix(group.network.into(), len), origin) > 0);
                for near in [size, size.wrapping_neg()] {
                    check(
                        v4_prefix(group.network.wrapping_add(near).into(), len),
                        origin,
                    );
                }
            }
        }
        for &len in &table.v6_lengths {
            for group in &table.v6[usize::from(len)] {
                let origin = group.auths[0].origin_asn;
                let size = 1_u128.checked_shl(128 - u32::from(len)).unwrap_or(0);
                assert!(check(v6_prefix(group.network.into(), len), origin) > 0);
                for near in [size, size.wrapping_neg()] {
                    check(
                        v6_prefix(group.network.wrapping_add(near).into(), len),
                        origin,
                    );
                }
            }
        }
    }

    #[test]
    fn indexed_lookup_edge_cases_match_the_full_bucket_reference() {
        let (table, reference) = indexed_fixture();
        for route in [
            v4_prefix(Ipv4Addr::UNSPECIFIED, 0),
            v4_prefix(Ipv4Addr::new(10, 1, 2, 3), 32),
            v4_prefix(Ipv4Addr::new(10, 1, 2, 0), 24),
            v6_prefix(Ipv6Addr::UNSPECIFIED, 0),
            v6_prefix("2001:db8::1".parse().unwrap(), 128),
            v6_prefix("2001:db8:1::".parse().unwrap(), 48),
        ] {
            for origin in [None, Some(0), Some(65001), Some(999)] {
                assert_eq!(
                    table.validate_origin(&route, origin),
                    reference.validate_origin(&route, origin)
                );
                let origin = origin.unwrap_or(1);
                assert_eq!(
                    table.covering_vrps(&route, origin, 8),
                    reference.covering_vrps(&route, origin, 8)
                );
            }
        }

        let empty = VrpTable::new(vec![]);
        let empty_reference = unindexed_reference(&empty);
        for route in [
            v4_prefix(Ipv4Addr::new(10, 0, 0, 0), 24),
            v6_prefix("2001:db8::".parse().unwrap(), 48),
        ] {
            assert_eq!(
                empty.validate_origin(&route, None),
                empty_reference.validate_origin(&route, None)
            );
            assert_eq!(
                empty.validate(&route, 65001),
                empty_reference.validate(&route, 65001)
            );
            assert_eq!(
                empty.covering_vrps(&route, 65001, 4),
                empty_reference.covering_vrps(&route, 65001, 4)
            );
        }
    }
}
