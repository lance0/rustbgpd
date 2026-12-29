//! Indexed match-set layer for the compiled policy IR (ADR-0096).
//!
//! Match *data* compiles out of policy programs into shared indexed
//! structures: prefix sets with ge/le ranges, community hash sets, and
//! interned AS-path regexes. [`SetStore`] deduplicates them by content
//! across policies and chains — the `OpenBGPd` lesson that evaluation
//! speed lives in the set-index layer, not the expression interpreter —
//! so a thousand-entry customer list costs one hash probe per route
//! instead of a thousand-statement walk.

use std::borrow::Borrow;
use std::cmp::Ordering;
use std::fmt;
use std::hash::{BuildHasher, Hash};
use std::net::IpAddr;
use std::ops::Deref;
use std::sync::{Arc, LazyLock, Mutex, PoisonError, Weak};

use rustbgpd_wire::{ExtendedCommunity, Ipv4Prefix, Ipv6Prefix, LargeCommunity, Prefix};
use rustc_hash::{FxBuildHasher, FxHashMap, FxHashSet};

use crate::engine::{AsPathRegex, CommunityMatch, NeighborSetMatch, RouteContext};

/// Check a candidate prefix against an `(entry, ge, le)` triple using
/// the exact `PolicyStatement` prefix semantics: the candidate address
/// is masked at the entry's length and compared against the entry's
/// masked address, then the candidate's length must fall inside the
/// range derived from `ge`/`le`. This is the single scalar
/// implementation — the statement matcher delegates here and
/// [`PrefixSet`] is its indexed equivalent.
///
/// Range derivation (both address families):
/// - no `ge`, no `le` → exact-length match (`entry.len ..= entry.len`)
/// - `ge` only → `ge ..= address_bits`
/// - `le` only → `entry.len ..= le`
/// - both → `ge ..= le`
#[must_use]
#[inline]
pub fn prefix_entry_matches(
    entry: Prefix,
    ge: Option<u8>,
    le: Option<u8>,
    candidate: Prefix,
) -> bool {
    match (entry, candidate) {
        (Prefix::V4(entry), Prefix::V4(cand)) => matches_v4(entry, ge, le, cand),
        (Prefix::V6(entry), Prefix::V6(cand)) => matches_v6(entry, ge, le, cand),
        _ => false,
    }
}

#[inline]
fn matches_v4(entry: Ipv4Prefix, ge: Option<u8>, le: Option<u8>, candidate: Ipv4Prefix) -> bool {
    let mask = mask_v4(entry.len);
    if (u32::from(entry.addr) & mask) != (u32::from(candidate.addr) & mask) {
        return false;
    }
    let (min_len, max_len) = length_bounds(entry.len, ge, le, 32);
    candidate.len >= min_len && candidate.len <= max_len
}

#[inline]
fn matches_v6(entry: Ipv6Prefix, ge: Option<u8>, le: Option<u8>, candidate: Ipv6Prefix) -> bool {
    let mask = mask_v6(entry.len);
    if (u128::from(entry.addr) & mask) != (u128::from(candidate.addr) & mask) {
        return false;
    }
    let (min_len, max_len) = length_bounds(entry.len, ge, le, 128);
    candidate.len >= min_len && candidate.len <= max_len
}

/// Check an address-only peer selector at policy load time.
///
/// # Errors
///
/// IPv6 link-local addresses identify a peer only together with its interface.
pub fn check_neighbor_address(addr: std::net::IpAddr) -> Result<(), &'static str> {
    if matches!(addr, std::net::IpAddr::V6(v6) if v6.is_unicast_link_local()) {
        return Err(
            "an IPv6 link-local address needs an interface; use peer_groups or remote_asns instead",
        );
    }
    Ok(())
}

/// Reject a `(prefix_len, ge, le)` triple whose derived range (see
/// [`prefix_entry_matches`]) can never contain a candidate length:
/// every present bound must satisfy `prefix_len <= ge <= le <= max_bits`.
/// Both policy frontends call this at load so a dead entry is a load
/// error instead of a silent no-match. The `Err` carries the reason
/// without location; callers add the prefix or source span.
///
/// # Errors
///
/// Returns the human-readable rule that the bounds violate.
pub fn check_length_bounds(
    prefix_len: u8,
    max_bits: u8,
    ge: Option<u8>,
    le: Option<u8>,
) -> Result<(), String> {
    if let Some(ge) = ge {
        if ge > max_bits {
            return Err(format!("ge value {ge} exceeds {max_bits}"));
        }
        if ge < prefix_len {
            return Err(format!(
                "ge value {ge} is less than prefix length {prefix_len}"
            ));
        }
    }
    if let Some(le) = le {
        if le > max_bits {
            return Err(format!("le value {le} exceeds {max_bits}"));
        }
        if le < prefix_len {
            return Err(format!(
                "le value {le} is less than prefix length {prefix_len}"
            ));
        }
    }
    if let (Some(ge), Some(le)) = (ge, le)
        && ge > le
    {
        return Err(format!("ge value {ge} exceeds le value {le}"));
    }
    Ok(())
}

#[inline]
fn length_bounds(entry_len: u8, ge: Option<u8>, le: Option<u8>, max_bits: u8) -> (u8, u8) {
    match (ge, le) {
        (None, None) => (entry_len, entry_len),
        (Some(ge), None) => (ge, max_bits),
        (None, Some(le)) => (entry_len, le),
        (Some(ge), Some(le)) => (ge, le),
    }
}

#[inline]
fn mask_v4(len: u8) -> u32 {
    if len == 0 {
        0
    } else if len >= 32 {
        u32::MAX
    } else {
        !((1u32 << (32 - len)) - 1)
    }
}

#[inline]
fn mask_v6(len: u8) -> u128 {
    if len == 0 {
        0
    } else if len >= 128 {
        u128::MAX
    } else {
        !((1u128 << (128 - len)) - 1)
    }
}

/// One member of a [`PrefixSet`]: a prefix plus the optional ge/le
/// length bounds, with the same semantics as a `PolicyStatement`'s
/// `prefix`/`ge`/`le` fields (see [`prefix_entry_matches`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PrefixSetEntry {
    /// The covering prefix; candidates are masked at its length.
    pub prefix: Prefix,
    /// Minimum candidate prefix length (inclusive).
    pub ge: Option<u8>,
    /// Maximum candidate prefix length (inclusive).
    pub le: Option<u8>,
}

impl PrefixSetEntry {
    /// An exact-length entry: no `ge`, no `le`.
    #[must_use]
    pub const fn exact(prefix: Prefix) -> Self {
        Self {
            prefix,
            ge: None,
            le: None,
        }
    }

    /// Whether `candidate` matches this entry ([`prefix_entry_matches`]).
    #[must_use]
    #[inline]
    pub fn matches(&self, candidate: Prefix) -> bool {
        prefix_entry_matches(self.prefix, self.ge, self.le, candidate)
    }

    /// The prefix that covers everything this entry can match: the entry's
    /// own, or shorter when `ge` reaches below the entry's length.
    fn root(&self) -> Prefix {
        let shorten = |len: u8| self.ge.map_or(len, |ge| ge.min(len));
        match self.prefix {
            Prefix::V4(p) => Prefix::V4(Ipv4Prefix::new(p.addr, shorten(p.len))),
            Prefix::V6(p) => Prefix::V6(Ipv6Prefix::new(p.addr, shorten(p.len))),
        }
    }

    /// Canonical ordering/interning key.
    fn key(&self) -> PrefixEntryKey {
        match self.prefix {
            Prefix::V4(p) => (4, u128::from(u32::from(p.addr)), p.len, self.ge, self.le),
            Prefix::V6(p) => (6, u128::from(p.addr), p.len, self.ge, self.le),
        }
    }
}

impl std::fmt::Display for PrefixSetEntry {
    /// Prefix-list form: `10.0.0.0/8`, `10.0.0.0/8 le 24`, `10.0.0.0/8 ge 16 le 24`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.prefix)?;
        if let Some(ge) = self.ge {
            write!(f, " ge {ge}")?;
        }
        if let Some(le) = self.le {
            write!(f, " le {le}")?;
        }
        Ok(())
    }
}

type PrefixEntryKey = (u8, u128, u8, Option<u8>, Option<u8>);

/// Canonical ordering/interning key for a community criterion.
type CommunityKey = (u8, u32, u32, u32);

/// Most range comparisons one route community value may cost against a
/// community set's patterns: the largest bucket of each kind the value
/// probes, plus the patterns with no fixed field to bucket by. Source
/// sets and dataset snapshots over the bound are load errors, so an
/// `in` probe does at most this many comparisons per route community
/// on top of the exact-member hash probe.
pub const MAX_COMMUNITY_PATTERN_SCAN: usize = 64;

/// One field of a [`CommunityPattern`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CommunityField {
    /// Inclusive value range. An exact value has `lo == hi`; `*` is the
    /// field's full range (`0..=65535` for a standard-community half,
    /// `0..=u32::MAX` otherwise).
    Range {
        /// Lowest matching value.
        lo: u32,
        /// Highest matching value.
        hi: u32,
    },
    /// A private-use ASN (RFC 6996): 64512..=65534 or
    /// 4200000000..=4294967294. A 16-bit field can only hit the first
    /// range.
    PrivateAs,
}

impl CommunityField {
    /// An exact-value field.
    #[must_use]
    pub const fn exact(value: u32) -> Self {
        Self::Range {
            lo: value,
            hi: value,
        }
    }

    /// Whether `value` falls in this field.
    #[must_use]
    #[inline]
    pub fn matches(self, value: u32) -> bool {
        match self {
            Self::Range { lo, hi } => lo <= value && value <= hi,
            Self::PrivateAs => rustbgpd_wire::is_private_asn(value),
        }
    }

    /// The value when the field matches exactly one value.
    #[must_use]
    pub const fn fixed(self) -> Option<u32> {
        match self {
            Self::Range { lo, hi } if lo == hi => Some(lo),
            _ => None,
        }
    }

    /// The smallest value the field matches.
    #[must_use]
    pub const fn min(self) -> u32 {
        match self {
            Self::Range { lo, .. } => lo,
            Self::PrivateAs => 64_512,
        }
    }
}

/// A community-set member that matches a range of values (`.rpol`
/// `65000:*`, `*:666`, `65000:1..9:*`, `RT:65000:*`). Patterns are kept
/// apart from the exact [`CommunityMatch`] members so the exact members,
/// and every IR node that carries one, keep their size.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum CommunityPattern {
    /// A standard community whose halves fall in the fields.
    Standard {
        /// High 16 bits (the ASN half).
        asn: CommunityField,
        /// Low 16 bits.
        value: CommunityField,
    },
    /// A large community whose three parts fall in the fields.
    Large {
        /// Global administrator.
        global_admin: CommunityField,
        /// First local data part.
        local_data1: CommunityField,
        /// Second local data part.
        local_data2: CommunityField,
    },
    /// A Route Target whose decoded `(global, local)` falls in the fields
    /// (encoding-agnostic, like [`CommunityMatch::RouteTarget`]).
    RouteTarget {
        /// Global administrator (ASN, or an IPv4 address as u32).
        global: CommunityField,
        /// Local administrator.
        local: CommunityField,
    },
    /// A Route Origin whose decoded `(global, local)` falls in the fields.
    RouteOrigin {
        /// Global administrator (ASN, or an IPv4 address as u32).
        global: CommunityField,
        /// Local administrator.
        local: CommunityField,
    },
}

impl CommunityPattern {
    /// Whether a standard community matches.
    #[must_use]
    pub fn matches_standard(&self, community: u32) -> bool {
        match self {
            Self::Standard { asn, value } => {
                asn.matches(community >> 16) && value.matches(community & 0xFFFF)
            }
            _ => false,
        }
    }

    /// Whether a large community matches.
    #[must_use]
    pub fn matches_large(&self, lc: &LargeCommunity) -> bool {
        match self {
            Self::Large {
                global_admin,
                local_data1,
                local_data2,
            } => {
                global_admin.matches(lc.global_admin)
                    && local_data1.matches(lc.local_data1)
                    && local_data2.matches(lc.local_data2)
            }
            _ => false,
        }
    }

    /// Whether an extended community matches.
    #[must_use]
    pub fn matches_ec(&self, ec: &ExtendedCommunity) -> bool {
        match self {
            Self::RouteTarget { global, local } => ec
                .route_target()
                .is_some_and(|(g, l)| global.matches(g) && local.matches(l)),
            Self::RouteOrigin { global, local } => ec
                .route_origin()
                .is_some_and(|(g, l)| global.matches(g) && local.matches(l)),
            _ => false,
        }
    }
}

/// One `.rpol` community-set or dataset member: an exact criterion or a
/// pattern. The pattern is boxed so a member is no larger than an exact
/// criterion: million-record dataset files and retained set ASTs keep
/// their footprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CommunityMember {
    /// An exact community value.
    Exact(CommunityMatch),
    /// A range pattern.
    Pattern(Box<CommunityPattern>),
}

impl CommunityMember {
    /// The community attribute this member matches (LAN-2794).
    #[must_use]
    pub fn attribute(&self) -> crate::ir::CommunityAttribute {
        use crate::ir::CommunityAttribute;
        match self {
            CommunityMember::Exact(exact) => match exact {
                CommunityMatch::Standard { .. } => CommunityAttribute::Standard,
                CommunityMatch::LargeCommunity { .. } => CommunityAttribute::Large,
                CommunityMatch::RouteTarget { .. }
                | CommunityMatch::RouteOrigin { .. }
                | CommunityMatch::ExactExt(_) => CommunityAttribute::Extended,
            },
            CommunityMember::Pattern(pattern) => match **pattern {
                CommunityPattern::Standard { .. } => CommunityAttribute::Standard,
                CommunityPattern::Large { .. } => CommunityAttribute::Large,
                CommunityPattern::RouteTarget { .. } | CommunityPattern::RouteOrigin { .. } => {
                    CommunityAttribute::Extended
                }
            },
        }
    }
}

/// Split members into exact criteria and patterns.
#[must_use]
pub fn split_community_members<'a>(
    members: impl IntoIterator<Item = &'a CommunityMember>,
) -> (Vec<CommunityMatch>, Vec<CommunityPattern>) {
    let mut exact = Vec::new();
    let mut patterns = Vec::new();
    for member in members {
        match member {
            CommunityMember::Exact(cm) => exact.push(*cm),
            CommunityMember::Pattern(pattern) => patterns.push(**pattern),
        }
    }
    (exact, patterns)
}

/// An indexed prefix set: membership is one hash probe per *distinct
/// member prefix length* instead of a scan over every member.
///
/// The index groups members by (address family, member length); a
/// lookup masks the candidate address at each member length, probes a
/// hash map, and checks the stored ge/le length ranges. Real-world sets
/// use a handful of distinct member lengths, so lookups are effectively
/// O(1) regardless of set size.
///
/// This deliberately is *not* a containment trie: the statement matcher
/// it replaces uses pure mask-plus-range semantics, where a member
/// *longer* than the candidate can still match when `ge` reaches below
/// the member length. The per-length mask groups reproduce that
/// exactly; a trie ancestor-walk would not.
#[derive(Debug, Clone)]
pub struct PrefixSet {
    /// Canonically sorted, deduplicated members — the set's identity.
    entries: Vec<PrefixSetEntry>,
    v4: Vec<LenGroup<u32>>,
    v6: Vec<LenGroup<u128>>,
}

#[derive(Debug, Clone)]
struct LenGroup<B> {
    member_len: u8,
    /// Masked member address → inclusive candidate-length ranges.
    buckets: FxHashMap<B, Vec<(u8, u8)>>,
}

impl PrefixSet {
    /// Build an indexed set from members. Members are canonicalized
    /// (sorted, deduplicated), so construction order does not affect
    /// identity or behavior.
    #[must_use]
    pub fn new(entries: impl IntoIterator<Item = PrefixSetEntry>) -> Self {
        let mut entries: Vec<PrefixSetEntry> = entries.into_iter().collect();
        entries.sort_unstable_by_key(PrefixSetEntry::key);
        entries.dedup();

        let mut v4: Vec<LenGroup<u32>> = Vec::new();
        let mut v6: Vec<LenGroup<u128>> = Vec::new();
        for entry in &entries {
            match entry.prefix {
                Prefix::V4(p) => {
                    let bounds = length_bounds(p.len, entry.ge, entry.le, 32);
                    let masked = u32::from(p.addr) & mask_v4(p.len);
                    push_group(&mut v4, p.len, masked, bounds);
                }
                Prefix::V6(p) => {
                    let bounds = length_bounds(p.len, entry.ge, entry.le, 128);
                    let masked = u128::from(p.addr) & mask_v6(p.len);
                    push_group(&mut v6, p.len, masked, bounds);
                }
            }
        }
        Self { entries, v4, v6 }
    }

    /// Whether any member matches the candidate — equivalent to
    /// [`prefix_entry_matches`] over every member, evaluated in
    /// O(distinct member lengths).
    #[must_use]
    #[inline]
    pub fn matches(&self, candidate: Prefix) -> bool {
        match candidate {
            Prefix::V4(c) => {
                let bits = u32::from(c.addr);
                self.v4.iter().any(|group| {
                    group
                        .buckets
                        .get(&(bits & mask_v4(group.member_len)))
                        .is_some_and(|ranges| {
                            ranges.iter().any(|&(lo, hi)| c.len >= lo && c.len <= hi)
                        })
                })
            }
            Prefix::V6(c) => {
                let bits = u128::from(c.addr);
                self.v6.iter().any(|group| {
                    group
                        .buckets
                        .get(&(bits & mask_v6(group.member_len)))
                        .is_some_and(|ranges| {
                            ranges.iter().any(|&(lo, hi)| c.len >= lo && c.len <= hi)
                        })
                })
            }
        }
    }

    /// Compare the members of two sets, one item per distinct member: a
    /// covering prefix of a member only one set holds, or `None` for a member
    /// both hold, so a caller can account for a long unchanged stretch. A
    /// candidate [`matches`](Self::matches) answers differently for lies
    /// under at least one of the prefixes; the reverse does not hold.
    pub fn changed_roots<'a>(
        &'a self,
        next: &'a Self,
    ) -> impl Iterator<Item = Option<Prefix>> + 'a {
        // Both member lists are sorted by key without duplicates.
        let (mut old, mut new) = (self.entries.as_slice(), next.entries.as_slice());
        std::iter::from_fn(move || {
            let order = match (old.first(), new.first()) {
                (Some(old), Some(new)) => old.key().cmp(&new.key()),
                (Some(_), None) => Ordering::Less,
                (None, _) => Ordering::Greater,
            };
            match order {
                Ordering::Less => old.split_off_first().map(|entry| Some(entry.root())),
                Ordering::Greater => new.split_off_first().map(|entry| Some(entry.root())),
                Ordering::Equal => {
                    (old, new) = (&old[1..], &new[1..]);
                    Some(None)
                }
            }
        })
    }

    /// The canonical (sorted, deduplicated) member list.
    #[must_use]
    pub fn entries(&self) -> &[PrefixSetEntry] {
        &self.entries
    }
}

impl PartialEq for PrefixSet {
    fn eq(&self, other: &Self) -> bool {
        // The index is derived deterministically from the canonical
        // member list, so members alone are the identity.
        self.entries == other.entries
    }
}

impl Eq for PrefixSet {}

fn push_group<B: std::hash::Hash + Eq>(
    groups: &mut Vec<LenGroup<B>>,
    member_len: u8,
    key: B,
    bounds: (u8, u8),
) {
    let group = if let Some(pos) = groups.iter().position(|g| g.member_len == member_len) {
        &mut groups[pos]
    } else {
        groups.push(LenGroup {
            member_len,
            buckets: FxHashMap::default(),
        });
        groups.last_mut().expect("just pushed")
    };
    group.buckets.entry(key).or_default().push(bounds);
}

/// An indexed community criteria set with the OR-any semantics of a
/// `PolicyStatement`'s `match_community` list: the set matches when any
/// route community satisfies any member criterion. Standard, RT, RO,
/// and large criteria are partitioned into hash sets so each route
/// community is one probe against its own kind.
#[derive(Debug, Clone, Default)]
pub struct CommunitySet {
    /// Canonically sorted, deduplicated criteria — the set's identity.
    criteria: Vec<CommunityMatch>,
    standard: FxHashSet<u32>,
    route_targets: FxHashSet<(u32, u32)>,
    route_origins: FxHashSet<(u32, u32)>,
    large: FxHashSet<(u32, u32, u32)>,
    exact_ext: FxHashSet<u64>,
    /// Pattern members; `None` for a set without patterns, which then
    /// probes its exact members only.
    patterns: Option<Box<CommunityPatterns>>,
}

/// A community set's pattern members, indexed per kind.
#[derive(Debug, Clone, Default)]
struct CommunityPatterns {
    /// Canonically sorted, deduplicated patterns — part of the set's
    /// identity.
    members: Vec<CommunityPattern>,
    /// Standard patterns with a fixed ASN half, keyed by it; the
    /// unkeyed list holds the standard patterns with neither half fixed.
    standard_by_asn: PatternIndex<2>,
    /// Standard patterns with only the low half fixed, keyed by it.
    standard_by_value: PatternIndex<2>,
    /// Keyed by the global administrator.
    large: PatternIndex<3>,
    /// Keyed by the global administrator.
    route_targets: PatternIndex<2>,
    /// Keyed by the global administrator.
    route_origins: PatternIndex<2>,
}

impl CommunityPatterns {
    fn new(patterns: impl IntoIterator<Item = CommunityPattern>) -> Option<Box<Self>> {
        let mut members: Vec<CommunityPattern> = patterns.into_iter().collect();
        if members.is_empty() {
            return None;
        }
        members.sort_unstable();
        members.dedup();
        let mut index = Self::default();
        for pattern in &members {
            match *pattern {
                CommunityPattern::Standard { asn, value } => {
                    if asn.fixed().is_some() {
                        index.standard_by_asn.insert(asn.fixed(), [asn, value]);
                    } else if value.fixed().is_some() {
                        index.standard_by_value.insert(value.fixed(), [asn, value]);
                    } else {
                        index.standard_by_asn.insert(None, [asn, value]);
                    }
                }
                CommunityPattern::Large {
                    global_admin,
                    local_data1,
                    local_data2,
                } => index.large.insert(
                    global_admin.fixed(),
                    [global_admin, local_data1, local_data2],
                ),
                CommunityPattern::RouteTarget { global, local } => {
                    index.route_targets.insert(global.fixed(), [global, local]);
                }
                CommunityPattern::RouteOrigin { global, local } => {
                    index.route_origins.insert(global.fixed(), [global, local]);
                }
            }
        }
        index.members = members;
        Some(Box::new(index))
    }

    fn has_standard(&self) -> bool {
        !self.standard_by_asn.is_empty() || !self.standard_by_value.is_empty()
    }

    #[inline]
    fn matches_standard(&self, value: u32) -> bool {
        let (asn, low) = (value >> 16, value & 0xFFFF);
        self.standard_by_asn.matches(asn, [asn, low])
            || self.standard_by_value.matches(low, [asn, low])
    }

    /// The patterns of one kind against that kind's route attribute only
    /// (LAN-2794): one pass over that list.
    #[inline(never)]
    fn matches_kind(&self, ctx: &RouteContext<'_>, kind: crate::ir::CommunityAttribute) -> bool {
        use crate::ir::CommunityAttribute;
        match kind {
            CommunityAttribute::Standard => {
                self.has_standard() && ctx.communities.iter().any(|&c| self.matches_standard(c))
            }
            CommunityAttribute::Extended => {
                (!self.route_targets.is_empty() || !self.route_origins.is_empty())
                    && ctx.extended_communities.iter().any(|ec| {
                        ec.route_target().is_some_and(|(global, local)| {
                            self.route_targets.matches(global, [global, local])
                        }) || ec.route_origin().is_some_and(|(global, local)| {
                            self.route_origins.matches(global, [global, local])
                        })
                    })
            }
            CommunityAttribute::Large => {
                !self.large.is_empty()
                    && ctx.large_communities.iter().any(|lc| {
                        self.large.matches(
                            lc.global_admin,
                            [lc.global_admin, lc.local_data1, lc.local_data2],
                        )
                    })
            }
        }
    }

    /// Out of line, so the exact-only probe loops compile as they did
    /// before patterns existed.
    #[inline(never)]
    fn matches(&self, ctx: &RouteContext<'_>) -> bool {
        (self.has_standard() && ctx.communities.iter().any(|&c| self.matches_standard(c)))
            || ((!self.route_targets.is_empty() || !self.route_origins.is_empty())
                && ctx.extended_communities.iter().any(|ec| {
                    ec.route_target().is_some_and(|(global, local)| {
                        self.route_targets.matches(global, [global, local])
                    }) || ec.route_origin().is_some_and(|(global, local)| {
                        self.route_origins.matches(global, [global, local])
                    })
                }))
            || (!self.large.is_empty()
                && ctx.large_communities.iter().any(|lc| {
                    self.large.matches(
                        lc.global_admin,
                        [lc.global_admin, lc.local_data1, lc.local_data2],
                    )
                }))
    }

    /// A standard value probes one ASN bucket and one value bucket; the
    /// other kinds probe one bucket each.
    fn scan_bound(&self) -> usize {
        (self.standard_by_asn.scan_bound() + self.standard_by_value.scan_bound())
            .max(self.large.scan_bound())
            .max(self.route_targets.scan_bound())
            .max(self.route_origins.scan_bound())
    }
}

/// The range patterns of one community kind. A pattern with a fixed
/// field lives in that field's bucket; the rest are scanned for every
/// value.
#[derive(Debug, Clone, Default)]
struct PatternIndex<const N: usize> {
    keyed: FxHashMap<u32, Vec<[CommunityField; N]>>,
    unkeyed: Vec<[CommunityField; N]>,
    largest_bucket: usize,
}

impl<const N: usize> PatternIndex<N> {
    fn insert(&mut self, key: Option<u32>, fields: [CommunityField; N]) {
        if let Some(key) = key {
            let bucket = self.keyed.entry(key).or_default();
            bucket.push(fields);
            self.largest_bucket = self.largest_bucket.max(bucket.len());
        } else {
            self.unkeyed.push(fields);
        }
    }

    fn is_empty(&self) -> bool {
        self.keyed.is_empty() && self.unkeyed.is_empty()
    }

    /// Whether a pattern in `key`'s bucket, or an unkeyed pattern,
    /// matches every field of `values`.
    #[inline]
    fn matches(&self, key: u32, values: [u32; N]) -> bool {
        let hit = |fields: &[CommunityField; N]| {
            fields
                .iter()
                .zip(values)
                .all(|(field, value)| field.matches(value))
        };
        self.keyed
            .get(&key)
            .is_some_and(|bucket| bucket.iter().any(hit))
            || self.unkeyed.iter().any(hit)
    }

    /// Most comparisons one value costs: its bucket plus the unkeyed list.
    fn scan_bound(&self) -> usize {
        self.largest_bucket + self.unkeyed.len()
    }
}

impl CommunitySet {
    /// Build an indexed set from criteria. Criteria are canonicalized
    /// (sorted, deduplicated), so construction order does not affect
    /// identity or behavior.
    #[must_use]
    pub fn new(criteria: impl IntoIterator<Item = CommunityMatch>) -> Self {
        Self::with_patterns(criteria, [])
    }

    /// Build an indexed set from exact criteria and patterns, both
    /// canonicalized.
    #[must_use]
    pub fn with_patterns(
        criteria: impl IntoIterator<Item = CommunityMatch>,
        patterns: impl IntoIterator<Item = CommunityPattern>,
    ) -> Self {
        let mut criteria: Vec<CommunityMatch> = criteria.into_iter().collect();
        criteria.sort_unstable_by_key(|cm| community_key(*cm));
        criteria.dedup();

        let mut set = Self {
            criteria,
            patterns: CommunityPatterns::new(patterns),
            ..Self::default()
        };
        for cm in &set.criteria {
            match *cm {
                CommunityMatch::Standard { value } => {
                    set.standard.insert(value);
                }
                CommunityMatch::RouteTarget { global, local } => {
                    set.route_targets.insert((global, local));
                }
                CommunityMatch::RouteOrigin { global, local } => {
                    set.route_origins.insert((global, local));
                }
                CommunityMatch::LargeCommunity {
                    global_admin,
                    local_data1,
                    local_data2,
                } => {
                    set.large.insert((global_admin, local_data1, local_data2));
                }
                CommunityMatch::ExactExt(raw) => {
                    set.exact_ext.insert(raw);
                }
            }
        }
        set
    }

    /// Whether any route community matches any member criterion —
    /// equivalent to `CommunityMatch::matches_route_communities` OR'd
    /// over every member.
    #[must_use]
    #[inline]
    pub fn matches(&self, ctx: &RouteContext<'_>) -> bool {
        if !self.standard.is_empty() && ctx.communities.iter().any(|c| self.standard.contains(c)) {
            return true;
        }
        if (!self.route_targets.is_empty()
            || !self.route_origins.is_empty()
            || !self.exact_ext.is_empty())
            && ctx.extended_communities.iter().any(|ec| {
                ec.route_target()
                    .is_some_and(|key| self.route_targets.contains(&key))
                    || ec
                        .route_origin()
                        .is_some_and(|key| self.route_origins.contains(&key))
                    || self.exact_ext.contains(&ec.as_u64())
            })
        {
            return true;
        }
        (!self.large.is_empty()
            && ctx.large_communities.iter().any(|lc| {
                self.large
                    .contains(&(lc.global_admin, lc.local_data1, lc.local_data2))
            }))
            || self
                .patterns
                .as_deref()
                .is_some_and(|patterns| patterns.matches(ctx))
    }

    /// Whether the set has a member, exact or pattern, of `kind`.
    #[must_use]
    pub fn has_kind(&self, kind: crate::ir::CommunityAttribute) -> bool {
        use crate::ir::CommunityAttribute;
        let patterns = self.patterns.as_deref();
        match kind {
            CommunityAttribute::Standard => {
                !self.standard.is_empty() || patterns.is_some_and(CommunityPatterns::has_standard)
            }
            CommunityAttribute::Large => {
                !self.large.is_empty() || patterns.is_some_and(|p| !p.large.is_empty())
            }
            CommunityAttribute::Extended => {
                !self.route_targets.is_empty()
                    || !self.route_origins.is_empty()
                    || !self.exact_ext.is_empty()
                    || patterns
                        .is_some_and(|p| !p.route_targets.is_empty() || !p.route_origins.is_empty())
            }
        }
    }

    /// Whether a route community **of `kind`** matches a member of that
    /// kind (LAN-2794): `route.communities in S` reads only the standard
    /// communities against the standard members, and likewise for large
    /// and extended, in one pass over that list. [`matches`](Self::matches)
    /// stays the kind-agnostic probe (`route.any-community in S`, TOML).
    #[must_use]
    #[inline]
    pub fn matches_kind(
        &self,
        ctx: &RouteContext<'_>,
        kind: crate::ir::CommunityAttribute,
    ) -> bool {
        use crate::ir::CommunityAttribute;
        let exact = match kind {
            CommunityAttribute::Standard => {
                !self.standard.is_empty()
                    && ctx.communities.iter().any(|c| self.standard.contains(c))
            }
            CommunityAttribute::Extended => {
                (!self.route_targets.is_empty()
                    || !self.route_origins.is_empty()
                    || !self.exact_ext.is_empty())
                    && ctx.extended_communities.iter().any(|ec| {
                        ec.route_target()
                            .is_some_and(|key| self.route_targets.contains(&key))
                            || ec
                                .route_origin()
                                .is_some_and(|key| self.route_origins.contains(&key))
                            || self.exact_ext.contains(&ec.as_u64())
                    })
            }
            CommunityAttribute::Large => {
                !self.large.is_empty()
                    && ctx.large_communities.iter().any(|lc| {
                        self.large
                            .contains(&(lc.global_admin, lc.local_data1, lc.local_data2))
                    })
            }
        };
        exact
            || self
                .patterns
                .as_deref()
                .is_some_and(|patterns| patterns.matches_kind(ctx, kind))
    }

    /// Whether `value` is a **standard** (RFC 1997) member of this set
    /// — one hash probe against the standard partition, then the
    /// standard patterns if the set has any. Backs the LAN-303
    /// `<binding> in <community-set>` form, where the binding carries a
    /// standard community's raw `u32`; large/extended members are not
    /// `u32`-comparable and never match here.
    #[must_use]
    #[inline]
    pub fn contains_standard(&self, value: u32) -> bool {
        self.standard.contains(&value)
            || self
                .patterns
                .as_deref()
                .is_some_and(|patterns| patterns.has_standard() && patterns.matches_standard(value))
    }

    /// Whether `value` is an **exact** standard member; patterns are not
    /// consulted. A well-known community counts as named by a set only
    /// through an exact member.
    #[must_use]
    #[inline]
    pub fn contains_standard_exact(&self, value: u32) -> bool {
        self.standard.contains(&value)
    }

    /// Whether a large community is a member, exact or by pattern.
    #[must_use]
    #[inline]
    pub fn contains_large(&self, lc: &LargeCommunity) -> bool {
        self.large
            .contains(&(lc.global_admin, lc.local_data1, lc.local_data2))
            || self.patterns.as_deref().is_some_and(|patterns| {
                !patterns.large.is_empty()
                    && patterns.large.matches(
                        lc.global_admin,
                        [lc.global_admin, lc.local_data1, lc.local_data2],
                    )
            })
    }

    /// Whether an extended community is a member: an RT/RO member by its
    /// decoded `(global, local)`, a raw member by its wire value, or an
    /// RT/RO pattern.
    #[must_use]
    #[inline]
    pub fn contains_ext(&self, ec: &ExtendedCommunity) -> bool {
        let target = ec.route_target();
        let origin = ec.route_origin();
        target.is_some_and(|key| self.route_targets.contains(&key))
            || origin.is_some_and(|key| self.route_origins.contains(&key))
            || self.exact_ext.contains(&ec.as_u64())
            || self.patterns.as_deref().is_some_and(|patterns| {
                target.is_some_and(|(global, local)| {
                    patterns.route_targets.matches(global, [global, local])
                }) || origin.is_some_and(|(global, local)| {
                    patterns.route_origins.matches(global, [global, local])
                })
            })
    }

    /// The canonical (sorted, deduplicated) criteria list.
    #[must_use]
    pub fn criteria(&self) -> &[CommunityMatch] {
        &self.criteria
    }

    /// The canonical (sorted, deduplicated) pattern members.
    #[must_use]
    pub fn patterns(&self) -> &[CommunityPattern] {
        self.patterns
            .as_deref()
            .map_or(&[], |patterns| patterns.members.as_slice())
    }

    /// Most range comparisons one route community value can cost
    /// against this set's patterns (0 for a set without patterns); see
    /// [`MAX_COMMUNITY_PATTERN_SCAN`].
    #[must_use]
    pub fn pattern_scan_bound(&self) -> usize {
        self.patterns
            .as_deref()
            .map_or(0, CommunityPatterns::scan_bound)
    }

    /// The load-time [`MAX_COMMUNITY_PATTERN_SCAN`] check.
    ///
    /// # Errors
    ///
    /// The reason, without location, when a route community could be
    /// compared against more patterns than the bound.
    pub fn check_pattern_scan(&self) -> Result<(), String> {
        let bound = self.pattern_scan_bound();
        if bound > MAX_COMMUNITY_PATTERN_SCAN {
            return Err(format!(
                "a route community can be compared against {bound} patterns in this set, \
                 more than the limit of {MAX_COMMUNITY_PATTERN_SCAN}"
            ));
        }
        Ok(())
    }
}

impl PartialEq for CommunitySet {
    fn eq(&self, other: &Self) -> bool {
        self.criteria == other.criteria && self.patterns() == other.patterns()
    }
}

impl Eq for CommunitySet {}

/// The RFC 6996 private-use ASN ranges `PRIVATE_AS` stands for, the
/// same values as [`rustbgpd_wire::is_private_asn`]. The RFC 7300 last
/// ASNs (65535, 4294967295) are reserved, not private-use.
pub const PRIVATE_AS_RANGES: [(u32, u32); 2] = [(64_512, 65_534), (4_200_000_000, 4_294_967_294)];

/// One `asn-set` or ASN dataset member.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum AsnMember {
    /// One ASN.
    Exact(u32),
    /// Every ASN from `lo` through `hi`, inclusive (`a..b`).
    Range {
        /// Lowest member.
        lo: u32,
        /// Highest member.
        hi: u32,
    },
    /// The [`PRIVATE_AS_RANGES`].
    PrivateAs,
}

/// An indexed ASN set (`asn-set` in `.rpol`). Exact members are one hash
/// probe regardless of member count; ranges are a binary search over
/// merged, disjoint ranges. Probed by `route.origin-as in` and
/// `peer.asn in` guards.
#[derive(Debug, Clone, Default)]
pub struct AsnSet {
    /// Sorted, deduplicated exact members no range covers.
    asns: Vec<u32>,
    /// Sorted, disjoint, non-adjacent inclusive ranges of two or more
    /// ASNs. Together with `asns`, the set's identity.
    ranges: Vec<(u32, u32)>,
    set: FxHashSet<u32>,
}

impl AsnSet {
    /// Build an indexed set from exact members. Members are canonicalized
    /// (sorted, deduplicated), so construction order and duplicates do
    /// not affect identity or behavior.
    #[must_use]
    pub fn new(asns: impl IntoIterator<Item = u32>) -> Self {
        Self::with_members(asns.into_iter().map(AsnMember::Exact))
    }

    /// Build an indexed set from exact members and ranges. A range absorbs
    /// every member and range it overlaps or touches, and a one-value range
    /// is an exact member, so equal spellings of the same membership intern
    /// to one set. Exact members never merge into a range by themselves:
    /// a set of exact ASNs stays one, and stays iterable.
    #[must_use]
    pub fn with_members(members: impl IntoIterator<Item = AsnMember>) -> Self {
        // `(lo, hi, from a range)`, merged into blocks of touching values.
        let mut items: Vec<(u32, u32, bool)> = Vec::new();
        for member in members {
            match member {
                AsnMember::Exact(asn) => items.push((asn, asn, false)),
                AsnMember::Range { lo, hi } => items.push((lo, hi, lo != hi)),
                AsnMember::PrivateAs => {
                    items.extend(PRIVATE_AS_RANGES.map(|(lo, hi)| (lo, hi, true)));
                }
            }
        }
        items.sort_unstable();
        let mut blocks: Vec<(u32, u32, bool)> = Vec::with_capacity(items.len());
        for (lo, hi, range) in items {
            match blocks.last_mut() {
                Some(block) if lo <= block.1.saturating_add(1) => {
                    block.1 = block.1.max(hi);
                    block.2 |= range;
                }
                _ => blocks.push((lo, hi, range)),
            }
        }
        let mut asns = Vec::new();
        let mut ranges = Vec::new();
        for (lo, hi, range) in blocks {
            if range {
                ranges.push((lo, hi));
            } else {
                // A block of exact members only: every value in it is one.
                asns.extend(lo..=hi);
            }
        }
        let set = asns.iter().copied().collect();
        Self { asns, ranges, set }
    }

    /// Whether `asn` is a member: one hash probe, then a binary search of
    /// the ranges when the set has any. No allocation.
    #[must_use]
    #[inline]
    pub fn contains(&self, asn: u32) -> bool {
        self.set.contains(&asn) || (!self.ranges.is_empty() && in_ranges(&self.ranges, asn))
    }

    /// The canonical (sorted, deduplicated) exact members no range covers.
    #[must_use]
    pub fn asns(&self) -> &[u32] {
        &self.asns
    }

    /// The canonical (sorted, merged) inclusive ranges.
    #[must_use]
    pub fn ranges(&self) -> &[(u32, u32)] {
        &self.ranges
    }
}

/// Whether `asn` falls in one of the sorted, disjoint `ranges`.
fn in_ranges(ranges: &[(u32, u32)], asn: u32) -> bool {
    let after = ranges.partition_point(|&(lo, _)| lo <= asn);
    after > 0 && asn <= ranges[after - 1].1
}

impl PartialEq for AsnSet {
    fn eq(&self, other: &Self) -> bool {
        // The hash set is derived from the canonical member list, so
        // members and ranges alone are the identity.
        self.asns == other.asns && self.ranges == other.ranges
    }
}

impl Eq for AsnSet {}

/// Up to this many members of each kind, a neighbor set is searched as a list.
/// That costs about as much as one hash probe.
const NEIGHBOR_LIST_MAX: usize = 4;

/// A neighbor set as compiled into a policy: the configured lists, plus an
/// index when one of them is long, so that a route costs a few comparisons
/// whatever the number of members.
///
/// The index is derived from the lists. Equality, rendering and `Debug` (which
/// feeds update-group and warm-checkpoint identities) use the lists alone.
#[derive(Clone, Default)]
pub struct NeighborSet {
    lists: NeighborSetMatch,
    index: Option<Box<NeighborIndex>>,
}

#[derive(Clone)]
struct NeighborIndex {
    addresses: FxHashSet<IpAddr>,
    remote_asns: FxHashSet<u32>,
    peer_groups: FxHashSet<String>,
}

#[cfg(test)]
thread_local! {
    /// Members of walked lists, hash probes and swept entries of the table of
    /// shared sets, on this thread.
    pub(crate) static NEIGHBOR_LOOKUP_STEPS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

#[inline]
fn count_lookup_steps(steps: usize) {
    #[cfg(test)]
    NEIGHBOR_LOOKUP_STEPS.set(NEIGHBOR_LOOKUP_STEPS.get() + steps);
    #[cfg(not(test))]
    let _ = steps;
}

/// Kept out of line: hashing inlined into the evaluator slowed down every
/// neighbor guard, also those with a short list.
#[inline(never)]
fn probe<T, Q>(index: &FxHashSet<T>, value: &Q) -> bool
where
    T: Borrow<Q> + Eq + Hash,
    Q: Eq + Hash + ?Sized,
{
    count_lookup_steps(1);
    index.contains(value)
}

/// The compiled neighbor sets in use, by the hash of their lists.
static SHARED_NEIGHBOR_SETS: LazyLock<Mutex<SharedNeighborSets>> = LazyLock::new(Mutex::default);

pub(crate) type SharedNeighborSets = FxHashMap<u64, Weak<NeighborSet>>;

impl NeighborSet {
    fn new(lists: NeighborSetMatch) -> Self {
        let longest = lists
            .addresses
            .len()
            .max(lists.remote_asns.len())
            .max(lists.peer_groups.len());
        let index = (longest > NEIGHBOR_LIST_MAX).then(|| {
            Box::new(NeighborIndex {
                addresses: lists.addresses.iter().copied().collect(),
                remote_asns: lists.remote_asns.iter().copied().collect(),
                peer_groups: lists.peer_groups.iter().cloned().collect(),
            })
        });
        Self { lists, index }
    }

    /// The compiled set for `lists`, one for all policies that use equal lists.
    /// Each neighbor and direction resolves its own policy chain, so without
    /// this every one of them would hold a copy. Sharing goes by content: a set
    /// edited by a reload is a new one, and the old one ends with its last user.
    #[must_use]
    pub fn shared(lists: NeighborSetMatch) -> Arc<Self> {
        let mut sets = SHARED_NEIGHBOR_SETS
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        Self::shared_in(&mut sets, lists)
    }

    pub(crate) fn shared_in(sets: &mut SharedNeighborSets, lists: NeighborSetMatch) -> Arc<Self> {
        let hash = FxBuildHasher.hash_one(&lists);
        if let Some(set) = sets.get(&hash).and_then(Weak::upgrade)
            && set.lists == lists
        {
            return set;
        }
        if sets.len() == sets.capacity() {
            count_lookup_steps(sets.len());
            sets.retain(|_, set| set.strong_count() > 0);
            // Room for as many new sets as are in use. Without it, a sweep that
            // frees one entry would be due again at the next new set.
            sets.reserve(sets.len());
        }
        let set = Arc::new(Self::new(lists));
        sets.insert(hash, Arc::downgrade(&set));
        set
    }

    #[inline]
    fn has_address(&self, address: IpAddr) -> bool {
        if let Some(index) = &self.index {
            return probe(&index.addresses, &address);
        }
        count_lookup_steps(self.lists.addresses.len());
        self.lists.addresses.contains(&address)
    }

    #[inline]
    fn has_asn(&self, asn: u32) -> bool {
        if let Some(index) = &self.index {
            return probe(&index.remote_asns, &asn);
        }
        count_lookup_steps(self.lists.remote_asns.len());
        self.lists.remote_asns.contains(&asn)
    }

    #[inline]
    fn has_group(&self, group: &str) -> bool {
        if let Some(index) = &self.index {
            return probe(&index.peer_groups, group);
        }
        count_lookup_steps(self.lists.peer_groups.len());
        self.lists.peer_groups.iter().any(|name| name == group)
    }

    /// Returns `true` if the evaluation peer matches any set member.
    #[must_use]
    pub fn matches(
        &self,
        peer_address: Option<IpAddr>,
        peer_asn: Option<u32>,
        peer_group: Option<&str>,
    ) -> bool {
        peer_address.is_some_and(|address| self.has_address(address))
            || peer_asn.is_some_and(|asn| self.has_asn(asn))
            || peer_group.is_some_and(|group| self.has_group(group))
    }

    /// The `!=` mirror of [`matches`](Self::matches): every populated
    /// dimension's peer field must be present and miss the set —
    /// `!=` mirrors `==`, so an absent field satisfies neither. Like
    /// `matches`, an empty set never matches.
    #[must_use]
    pub fn matches_ne(
        &self,
        peer_address: Option<IpAddr>,
        peer_asn: Option<u32>,
        peer_group: Option<&str>,
    ) -> bool {
        let NeighborSetMatch {
            addresses,
            remote_asns,
            peer_groups,
        } = &self.lists;
        if addresses.is_empty() && remote_asns.is_empty() && peer_groups.is_empty() {
            return false;
        }
        (addresses.is_empty() || peer_address.is_some_and(|address| !self.has_address(address)))
            && (remote_asns.is_empty() || peer_asn.is_some_and(|asn| !self.has_asn(asn)))
            && (peer_groups.is_empty() || peer_group.is_some_and(|group| !self.has_group(group)))
    }
}

/// A set of its own, not shared; see [`NeighborSet::shared`].
impl From<NeighborSetMatch> for Arc<NeighborSet> {
    fn from(lists: NeighborSetMatch) -> Self {
        Arc::new(NeighborSet::new(lists))
    }
}

/// The configured lists, in configured order.
impl Deref for NeighborSet {
    type Target = NeighborSetMatch;

    fn deref(&self) -> &NeighborSetMatch {
        &self.lists
    }
}

impl fmt::Debug for NeighborSet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.lists.fmt(f)
    }
}

impl PartialEq for NeighborSet {
    fn eq(&self, other: &Self) -> bool {
        self.lists == other.lists
    }
}

impl Eq for NeighborSet {}

/// Canonical ordering/interning key for a community criterion.
fn community_key(cm: CommunityMatch) -> CommunityKey {
    match cm {
        CommunityMatch::Standard { value } => (0, value, 0, 0),
        CommunityMatch::RouteTarget { global, local } => (1, global, local, 0),
        CommunityMatch::RouteOrigin { global, local } => (2, global, local, 0),
        CommunityMatch::LargeCommunity {
            global_admin,
            local_data1,
            local_data2,
        } => (3, global_admin, local_data1, local_data2),
        #[expect(
            clippy::cast_possible_truncation,
            reason = "deliberate split of the raw u64 into two key halves"
        )]
        CommunityMatch::ExactExt(raw) => (4, (raw >> 32) as u32, raw as u32, 0),
    }
}

impl crate::datasets::DatasetData {
    /// Count identical canonical records, not overlapping matches. Walk the
    /// sorted slices in their construction order without expanding ranges.
    #[must_use]
    pub fn common_records(&self, other: &Self) -> usize {
        fn common<T, K: Ord>(mut a: &[T], mut b: &[T], key: impl Fn(&T) -> K) -> usize {
            let mut count = 0;
            while let ([left, rest_a @ ..], [right, rest_b @ ..]) = (a, b) {
                match key(left).cmp(&key(right)) {
                    Ordering::Less => a = rest_a,
                    Ordering::Greater => b = rest_b,
                    Ordering::Equal => {
                        count += 1;
                        a = rest_a;
                        b = rest_b;
                    }
                }
            }
            count
        }

        match (self, other) {
            (Self::Prefix(a), Self::Prefix(b)) => {
                common(a.entries(), b.entries(), PrefixSetEntry::key)
            }
            (Self::Asn(a), Self::Asn(b)) => {
                common(a.asns(), b.asns(), |x| *x) + common(a.ranges(), b.ranges(), |x| *x)
            }
            (Self::Community(a), Self::Community(b)) => {
                common(a.criteria(), b.criteria(), |x| community_key(*x))
                    + common(a.patterns(), b.patterns(), |x| *x)
            }
            _ => 0,
        }
    }
}

/// Canonical interning key for an ASN set: exact members, then ranges.
type AsnSetKey = (Vec<u32>, Vec<(u32, u32)>);

/// Independently scoped AS-path expressions, indexed in lexicographic order.
#[derive(Debug)]
pub struct AsPathSet {
    patterns: Arc<[String]>,
    matcher: regex::RegexSet,
}

impl PartialEq for AsPathSet {
    fn eq(&self, other: &Self) -> bool {
        self.patterns == other.patterns
    }
}

impl Eq for AsPathSet {}

impl AsPathSet {
    pub(crate) fn patterns(&self) -> &[String] {
        &self.patterns
    }

    pub(crate) fn is_match(&self, path: &str) -> bool {
        self.matcher.is_match(path)
    }

    /// Explain only. The live evaluator never materializes the matching IDs.
    pub(crate) fn first_match(&self, path: &str) -> Option<&str> {
        let id = self.matcher.matches(path).iter().next()?;
        Some(&self.patterns[id])
    }
}

/// Content-hash interner for match sets and AS-path regexes.
///
/// Two policies — or two chains compiled through the same store —
/// referencing identical set data share one `Arc`'d indexed structure.
/// Keys are canonicalized (sorted, deduplicated) member lists, so any
/// ordering of the same data interns to the same set.
#[derive(Debug, Default)]
pub struct SetStore {
    prefix_sets: FxHashMap<Vec<PrefixEntryKey>, Arc<PrefixSet>>,
    community_sets: FxHashMap<(Vec<CommunityKey>, Vec<CommunityPattern>), Arc<CommunitySet>>,
    asn_sets: FxHashMap<AsnSetKey, Arc<AsnSet>>,
    as_path_sets: FxHashMap<Arc<[String]>, Arc<AsPathSet>>,
    as_path_regexes: FxHashMap<String, Arc<AsPathRegex>>,
}

impl SetStore {
    /// Create an empty store.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Intern a prefix set built from `entries`.
    #[must_use]
    pub fn prefix_set(&mut self, entries: &[PrefixSetEntry]) -> Arc<PrefixSet> {
        let mut key: Vec<PrefixEntryKey> = entries.iter().map(PrefixSetEntry::key).collect();
        key.sort_unstable();
        key.dedup();
        Arc::clone(
            self.prefix_sets
                .entry(key)
                .or_insert_with(|| Arc::new(PrefixSet::new(entries.iter().copied()))),
        )
    }

    /// Intern a community set built from `criteria`.
    #[must_use]
    pub fn community_set(&mut self, criteria: &[CommunityMatch]) -> Arc<CommunitySet> {
        self.community_set_with_patterns(criteria, &[])
    }

    /// Intern a community set built from `criteria` and `patterns`.
    #[must_use]
    pub fn community_set_with_patterns(
        &mut self,
        criteria: &[CommunityMatch],
        patterns: &[CommunityPattern],
    ) -> Arc<CommunitySet> {
        let mut key: Vec<CommunityKey> = criteria.iter().map(|cm| community_key(*cm)).collect();
        key.sort_unstable();
        key.dedup();
        let mut pattern_key = patterns.to_vec();
        pattern_key.sort_unstable();
        pattern_key.dedup();
        Arc::clone(
            self.community_sets
                .entry((key, pattern_key))
                .or_insert_with(|| {
                    Arc::new(CommunitySet::with_patterns(
                        criteria.iter().copied(),
                        patterns.iter().copied(),
                    ))
                }),
        )
    }

    /// Intern an ASN set built from `asns`.
    #[must_use]
    pub fn asn_set(&mut self, asns: &[u32]) -> Arc<AsnSet> {
        self.intern_asn_set(AsnSet::new(asns.iter().copied()))
    }

    /// Intern an ASN set built from exact members and ranges.
    #[must_use]
    pub fn asn_set_members(&mut self, members: &[AsnMember]) -> Arc<AsnSet> {
        self.intern_asn_set(AsnSet::with_members(members.iter().copied()))
    }

    fn intern_asn_set(&mut self, set: AsnSet) -> Arc<AsnSet> {
        Arc::clone(
            self.asn_sets
                .entry((set.asns.clone(), set.ranges.clone()))
                .or_insert_with(|| Arc::new(set)),
        )
    }

    pub(crate) fn compile_as_path_set(
        &mut self,
        mut patterns: Vec<String>,
    ) -> Result<Arc<AsPathSet>, regex::Error> {
        patterns.sort_unstable();
        patterns.dedup();
        if let Some(set) = self.as_path_sets.get(patterns.as_slice()) {
            return Ok(Arc::clone(set));
        }
        // A text alternation would couple capture names and inline flags.
        let matcher = regex::RegexSet::new(patterns.iter().map(|p| AsPathRegex::expand(p)))?;
        let set = Arc::new(AsPathSet {
            patterns: patterns.into(),
            matcher,
        });
        Ok(self.intern_as_path_set(&set))
    }

    pub(crate) fn intern_as_path_set(&mut self, set: &Arc<AsPathSet>) -> Arc<AsPathSet> {
        Arc::clone(
            self.as_path_sets
                .entry(Arc::clone(&set.patterns))
                .or_insert_with(|| Arc::clone(set)),
        )
    }

    /// Intern a compiled AS-path regex by its configured pattern.
    #[must_use]
    pub fn as_path_regex(&mut self, regex: &AsPathRegex) -> Arc<AsPathRegex> {
        Arc::clone(
            self.as_path_regexes
                .entry(regex.pattern().to_string())
                .or_insert_with(|| Arc::new(regex.clone())),
        )
    }

    /// Intern an AS-path regex by its configured pattern, compiling it only
    /// when this store has not interned that pattern yet.
    ///
    /// # Errors
    /// Returns the compile error for an invalid pattern.
    pub fn as_path_regex_pattern(&mut self, pattern: &str) -> Result<Arc<AsPathRegex>, String> {
        if let Some(regex) = self.as_path_regexes.get(pattern) {
            return Ok(Arc::clone(regex));
        }
        let regex = Arc::new(AsPathRegex::new(pattern)?);
        self.as_path_regexes
            .insert(pattern.to_string(), Arc::clone(&regex));
        Ok(regex)
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use super::*;

    fn v4(addr: [u8; 4], len: u8) -> Prefix {
        Prefix::V4(Ipv4Prefix::new(
            Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]),
            len,
        ))
    }

    fn v6(len: u8) -> Prefix {
        Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0),
            len,
        ))
    }

    fn entry(prefix: Prefix, ge: Option<u8>, le: Option<u8>) -> PrefixSetEntry {
        PrefixSetEntry { prefix, ge, le }
    }

    /// The indexed set must agree with the scalar matcher on every
    /// (member, candidate-length) combination, including the odd
    /// mask-only corners (entry longer than candidate, len-0 entries).
    #[test]
    fn prefix_set_agrees_with_scalar_matcher() {
        let members = [
            entry(v4([10, 0, 0, 0], 8), None, None),
            entry(v4([10, 10, 0, 0], 16), Some(24), Some(28)),
            entry(v4([192, 0, 2, 0], 24), Some(8), None),
            entry(v4([0, 0, 0, 0], 0), None, None),
            entry(v4([172, 16, 0, 0], 12), None, Some(20)),
            entry(v6(32), Some(48), Some(64)),
            entry(v6(64), None, None),
        ];
        let set = PrefixSet::new(members.iter().copied());

        let mut candidates = Vec::new();
        for len in 0..=32u8 {
            candidates.push(v4([10, 10, 3, 0], len));
            candidates.push(v4([192, 0, 2, 128], len));
            candidates.push(v4([172, 16, 5, 0], len));
            candidates.push(v4([8, 8, 8, 8], len));
        }
        for len in 0..=128u8 {
            candidates.push(v6(len));
        }

        for cand in candidates {
            let scalar = members
                .iter()
                .any(|m| prefix_entry_matches(m.prefix, m.ge, m.le, cand));
            assert_eq!(
                set.matches(cand),
                scalar,
                "prefix set diverges from scalar matcher on {cand:?}"
            );
        }
    }

    #[test]
    fn community_set_agrees_with_criteria_scan() {
        let criteria = [
            CommunityMatch::Standard {
                value: (65001 << 16) | 0x64,
            },
            CommunityMatch::RouteTarget {
                global: 65001,
                local: 7,
            },
            CommunityMatch::RouteOrigin {
                global: 65002,
                local: 9,
            },
            CommunityMatch::LargeCommunity {
                global_admin: 65001,
                local_data1: 1,
                local_data2: 2,
            },
        ];
        let set = CommunitySet::new(criteria.iter().copied());

        // Route carrying only the large community.
        let large = [rustbgpd_wire::LargeCommunity {
            global_admin: 65001,
            local_data1: 1,
            local_data2: 2,
        }];
        let ctx = RouteContext {
            prefix: None,
            next_hop: None,
            extended_communities: &[],
            communities: &[(65500 << 16) | 0x01],
            large_communities: &large,
            as_path_str: "",
            as_path: None,
            as_path_len: 0,
            origin_asn: None,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            peer_address: None,
            peer_asn: None,
            peer_group: None,
            route_type: None,
            family: None,
            evpn_route_type: None,
            local_pref: None,
            med: None,
        };
        assert!(set.matches(&ctx));

        let empty_ctx = RouteContext {
            large_communities: &[],
            ..ctx
        };
        assert!(!set.matches(&empty_ctx));
    }

    /// Membership over a large set with duplicates: canonicalization
    /// dedupes, hits and misses are single probes (the structure is one
    /// `FxHashSet` — O(1) by construction, no per-member scan exists).
    #[test]
    fn asn_set_large_with_duplicates() {
        let members = (0..100_000u32).map(|i| 64_512 + (i % 50_000));
        let set = AsnSet::new(members);
        assert_eq!(set.asns().len(), 50_000, "duplicates canonicalized away");
        assert!(set.contains(64_512));
        assert!(set.contains(64_512 + 49_999));
        assert!(!set.contains(64_512 + 50_000));
        assert!(!set.contains(0));
        // 4-byte ASNs are first-class members.
        let wide = AsnSet::new([4_200_000_001, 64_500]);
        assert!(wide.contains(4_200_000_001));
        assert!(!wide.contains(1));
    }

    /// `PRIVATE_AS` is the wire crate's private-use predicate, value for
    /// value at every boundary.
    #[test]
    fn private_as_ranges_agree_with_the_wire_predicate() {
        let set = AsnSet::with_members([AsnMember::PrivateAs]);
        for asn in [
            0,
            64_511,
            64_512,
            65_534,
            65_535,
            4_199_999_999,
            4_200_000_000,
            4_294_967_294,
            u32::MAX,
        ] {
            assert_eq!(
                set.contains(asn),
                rustbgpd_wire::is_private_asn(asn),
                "{asn}"
            );
        }
    }

    /// Range membership is a binary search over merged, disjoint ranges:
    /// every gap between many ranges misses, every end hits.
    #[test]
    fn asn_ranges_merge_and_probe_at_every_edge() {
        let ranges = (0..10_000u32).map(|i| AsnMember::Range {
            lo: i * 10,
            hi: i * 10 + 4,
        });
        let set = AsnSet::with_members(ranges.chain([AsnMember::Exact(5), AsnMember::Exact(7)]));
        assert_eq!(set.ranges().len(), 10_000);
        // 5 touches 0..4 and joins it; 7 touches nothing.
        assert_eq!(set.ranges()[0], (0, 5));
        assert_eq!(set.asns(), &[7]);
        for i in [0u32, 1, 4_999, 9_999] {
            assert!(set.contains(i * 10));
            assert!(set.contains(i * 10 + 4));
            assert!(!set.contains(i * 10 + 6));
            assert!(!set.contains(i * 10 + 9));
        }
        assert!(set.contains(5));
        assert!(set.contains(7));
        assert!(!set.contains(100_000));
        // Exact members alone never form a range.
        let exact = AsnSet::with_members((1..=3).map(AsnMember::Exact));
        assert_eq!((exact.asns(), exact.ranges()), (&[1, 2, 3][..], &[][..]));

        // Overlapping and adjacent ranges merge; u32::MAX does not wrap.
        let merged = AsnSet::with_members([
            AsnMember::Range { lo: 10, hi: 20 },
            AsnMember::Range { lo: 21, hi: 30 },
            AsnMember::Range { lo: 15, hi: 25 },
            AsnMember::Range {
                lo: u32::MAX - 1,
                hi: u32::MAX,
            },
            AsnMember::Range {
                lo: u32::MAX - 5,
                hi: u32::MAX - 2,
            },
            AsnMember::Exact(12),
        ]);
        assert_eq!(merged.ranges(), &[(10, 30), (u32::MAX - 5, u32::MAX)]);
        assert_eq!(merged.asns(), &[] as &[u32]);
        assert!(merged.contains(u32::MAX));
        assert!(!merged.contains(u32::MAX - 6));
        assert!(!merged.contains(9));
        assert!(!merged.contains(31));

        let mut store = SetStore::new();
        assert!(Arc::ptr_eq(
            &store.asn_set_members(&[AsnMember::Range { lo: 1, hi: 3 }]),
            &store.asn_set_members(&[
                AsnMember::Range { lo: 2, hi: 3 },
                AsnMember::Exact(1),
                AsnMember::Range { lo: 1, hi: 2 },
            ])
        ));
        // A set without ranges interns as before.
        assert!(Arc::ptr_eq(
            &store.asn_set(&[7, 8]),
            &store.asn_set_members(&[AsnMember::Exact(8), AsnMember::Exact(7)])
        ));
    }

    #[test]
    fn store_dedupes_by_content_regardless_of_order() {
        let mut store = SetStore::new();
        let a = [
            entry(v4([10, 0, 0, 0], 8), None, None),
            entry(v4([192, 0, 2, 0], 24), Some(24), Some(32)),
        ];
        let b = [a[1], a[0], a[0]]; // reordered + duplicated
        let first = store.prefix_set(&a);
        let second = store.prefix_set(&b);
        assert!(Arc::ptr_eq(&first, &second));

        let cm = [CommunityMatch::Standard { value: 1 }];
        assert!(Arc::ptr_eq(
            &store.community_set(&cm),
            &store.community_set(&cm)
        ));

        // Reordered + duplicated ASN members intern to the same set.
        assert!(Arc::ptr_eq(
            &store.asn_set(&[64_500, 64_501, 64_502]),
            &store.asn_set(&[64_502, 64_500, 64_501, 64_500])
        ));

        let re = AsPathRegex::new("_65001_").unwrap();
        let interned = store.as_path_regex(&re);
        assert!(Arc::ptr_eq(
            &interned,
            &store.as_path_regex(&AsPathRegex::new("_65001_").unwrap())
        ));
        // Pattern interning shares the same entry and compiles only on a miss.
        assert!(Arc::ptr_eq(
            &interned,
            &store.as_path_regex_pattern("_65001_").unwrap()
        ));
        let fresh = store.as_path_regex_pattern("_65002_").unwrap();
        assert!(fresh.is_match("65002") && !fresh.is_match("65001"));
        assert!(Arc::ptr_eq(
            &fresh,
            &store.as_path_regex(&AsPathRegex::new("_65002_").unwrap())
        ));
        assert!(store.as_path_regex_pattern("(").is_err());
    }

    fn range(lo: u32, hi: u32) -> CommunityField {
        CommunityField::Range { lo, hi }
    }

    /// The bucketed pattern index agrees with a linear scan of every
    /// member criterion, for values on and around every field boundary,
    /// whichever field a pattern is bucketed by.
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one table of patterns and one boundary grid per kind read best together"
    )]
    fn community_set_patterns_agree_with_criteria_scan() {
        use rustbgpd_wire::{ExtendedCommunity, LargeCommunity};

        let any16 = range(0, 0xFFFF);
        let any32 = range(0, u32::MAX);
        let patterns = [
            // Standard: keyed by ASN, keyed by value, and unkeyed.
            CommunityPattern::Standard {
                asn: CommunityField::exact(64_496),
                value: any16,
            },
            CommunityPattern::Standard {
                asn: CommunityField::exact(64_497),
                value: range(100, 199),
            },
            CommunityPattern::Standard {
                asn: any16,
                value: CommunityField::exact(666),
            },
            CommunityPattern::Standard {
                asn: CommunityField::PrivateAs,
                value: range(7, 8),
            },
            // Large: keyed by global admin, and unkeyed.
            CommunityPattern::Large {
                global_admin: CommunityField::exact(64_496),
                local_data1: range(1, 9),
                local_data2: any32,
            },
            CommunityPattern::Large {
                global_admin: CommunityField::PrivateAs,
                local_data1: any32,
                local_data2: range(u32::MAX - 1, u32::MAX),
            },
            CommunityPattern::Large {
                global_admin: any32,
                local_data1: CommunityField::exact(7),
                local_data2: any32,
            },
            // Extended: RT keyed, RT unkeyed, RO keyed.
            CommunityPattern::RouteTarget {
                global: CommunityField::exact(64_496),
                local: any32,
            },
            CommunityPattern::RouteTarget {
                global: CommunityField::PrivateAs,
                local: range(1, 2),
            },
            CommunityPattern::RouteOrigin {
                global: CommunityField::exact(64_497),
                local: range(10, 20),
            },
        ];
        let exact = CommunityMatch::Standard {
            value: (64_499 << 16) | 1,
        };
        let set = CommunitySet::with_patterns([exact], patterns);
        let scan_standard =
            |c: u32| exact.matches_standard(c) || patterns.iter().any(|p| p.matches_standard(c));
        let scan_large = |lc: &LargeCommunity| patterns.iter().any(|p| p.matches_large(lc));
        let scan_ext = |ec: &ExtendedCommunity| patterns.iter().any(|p| p.matches_ec(ec));

        let edges = |points: &[u32]| -> Vec<u32> {
            points
                .iter()
                .flat_map(|&p| [p.saturating_sub(1), p, p.saturating_add(1)])
                .collect()
        };
        let halves = edges(&[
            0, 7, 8, 100, 199, 666, 64_496, 64_497, 64_499, 64_512, 65_534, 0xFFFF,
        ]);
        let words = edges(&[
            0,
            1,
            2,
            7,
            9,
            10,
            20,
            64_496,
            64_497,
            64_512,
            65_534,
            4_200_000_000,
            u32::MAX - 1,
            u32::MAX,
        ]);
        let mut hits = 0usize;
        for &hi in &halves {
            for &lo in &halves {
                if hi > 0xFFFF || lo > 0xFFFF {
                    continue;
                }
                let c = (hi << 16) | lo;
                assert_eq!(
                    set.contains_standard(c),
                    scan_standard(c),
                    "standard {hi}:{lo}"
                );
                hits += usize::from(scan_standard(c));
            }
        }
        for &ga in &words {
            for &l1 in &words {
                for &l2 in &[0, 1, u32::MAX - 2, u32::MAX - 1, u32::MAX] {
                    let lc = LargeCommunity::new(ga, l1, l2);
                    let ctx = RouteContext {
                        large_communities: std::slice::from_ref(&lc),
                        ..empty_ctx()
                    };
                    assert_eq!(set.matches(&ctx), scan_large(&lc), "large {ga}:{l1}:{l2}");
                    assert_eq!(set.contains_large(&lc), scan_large(&lc), "{ga}:{l1}:{l2}");
                    hits += usize::from(scan_large(&lc));
                }
            }
            for &local in &[0u32, 1, 2, 3, 9, 10, 20, 21, 0xFFFF] {
                let two_octet = |sub: u64| {
                    ExtendedCommunity::new(
                        (sub << 48) | (u64::from(ga & 0xFFFF) << 32) | u64::from(local),
                    )
                };
                let four_octet = |sub: u64| {
                    ExtendedCommunity::new(
                        (0x02 << 56) | (sub << 48) | (u64::from(ga) << 16) | u64::from(local),
                    )
                };
                for ec in [
                    two_octet(0x02),
                    two_octet(0x03),
                    four_octet(0x02),
                    four_octet(0x03),
                ] {
                    let ctx = RouteContext {
                        extended_communities: std::slice::from_ref(&ec),
                        ..empty_ctx()
                    };
                    assert_eq!(set.matches(&ctx), scan_ext(&ec), "ext {ec:?}");
                    assert_eq!(set.contains_ext(&ec), scan_ext(&ec), "ext {ec:?}");
                    hits += usize::from(scan_ext(&ec));
                }
            }
        }
        assert!(hits > 100, "the grid must exercise matches, got {hits}");
        // A standard value probes one ASN bucket (1), one value bucket (1)
        // and the unkeyed PRIVATE_AS pattern (1).
        assert_eq!(set.pattern_scan_bound(), 3);
    }

    #[test]
    fn pattern_scan_bound_counts_each_probed_bucket_once() {
        let check = |patterns: Vec<CommunityPattern>| {
            CommunitySet::with_patterns([], patterns).check_pattern_scan()
        };
        let max = u32::try_from(MAX_COMMUNITY_PATTERN_SCAN).unwrap();
        let large_bucket = |n: u32| {
            (0..n)
                .map(|i| CommunityPattern::Large {
                    global_admin: CommunityField::exact(64_496),
                    local_data1: CommunityField::exact(i),
                    local_data2: range(0, u32::MAX),
                })
                .collect::<Vec<_>>()
        };
        assert!(check(large_bucket(max)).is_ok());
        assert!(check(large_bucket(max + 1)).is_err());
        // 33 ranges under one ASN cost 33 comparisons, not 66: the value
        // bucket a community also probes is a different, empty bucket.
        let asn_ranges = |n: u32| {
            (0..n)
                .map(|i| CommunityPattern::Standard {
                    asn: CommunityField::exact(65_000),
                    value: range(2 * i, 2 * i + 1),
                })
                .collect::<Vec<_>>()
        };
        let set = CommunitySet::with_patterns([], asn_ranges(33));
        assert_eq!(set.pattern_scan_bound(), 33);
        assert!(set.check_pattern_scan().is_ok());
        // `65000:666` probes the full ASN bucket and the full value
        // bucket: 33 + 32 = 65.
        let mut both = asn_ranges(33);
        both.extend((0..32).map(|i| CommunityPattern::Standard {
            asn: range(2 * i, 2 * i + 1),
            value: CommunityField::exact(666),
        }));
        let err = check(both).expect_err("65 comparisons");
        assert!(err.contains("compared against 65 patterns"), "{err}");
        // Distinct buckets do not add up; exact members never count.
        let spread: Vec<CommunityPattern> = (0..1_000)
            .map(|asn| CommunityPattern::Standard {
                asn: CommunityField::exact(asn),
                value: range(0, 0xFFFF),
            })
            .collect();
        let exact = (0..1_000).map(|value| CommunityMatch::Standard { value });
        assert!(
            CommunitySet::with_patterns(exact, spread)
                .check_pattern_scan()
                .is_ok()
        );
        let unkeyed = |n: u32| {
            (0..n)
                .map(|i| CommunityPattern::Standard {
                    asn: range(0, i + 1),
                    value: range(0, 0xFFFF),
                })
                .collect::<Vec<_>>()
        };
        assert!(check(unkeyed(max)).is_ok());
        assert!(check(unkeyed(max + 1)).is_err());
    }

    /// Patterns live outside the exact member type, so exact members and
    /// the IR nodes carrying them keep their size.
    #[test]
    fn exact_members_and_ir_nodes_keep_their_size() {
        use std::mem::size_of;
        assert_eq!(size_of::<CommunityMatch>(), 16);
        assert_eq!(size_of::<crate::ir::MatchExpr>(), 32);
        // 16 bytes of it are the ordered prepend list.
        assert_eq!(size_of::<crate::ir::Term>(), 288);
        assert_eq!(size_of::<CommunityMember>(), 16);
        // One pointer for a set's optional pattern index.
        assert_eq!(size_of::<Option<Box<CommunityPatterns>>>(), 8);
    }

    /// The per-value probes `remove <kind> in SET` uses: exact members of
    /// each kind, and the exact-only standard probe that ignores patterns.
    #[test]
    fn per_value_probes_cover_exact_members_and_skip_patterns_when_asked() {
        use rustbgpd_wire::{ExtendedCommunity, LargeCommunity};

        let set = CommunitySet::with_patterns(
            [
                CommunityMatch::Standard {
                    value: rustbgpd_wire::COMMUNITY_NO_EXPORT,
                },
                CommunityMatch::LargeCommunity {
                    global_admin: 64_496,
                    local_data1: 1,
                    local_data2: 2,
                },
                CommunityMatch::RouteTarget {
                    global: 64_496,
                    local: 7,
                },
                CommunityMatch::RouteOrigin {
                    global: 64_497,
                    local: 8,
                },
                CommunityMatch::ExactExt(ExtendedCommunity::ORIGIN_VALIDATION_INVALID.as_u64()),
            ],
            [CommunityPattern::Standard {
                asn: CommunityField::exact(0xFFFF),
                value: range(0, 0xFFFF),
            }],
        );
        let no_advertise = rustbgpd_wire::COMMUNITY_NO_ADVERTISE;
        assert!(set.contains_standard(no_advertise));
        assert!(!set.contains_standard_exact(no_advertise));
        assert!(set.contains_standard_exact(rustbgpd_wire::COMMUNITY_NO_EXPORT));
        assert!(set.contains_large(&LargeCommunity::new(64_496, 1, 2)));
        assert!(!set.contains_large(&LargeCommunity::new(64_496, 1, 3)));
        // RT 64496:7 in its 2-octet and 4-octet encodings; RO 64497:8.
        let rt2 = ExtendedCommunity::new((0x02 << 48) | (64_496 << 32) | 7);
        let rt4 = ExtendedCommunity::new((0x0202 << 48) | (64_496 << 16) | 7);
        let ro = ExtendedCommunity::new((0x03 << 48) | (64_497 << 32) | 8);
        let rt_as_ro = ExtendedCommunity::new((0x03 << 48) | (64_496 << 32) | 7);
        assert!(set.contains_ext(&rt2) && set.contains_ext(&rt4) && set.contains_ext(&ro));
        assert!(!set.contains_ext(&rt_as_ro));
        assert!(set.contains_ext(&ExtendedCommunity::ORIGIN_VALIDATION_INVALID));
        assert!(!set.contains_ext(&ExtendedCommunity::ORIGIN_VALIDATION_VALID));
    }

    /// `ge` and `le` may equal each other, the prefix length and the address
    /// width, and go no further.
    #[test]
    fn length_bounds_are_inclusive() {
        for (len, ge, le, valid) in [
            (24, Some(24), Some(24), true),
            (0, Some(0), Some(0), true),
            (32, Some(32), Some(32), true),
            (24, Some(23), None, false),
            (24, None, Some(23), false),
            (24, Some(33), None, false),
            (24, None, Some(33), false),
            (24, Some(26), Some(25), false),
        ] {
            assert_eq!(
                check_length_bounds(len, 32, ge, le).is_ok(),
                valid,
                "/{len} ge {ge:?} le {le:?}"
            );
        }
    }

    /// One item per member of either set: its prefix when only one set holds
    /// it, `None` when both do.
    #[test]
    fn changed_roots_name_members_only_one_set_holds() {
        let (ten, private) = (v4([10, 0, 0, 0], 8), v4([192, 168, 0, 0], 16));
        let both = PrefixSet::new([ten, private].map(PrefixSetEntry::exact));
        let one = PrefixSet::new([PrefixSetEntry::exact(ten)]);
        for (old, next) in [(&one, &both), (&both, &one)] {
            let changed: Vec<_> = old.changed_roots(next).collect();
            assert_eq!(changed.len(), 2);
            assert!(changed.contains(&None) && changed.contains(&Some(private)));
        }
        // The same prefix with another length range is a changed member.
        let longer = PrefixSet::new([entry(ten, None, Some(24))]);
        assert!(one.changed_roots(&longer).any(|root| root == Some(ten)));
    }

    /// Each member form, exact and pattern, matches its community through the
    /// any-kind and the per-kind probe, and reports only its own kind.
    #[test]
    fn every_member_form_matches_through_its_own_kind_only() {
        use crate::ir::CommunityAttribute::{Extended, Large, Standard};
        use rustbgpd_wire::{ExtendedCommunity, LargeCommunity};

        let global = CommunityField::exact(64_496);
        let any16 = range(0, 0xFFFF);
        let any32 = range(0, u32::MAX);
        let value = (64_496 << 16) | 9;
        let opaque = ExtendedCommunity::new(0xdead_beef_0000_0001);
        let extended = [
            // RT 64496:7 and RO 64496:8.
            ExtendedCommunity::new((0x02 << 48) | (64_496 << 32) | 7),
            ExtendedCommunity::new((0x03 << 48) | (64_496 << 32) | 8),
            opaque,
        ];
        let route = RouteContext {
            communities: &[value],
            extended_communities: &extended,
            large_communities: &[LargeCommunity::new(64_496, 1, 2)],
            ..empty_ctx()
        };
        let exact = [
            (Standard, CommunityMatch::Standard { value }),
            (
                Extended,
                CommunityMatch::RouteTarget {
                    global: 64_496,
                    local: 7,
                },
            ),
            (
                Extended,
                CommunityMatch::RouteOrigin {
                    global: 64_496,
                    local: 8,
                },
            ),
            (Extended, CommunityMatch::ExactExt(opaque.as_u64())),
            (
                Large,
                CommunityMatch::LargeCommunity {
                    global_admin: 64_496,
                    local_data1: 1,
                    local_data2: 2,
                },
            ),
        ];
        let patterns = [
            (
                Standard,
                CommunityPattern::Standard {
                    asn: global,
                    value: any16,
                },
            ),
            (
                Standard,
                CommunityPattern::Standard {
                    asn: any16,
                    value: CommunityField::exact(9),
                },
            ),
            (
                Extended,
                CommunityPattern::RouteTarget {
                    global,
                    local: any32,
                },
            ),
            (
                Extended,
                CommunityPattern::RouteOrigin {
                    global,
                    local: any32,
                },
            ),
            (
                Large,
                CommunityPattern::Large {
                    global_admin: global,
                    local_data1: any32,
                    local_data2: any32,
                },
            ),
        ];
        let sets = exact
            .map(|(kind, member)| (kind, CommunitySet::new([member])))
            .into_iter()
            .chain(
                patterns.map(|(kind, member)| (kind, CommunitySet::with_patterns([], [member]))),
            );
        for (kind, set) in sets {
            assert!(set.matches(&route), "{set:?}");
            assert!(!set.matches(&empty_ctx()), "{set:?}");
            for probe in [Standard, Extended, Large] {
                let own = probe == kind;
                assert_eq!(set.has_kind(probe), own, "{probe:?} {set:?}");
                assert_eq!(set.matches_kind(&route, probe), own, "{probe:?} {set:?}");
            }
        }
    }

    /// Set identity is its members, whatever their order. The raw extended
    /// values differ only in which half holds which number.
    #[test]
    fn set_identity_follows_members_not_order() {
        let first = CommunityMatch::ExactExt(0x0000_0001_0000_0002);
        let second = CommunityMatch::ExactExt(0x0000_0002_0000_0001);
        let mut store = SetStore::new();
        assert!(Arc::ptr_eq(
            &store.community_set(&[first, second]),
            &store.community_set(&[second, first])
        ));
        assert!(!Arc::ptr_eq(
            &store.community_set(&[first]),
            &store.community_set(&[second])
        ));
        let mut paths = |patterns: &[&str]| {
            store
                .compile_as_path_set(patterns.iter().map(ToString::to_string).collect())
                .unwrap()
        };
        assert_ne!(paths(&["^65000$"]), paths(&["^65001$"]));
    }

    #[test]
    fn dataset_intersection_counts_records_not_matching_routes() {
        use crate::datasets::DatasetKind::{Asn, Community, Prefix};
        use crate::rpol::parse_dataset_text;

        for (kind, old, new, common) in [
            (Asn, "1\n10..20\n25\n", "1\n1\n10..20\n24..26\n", 2),
            (Community, "1:2\n3:*\n4:5\n", "3:*\n4:5\n1:*\n", 2),
            (
                Prefix,
                "10.0.0.0/8 le 24\n2001:db8::/32\n",
                "2001:db8::/32\n10.0.0.0/8 le 23\n",
                1,
            ),
        ] {
            let a = parse_dataset_text(old, kind).unwrap();
            let b = parse_dataset_text(new, kind).unwrap();
            assert_eq!(a.common_records(&b), common);
            assert_eq!(b.common_records(&a), common);
        }
    }

    fn empty_ctx() -> RouteContext<'static> {
        RouteContext {
            prefix: None,
            next_hop: None,
            extended_communities: &[],
            communities: &[],
            large_communities: &[],
            as_path_str: "",
            as_path: None,
            as_path_len: 0,
            origin_asn: None,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            peer_address: None,
            peer_asn: None,
            peer_group: None,
            route_type: None,
            family: None,
            evpn_route_type: None,
            local_pref: None,
            med: None,
        }
    }
}
