//! Bounded per-session retention of rejected inbound routes (LAN-472).
//!
//! The member-support half of the filtered-route surface: when the
//! import path rejects a unicast announcement — policy deny, OTC
//! route-leak, next-hop ownership, `AS_PATH`/RR loop, or RFC 7606
//! treat-as-withdraw — the identity is retained here together with its
//! canonical [`ImportRejectReason`] token and a compact attribute
//! summary, so `PolicyService.ListRejectedRoutes` (and through it
//! `rbgp rib received <peer> --rejected` and an Alice-LG-style looking
//! glass) can answer "why isn't my route accepted?" without the
//! operator having to know the prefix in advance.
//!
//! Deliberately a sibling of, not an extension to, the ADR-0073
//! [`super::import_decision_cache`]: that LRU mixes permits with denies
//! (a busy peer's accepted prefixes would evict the rejects this
//! surface exists to answer for) and offers only point lookups. This
//! store holds rejects exclusively and supports enumeration.
//!
//! Lifecycle: an entry is inserted (or refreshed) on rejection, removed
//! when the same `(AFI, SAFI, prefix, path_id)` identity is later
//! accepted or explicitly withdrawn, or when an RFC 7313 enhanced refresh
//! ends without the peer re-announcing it, and the whole store resets on
//! session reset — the same per-session contract as the decision cache.
//!
//! Bound: two independent caps, both enforced.
//!
//! Entry count: per-peer LRU cap from `[policy.reject_retention]
//! capacity` ([`DEFAULT_REJECT_RETENTION_CAPACITY`] = 1024). A reject
//! storm therefore converges on "the most recent `capacity` rejects",
//! never unbounded growth. The LRU is allocated on the first retained
//! rejection, so a healthy session with no rejected routes pays no
//! backing-store allocation.
//!
//! Entry size: [`RejectedRouteStore::insert`] truncates every entry's
//! wire-derived owned data — a hostile peer with maximal `AS_PATH` /
//! community attributes (worse under RFC 8654 Extended Messages) must
//! not be able to inflate retained entries to multiple KB across
//! hundreds of peers. The rendered AS-path and detail strings are
//! capped at [`MAX_RETAINED_AS_PATH_BYTES`] / [`MAX_RETAINED_DETAIL_BYTES`]
//! (a `…` marker replaces the tail); the community vectors are capped
//! at `MAX_RETAINED_COMMUNITIES` / `MAX_RETAINED_LARGE_COMMUNITIES`
//! with the dropped count recorded so the operator surface can render
//! "…and N more". Memory math with the caps enforced: worst-case heap
//! is 96 + 64 + 16×4 + 8×12 = 320 B, plus the inline key + entry
//! structs — ≤ 512 B per entry, pinned by the size-budget test below.
//! `1024 × 512 B ≈ 0.5 MiB` worst case per peer; a 500-peer route
//! server bounds at ~256 MiB only if *every* peer keeps a full storm
//! retained, and operators can lower the cap per deployment.

use std::collections::HashSet;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use lru::LruCache;
use rustbgpd_rpki::AspaInvalidHop;
use rustbgpd_telemetry::reason_labels::ImportRejectReason;
use rustbgpd_wire::{Afi, AspaValidation, LargeCommunity, RpkiValidation, Safi};

use super::import_decision_cache::ImportDecisionKey;

/// Default per-peer retention cap. Sized for the realistic
/// member-support case (an IXP member's leaked/misconfigured
/// announcements number in the tens to low thousands), not full-table
/// retention. See the module docs for the memory bound math.
pub const DEFAULT_REJECT_RETENTION_CAPACITY: usize = 1024;

/// Byte cap on a retained entry's rendered `as_path` string, marker
/// included. 96 bytes shows the first ~15 hops of even an all-4-octet
/// path — the leading portion is what identifies the announcement; a
/// hostile maximal `AS_PATH` is exactly what this cap exists to shed.
pub const MAX_RETAINED_AS_PATH_BYTES: usize = 96;

/// Byte cap on a retained entry's `detail` string, marker included.
/// Policy names and gate sub-reason tokens fit comfortably.
pub const MAX_RETAINED_DETAIL_BYTES: usize = 64;

/// Wire/API bound after appending an ASPA hop to `reason_detail`.
pub const MAX_RENDERED_REASON_DETAIL_BYTES: usize = 128;

/// Cap on retained standard communities; the excess is counted in
/// [`RejectedRouteEntry::communities_dropped`].
pub const MAX_RETAINED_COMMUNITIES: usize = 16;

/// Cap on retained large communities; the excess is counted in
/// [`RejectedRouteEntry::large_communities_dropped`].
pub const MAX_RETAINED_LARGE_COMMUNITIES: usize = 8;

/// Marker appended to a string field the retention bound truncated.
pub const RETENTION_TRUNCATION_MARKER: char = '…';

/// Truncate `s` to at most `max` bytes on a char boundary, replacing
/// the tail with [`RETENTION_TRUNCATION_MARKER`]. Rebuilds the string
/// so the retained allocation is exact — `String::truncate` alone
/// would keep the original (unbounded) capacity alive.
fn truncate_marked(s: &mut String, max: usize) {
    if s.len() <= max {
        return;
    }
    let mut end = max - RETENTION_TRUNCATION_MARKER.len_utf8();
    while !s.is_char_boundary(end) {
        end -= 1;
    }
    let mut bounded = String::with_capacity(end + RETENTION_TRUNCATION_MARKER.len_utf8());
    bounded.push_str(&s[..end]);
    bounded.push(RETENTION_TRUNCATION_MARKER);
    *s = bounded;
}

/// Render retained import-policy attribution. A named `.rpol` term extends
/// the existing policy detail as `policy:term`; named TOML/default denies
/// keep the policy-only form, and anonymous policies stay absent.
#[allow(
    dead_code,
    reason = "the isolated store-allocation tool omits the production inbound caller"
)]
pub(super) fn policy_reject_detail(policy: Option<&str>, term: Option<&str>) -> Option<String> {
    let policy = policy?;
    let mut detail =
        String::with_capacity(policy.len() + term.map_or(0, |term| term.len().saturating_add(1)));
    detail.push_str(policy);
    if let Some(term) = term {
        detail.push(':');
        detail.push_str(term);
    }
    truncate_marked(&mut detail, MAX_RETAINED_DETAIL_BYTES);
    Some(detail)
}

/// One retained rejection: the canonical reason token plus the compact
/// attribute summary a looking glass renders.
///
/// Attribute fields are best-effort: the policy-deny path fills them
/// all; the pre-policy safety gates (loops, treat-as-withdraw) fill
/// what was decodable — the reason token is always present and is the
/// load-bearing answer.
#[derive(Debug, Clone)]
pub struct RejectedRouteEntry {
    /// Canonical rejection mechanism token.
    pub reason: ImportRejectReason,
    /// Sub-mechanism detail: `policy:term` for a named `.rpol` term that
    /// rejected the route, the policy name for other `policy_reject`s,
    /// the canonical sub-reason token for the OTC / ownership / RR-loop
    /// gates, absent otherwise.
    pub detail: Option<String>,
    /// Wire next-hop the rejected announcement carried, when decoded.
    pub next_hop: Option<IpAddr>,
    /// Lossless `AS_PATH` rendering (`AsPath::to_aspath_string`), empty
    /// when the UPDATE carried none or the attribute was not decodable.
    pub as_path: String,
    /// Standard communities from the rejected UPDATE, capped at
    /// `MAX_RETAINED_COMMUNITIES`.
    pub communities: Vec<u32>,
    /// Count of standard communities dropped by the retention cap;
    /// 0 means `communities` is complete.
    pub communities_dropped: u32,
    /// Large communities from the rejected UPDATE, capped at
    /// `MAX_RETAINED_LARGE_COMMUNITIES`.
    pub large_communities: Vec<LargeCommunity>,
    /// Count of large communities dropped by the retention cap;
    /// 0 means `large_communities` is complete.
    pub large_communities_dropped: u32,
    /// RPKI verdict, absent if a gate rejected the route before evaluation.
    pub rpki: Option<RpkiValidation>,
    /// ASPA verdict, absent if a gate rejected the route before evaluation.
    pub aspa: Option<AspaValidation>,
    /// First proven ASPA `NotProviderPlus` hop at rejection time.
    pub aspa_invalid_hop: Option<AspaInvalidHop>,
    /// Wall-clock time of the rejection.
    pub rejected_at: SystemTime,
}

impl RejectedRouteEntry {
    pub fn set_aspa_invalid_hop(&mut self, customer_asn: u32, provider_asn: u32) {
        self.aspa_invalid_hop = Some(AspaInvalidHop {
            customer_asn,
            provider_asn,
        });
    }

    #[must_use]
    pub fn take_rendered_reason_detail(&mut self) -> String {
        let detail = self.detail.take();
        let Some(hop) = self.aspa_invalid_hop else {
            return detail.unwrap_or_default();
        };
        let suffix = format!(
            "aspa_not_provider customer={} provider={}",
            hop.customer_asn, hop.provider_asn
        );
        let Some(mut detail) = detail else {
            return suffix;
        };
        let prefix_budget = MAX_RENDERED_REASON_DETAIL_BYTES - suffix.len() - 3;
        truncate_marked(&mut detail, prefix_budget);
        detail.push_str(" | ");
        detail.push_str(&suffix);
        detail
    }

    /// Enforce the per-entry byte bound: truncate the string fields
    /// (marker appended) and cap the community vectors, recording the
    /// dropped counts. `RejectedRouteStore::insert` applies this to
    /// every entry, so the documented ≤ 512 B budget is a property of
    /// the store, not an assumption about callers. Idempotent — an
    /// already-bounded entry is untouched. Callers that clone one
    /// summary across many rejected identities should call it once
    /// before cloning so the clones are bounded too.
    pub fn enforce_bounds(&mut self) {
        truncate_marked(&mut self.as_path, MAX_RETAINED_AS_PATH_BYTES);
        if let Some(detail) = self.detail.as_mut() {
            truncate_marked(detail, MAX_RETAINED_DETAIL_BYTES);
        }
        if self.communities.len() > MAX_RETAINED_COMMUNITIES {
            self.communities_dropped =
                u32::try_from(self.communities.len() - MAX_RETAINED_COMMUNITIES)
                    .unwrap_or(u32::MAX);
            self.communities.truncate(MAX_RETAINED_COMMUNITIES);
            self.communities.shrink_to_fit();
        }
        if self.large_communities.len() > MAX_RETAINED_LARGE_COMMUNITIES {
            self.large_communities_dropped =
                u32::try_from(self.large_communities.len() - MAX_RETAINED_LARGE_COMMUNITIES)
                    .unwrap_or(u32::MAX);
            self.large_communities
                .truncate(MAX_RETAINED_LARGE_COMMUNITIES);
            self.large_communities.shrink_to_fit();
        }
    }
}

/// The session's reply to a `ListRejectedRoutes` query.
#[derive(Debug, Clone)]
pub struct RejectedRoutesReply {
    /// Process-local store identity. Changes on reset and replacement.
    pub store_instance: u64,
    /// Whether this session retains rejected routes at all
    /// (`[policy.reject_retention] enabled`, snapshotted at session
    /// build). `false` means an empty listing is a configuration fact,
    /// not "nothing was rejected".
    pub enabled: bool,
    /// The session's retention cap, so the caller can render "showing
    /// the most recent N" honestly when the store is full.
    pub capacity: usize,
    /// Number of retained rejections displaced by this session's LRU
    /// since its last reset. Zero is authoritative, not inferred from
    /// the current store length.
    pub evictions_since_reset: u64,
    /// Every retained rejection on this page (or the whole store when unpaged),
    /// sorted by key for stable output.
    pub entries: Vec<(ImportDecisionKey, RejectedRouteEntry)>,
    /// True when at least one retained entry follows the last item in `entries`
    /// (only set for paged queries).
    pub has_more: bool,
    /// Total retained entries in the store at snapshot time.
    pub total_count: u64,
}

static NEXT_STORE: AtomicU64 = AtomicU64::new(1);

/// Bounded per-session LRU of rejected inbound routes.
///
/// Not `Send`/`Sync` on its own — the session owns it and services
/// queries on its command path, exactly like the import-decision cache.
#[derive(Debug)]
pub struct RejectedRouteStore {
    pub(super) instance: u64,
    /// Built on first insert. `LruCache::new` eagerly reserves its hash
    /// index at `capacity`, so constructing it with the session would
    /// charge every peer even when the peer has no rejected routes.
    entries: Option<LruCache<ImportDecisionKey, RejectedRouteEntry>>,
    capacity: usize,
    evictions_since_reset: u64,
    /// Retained IPv4/IPv6-unicast policy rejections, indexed by
    /// [`Self::unicast_index`].
    policy_rejects: [u64; 2],
    /// Retained IPv4/IPv6-unicast rejections whose route stays in the peer's
    /// pre-policy Adj-RIB-In: every reason except RFC 7606 treat-as-withdraw,
    /// which removes the route instead.
    resident_rejects: [u64; 2],
}

impl RejectedRouteStore {
    /// Create a store with the given per-peer capacity, clamped to at
    /// least 1 (same convention as the decision cache).
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        let cap = cap.max(1);
        Self {
            instance: NEXT_STORE.fetch_add(1, Ordering::Relaxed),
            entries: None,
            capacity: cap,
            evictions_since_reset: 0,
            policy_rejects: [0; 2],
            resident_rejects: [0; 2],
        }
    }

    /// The backing LRU, built without reserving the configured maximum. Its
    /// bound is installed while the lazily created cache is still empty, before
    /// the first retained rejection is pushed.
    fn storage(&mut self) -> &mut LruCache<ImportDecisionKey, RejectedRouteEntry> {
        self.entries.get_or_insert_with(|| {
            let mut entries = LruCache::unbounded();
            let capacity =
                NonZeroUsize::new(self.capacity).expect("capacity is clamped to at least 1");
            entries.resize(capacity);
            entries
        })
    }

    /// Insert or refresh a rejection. On overflow the least-recently
    /// rejected entry is evicted — under a storm the store converges on
    /// the most recent rejects, which is what a "why isn't my route in
    /// right now?" query wants. The entry's byte bound is enforced here
    /// ([`RejectedRouteEntry::enforce_bounds`]), so nothing retained
    /// can exceed the documented per-entry budget.
    pub fn insert(&mut self, key: ImportDecisionKey, mut entry: RejectedRouteEntry) -> Option<u64> {
        entry.enforce_bounds();
        let capacity = self.capacity;
        let incoming = (Self::unicast_index(&key), entry.reason);
        let (refresh, removed) = {
            let entries = self.storage();
            let refresh = entries.contains(&key);
            let removed = entries.push(key, entry);
            (refresh, removed)
        };
        if let Some((removed_key, removed_entry)) = removed.as_ref() {
            self.account(
                Self::unicast_index(removed_key),
                removed_entry.reason,
                false,
            );
        }
        self.account(incoming.0, incoming.1, true);
        let displaced = removed.is_some() && !refresh;
        if displaced {
            self.evictions_since_reset = self.evictions_since_reset.saturating_add(1);
        }
        let entries = self.entries.as_ref().expect("insert initialized storage");
        debug_assert!(entries.len() <= capacity);
        displaced.then_some(self.evictions_since_reset)
    }

    /// Remove the entry for an identity that was subsequently accepted
    /// or explicitly withdrawn. No-op when absent.
    pub fn remove(&mut self, key: &ImportDecisionKey) {
        let removed = self.entries.as_mut().and_then(|entries| entries.pop(key));
        if let Some(entry) = removed {
            self.account(Self::unicast_index(key), entry.reason, false);
        }
    }

    /// Whether `key` is retained, without touching LRU recency.
    #[allow(
        dead_code,
        reason = "the isolated store-allocation tool omits the offline import caller"
    )]
    pub(super) fn contains(&self, key: &ImportDecisionKey) -> bool {
        (self.entries.as_ref()).is_some_and(|entries| entries.contains(key))
    }

    /// Retained identities of one family, unordered, without touching LRU
    /// recency. Bounded by the cap; used to snapshot an RFC 7313 refresh.
    #[allow(
        dead_code,
        reason = "the isolated store-allocation tool omits the production refresh caller"
    )]
    pub(super) fn family_keys(&self, afi: Afi, safi: Safi) -> HashSet<ImportDecisionKey> {
        self.entries.as_ref().map_or_else(HashSet::new, |entries| {
            entries
                .iter()
                .map(|(key, _)| key)
                .filter(|key| key.afi == afi && key.safi == safi)
                .cloned()
                .collect()
        })
    }

    /// Drop everything — session reset, same contract as
    /// [`super::import_decision_cache::ImportDecisionCache::clear`].
    pub fn clear(&mut self) {
        *self = Self::with_capacity(self.capacity);
    }

    /// Number of retained rejections (the gauge value).
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.as_ref().map_or(0, LruCache::len)
    }

    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.as_ref().is_none_or(LruCache::is_empty)
    }

    /// The configured cap, echoed on the query reply.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Retained rejections displaced since the session's last reset.
    #[must_use]
    pub fn evictions_since_reset(&self) -> u64 {
        self.evictions_since_reset
    }

    /// Exact retained policy-rejection counts. Callers decide whether the
    /// store is authoritative from its configuration and eviction history.
    #[must_use]
    pub fn policy_reject_counts(&self) -> (u64, u64) {
        (self.policy_rejects[0], self.policy_rejects[1])
    }

    /// Exact retained IPv4/IPv6-unicast rejections whose route remains in
    /// the pre-policy Adj-RIB-In (every reason except treat-as-withdraw).
    /// Authority is decided by the caller, as for
    /// [`Self::policy_reject_counts`].
    #[must_use]
    pub fn resident_reject_counts(&self) -> (u64, u64) {
        (self.resident_rejects[0], self.resident_rejects[1])
    }

    fn unicast_index(key: &ImportDecisionKey) -> Option<usize> {
        match (key.afi, key.safi) {
            (Afi::Ipv4, Safi::Unicast) => Some(0),
            (Afi::Ipv6, Safi::Unicast) => Some(1),
            _ => None,
        }
    }

    fn account(&mut self, family: Option<usize>, reason: ImportRejectReason, add: bool) {
        let Some(index) = family else {
            return;
        };
        let step = |count: &mut u64| {
            *count = if add {
                count
                    .checked_add(1)
                    .expect("retained reject count overflowed store cardinality")
            } else {
                count
                    .checked_sub(1)
                    .expect("retained reject count drifted below zero")
            };
        };
        if reason == ImportRejectReason::PolicyReject {
            step(&mut self.policy_rejects[index]);
        }
        if reason != ImportRejectReason::TreatAsWithdraw {
            step(&mut self.resident_rejects[index]);
        }
    }

    /// Clone out one canonically sorted page of retained rejections, ordered by
    /// `(AFI, SAFI, prefix, path_id)`. Only keys strictly greater than `after`
    /// are selected via `select_nth_unstable` in O(N) time and only the
    /// returned page is sorted and cloned. When `page_size` is `None`, returns
    /// the whole store.
    #[must_use]
    pub fn snapshot_page(
        &self,
        after: Option<&ImportDecisionKey>,
        page_size: Option<usize>,
    ) -> (Vec<(ImportDecisionKey, RejectedRouteEntry)>, bool, u64) {
        let sort_key = |k: &ImportDecisionKey| (k.afi as u16, k.safi as u8, k.prefix, k.path_id);
        self.snapshot_page_with_cmp(after, page_size, |a, b| sort_key(a).cmp(&sort_key(b)))
    }

    fn snapshot_page_with_cmp(
        &self,
        after: Option<&ImportDecisionKey>,
        page_size: Option<usize>,
        mut cmp: impl FnMut(&ImportDecisionKey, &ImportDecisionKey) -> std::cmp::Ordering,
    ) -> (Vec<(ImportDecisionKey, RejectedRouteEntry)>, bool, u64) {
        let Some(entries) = self.entries.as_ref() else {
            return (Vec::new(), false, 0);
        };
        let total_count = u64::try_from(entries.len()).unwrap_or(u64::MAX);
        let mut keys: Vec<&ImportDecisionKey> = entries
            .iter()
            .map(|(k, _)| k)
            .filter(|k| after.is_none_or(|bound| cmp(k, bound).is_gt()))
            .collect();
        let has_more = match page_size {
            Some(0) => {
                let more = !keys.is_empty();
                keys.clear();
                more
            }
            Some(limit) => {
                let more = if keys.len() > limit {
                    keys.select_nth_unstable_by(limit, |a, b| cmp(a, b));
                    keys.truncate(limit);
                    true
                } else {
                    false
                };
                keys.sort_unstable_by(|a, b| cmp(a, b));
                more
            }
            None => {
                keys.sort_unstable_by(|a, b| cmp(a, b));
                false
            }
        };
        let out = keys
            .into_iter()
            .filter_map(|k| entries.peek(k).map(|v| (k.clone(), v.clone())))
            .collect();
        (out, has_more, total_count)
    }

    /// Clone out every retained rejection, sorted by
    /// `(AFI, SAFI, prefix, path_id)` for a stable listing. Bounded by
    /// the cap, so the clone is fine for a diagnostic query path.
    #[cfg(test)]
    #[must_use]
    pub fn snapshot(&self) -> Vec<(ImportDecisionKey, RejectedRouteEntry)> {
        self.snapshot_page(None, None).0
    }

    /// Whether the store has no backing LRU allocation. An empty-store
    /// assertion is insufficient because an eagerly allocated LRU is
    /// empty too.
    #[cfg(test)]
    pub(super) fn is_unallocated(&self) -> bool {
        self.entries.is_none()
    }
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, Ipv6Addr};

    use rustbgpd_wire::{Afi, Ipv4Prefix, Ipv6Prefix, Prefix, Safi};

    use super::*;

    fn key(octet: u8) -> ImportDecisionKey {
        ImportDecisionKey {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, octet), 32)),
            path_id: 0,
        }
    }

    fn v6_key(segment: u16) -> ImportDecisionKey {
        ImportDecisionKey {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            prefix: Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::new(0x2001, 0xdb8, segment, 0, 0, 0, 0, 0),
                64,
            )),
            path_id: 0,
        }
    }

    fn snapshot_policy_reject_counts(store: &RejectedRouteStore) -> (u64, u64) {
        store
            .snapshot()
            .into_iter()
            .filter(|(_, entry)| entry.reason == ImportRejectReason::PolicyReject)
            .fold((0, 0), |(ipv4, ipv6), (key, _)| match (key.afi, key.safi) {
                (Afi::Ipv4, Safi::Unicast) => (ipv4 + 1, ipv6),
                (Afi::Ipv6, Safi::Unicast) => (ipv4, ipv6 + 1),
                _ => (ipv4, ipv6),
            })
    }

    fn snapshot_resident_reject_counts(store: &RejectedRouteStore) -> (u64, u64) {
        store
            .snapshot()
            .into_iter()
            .filter(|(_, entry)| entry.reason != ImportRejectReason::TreatAsWithdraw)
            .fold((0, 0), |(ipv4, ipv6), (key, _)| match (key.afi, key.safi) {
                (Afi::Ipv4, Safi::Unicast) => (ipv4 + 1, ipv6),
                (Afi::Ipv6, Safi::Unicast) => (ipv4, ipv6 + 1),
                _ => (ipv4, ipv6),
            })
    }

    fn assert_policy_reject_counts(store: &RejectedRouteStore, expected: (u64, u64)) {
        assert_eq!(store.policy_reject_counts(), expected);
        assert_eq!(
            store.policy_reject_counts(),
            snapshot_policy_reject_counts(store),
            "constant-time accounting must match the test-only store scan"
        );
        assert_eq!(
            store.resident_reject_counts(),
            snapshot_resident_reject_counts(store),
            "constant-time resident accounting must match the test-only store scan"
        );
    }

    fn entry(reason: ImportRejectReason) -> RejectedRouteEntry {
        RejectedRouteEntry {
            reason,
            detail: None,
            next_hop: None,
            as_path: String::new(),
            communities: Vec::new(),
            communities_dropped: 0,
            large_communities: Vec::new(),
            large_communities_dropped: 0,
            rpki: Some(RpkiValidation::NotFound),
            aspa: Some(AspaValidation::Unknown),
            aspa_invalid_hop: None,
            rejected_at: SystemTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn insert_then_snapshot_returns_entry() {
        let mut store = RejectedRouteStore::with_capacity(4);
        store.insert(key(1), entry(ImportRejectReason::PolicyReject));
        assert_eq!(store.entries.as_ref().unwrap().cap().get(), 4);
        let snap = store.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].0, key(1));
        assert_eq!(snap[0].1.reason, ImportRejectReason::PolicyReject);
    }

    /// Red proof: suffix/prefix/cap and no-hop bytes are exact; detail must move, not clone.
    #[test]
    fn reason_detail_appends_bounded_aspa_hop_suffix() {
        let mut rejected = entry(ImportRejectReason::PolicyReject);
        rejected.detail = Some("member-import".to_owned());
        assert_eq!(rejected.take_rendered_reason_detail(), "member-import");
        assert_eq!(rejected.detail, None);
        rejected.set_aspa_invalid_hop(u32::MAX, u32::MAX);
        rejected.detail = Some(String::new());
        assert_eq!(
            rejected.take_rendered_reason_detail(),
            " | aspa_not_provider customer=4294967295 provider=4294967295"
        );
        rejected.detail = Some("p".repeat(500));
        let rendered = rejected.take_rendered_reason_detail();
        assert!(rendered.len() <= MAX_RENDERED_REASON_DETAIL_BYTES);
        assert!(rendered.starts_with('p'));
        assert!(rendered.contains(" | aspa_not_provider customer=4294967295 provider=4294967295"));
    }

    #[test]
    fn policy_detail_joins_term_and_preserves_bounded_fallbacks() {
        assert_eq!(
            policy_reject_detail(Some("member-import"), Some("bogon-guard")).as_deref(),
            Some("member-import:bogon-guard")
        );
        assert_eq!(
            policy_reject_detail(Some("toml-import"), None).as_deref(),
            Some("toml-import")
        );
        assert_eq!(policy_reject_detail(None, Some("deny-all")), None);

        let policy = "p".repeat(40);
        let term = "t".repeat(40);
        let bounded = policy_reject_detail(Some(&policy), Some(&term)).unwrap();
        assert!(bounded.len() <= MAX_RETAINED_DETAIL_BYTES);
        assert!(bounded.ends_with(RETENTION_TRUNCATION_MARKER));
    }

    #[test]
    fn cap_evicts_least_recent_reject() {
        let mut store = RejectedRouteStore::with_capacity(2);
        store.insert(key(1), entry(ImportRejectReason::PolicyReject));
        store.insert(key(2), entry(ImportRejectReason::OtcRouteLeak));
        assert_eq!(
            store.insert(key(3), entry(ImportRejectReason::AsPathLoop)),
            Some(1)
        );
        assert_eq!(store.len(), 2, "bounded at capacity");
        let keys: Vec<_> = store.snapshot().into_iter().map(|(k, _)| k).collect();
        assert!(!keys.contains(&key(1)), "oldest reject evicted");
        assert!(keys.contains(&key(2)) && keys.contains(&key(3)));
    }

    #[test]
    fn reinsert_refreshes_lru_position() {
        let mut store = RejectedRouteStore::with_capacity(2);
        store.insert(key(1), entry(ImportRejectReason::PolicyReject));
        store.insert(key(2), entry(ImportRejectReason::PolicyReject));
        // Refresh key(1); key(2) becomes the LRU victim.
        store.insert(key(1), entry(ImportRejectReason::RrLoop));
        assert_eq!(store.evictions_since_reset(), 0, "refresh is not loss");
        store.insert(key(3), entry(ImportRejectReason::PolicyReject));
        let keys: Vec<_> = store.snapshot().into_iter().map(|(k, _)| k).collect();
        assert!(keys.contains(&key(1)), "refreshed entry survives");
        assert!(!keys.contains(&key(2)), "stale entry evicted");
    }

    #[test]
    fn policy_reject_counts_cover_refresh_reason_replacement_and_removal() {
        let mut store = RejectedRouteStore::with_capacity(4);
        assert_policy_reject_counts(&store, (0, 0));

        store.insert(key(1), entry(ImportRejectReason::PolicyReject));
        store.insert(v6_key(1), entry(ImportRejectReason::PolicyReject));
        assert_policy_reject_counts(&store, (1, 1));

        // Same-key refresh subtracts the returned old entry before adding the
        // replacement, so it neither double-counts nor changes authority.
        store.insert(key(1), entry(ImportRejectReason::PolicyReject));
        assert_policy_reject_counts(&store, (1, 1));
        assert_eq!(store.evictions_since_reset(), 0);

        store.insert(key(1), entry(ImportRejectReason::OtcRouteLeak));
        assert_policy_reject_counts(&store, (0, 1));
        store.insert(key(1), entry(ImportRejectReason::PolicyReject));
        assert_policy_reject_counts(&store, (1, 1));

        store.remove(&key(1));
        assert_policy_reject_counts(&store, (0, 1));
        store.remove(&key(1));
        assert_policy_reject_counts(&store, (0, 1));
        store.remove(&v6_key(1));
        assert_policy_reject_counts(&store, (0, 0));
    }

    #[test]
    fn policy_reject_counts_cover_every_eviction_contribution_combination() {
        let cases = [
            (
                ImportRejectReason::PolicyReject,
                Afi::Ipv4,
                ImportRejectReason::PolicyReject,
                Afi::Ipv6,
                (0, 1),
            ),
            (
                ImportRejectReason::PolicyReject,
                Afi::Ipv4,
                ImportRejectReason::OtcRouteLeak,
                Afi::Ipv6,
                (0, 0),
            ),
            (
                ImportRejectReason::OtcRouteLeak,
                Afi::Ipv4,
                ImportRejectReason::PolicyReject,
                Afi::Ipv6,
                (0, 1),
            ),
            (
                ImportRejectReason::OtcRouteLeak,
                Afi::Ipv4,
                ImportRejectReason::AsPathLoop,
                Afi::Ipv6,
                (0, 0),
            ),
            (
                ImportRejectReason::PolicyReject,
                Afi::Ipv6,
                ImportRejectReason::PolicyReject,
                Afi::Ipv4,
                (1, 0),
            ),
            (
                ImportRejectReason::PolicyReject,
                Afi::Ipv6,
                ImportRejectReason::OtcRouteLeak,
                Afi::Ipv4,
                (0, 0),
            ),
            (
                ImportRejectReason::OtcRouteLeak,
                Afi::Ipv6,
                ImportRejectReason::PolicyReject,
                Afi::Ipv4,
                (1, 0),
            ),
            (
                ImportRejectReason::OtcRouteLeak,
                Afi::Ipv6,
                ImportRejectReason::AsPathLoop,
                Afi::Ipv4,
                (0, 0),
            ),
        ];
        for (old_reason, old_afi, new_reason, new_afi, expected) in cases {
            let mut store = RejectedRouteStore::with_capacity(1);
            let old_key = match old_afi {
                Afi::Ipv4 => key(1),
                Afi::Ipv6 => v6_key(1),
                _ => unreachable!(),
            };
            let new_key = match new_afi {
                Afi::Ipv4 => key(2),
                Afi::Ipv6 => v6_key(2),
                _ => unreachable!(),
            };
            store.insert(old_key, entry(old_reason));
            assert_eq!(store.insert(new_key, entry(new_reason)), Some(1));
            assert_policy_reject_counts(&store, expected);
        }
    }

    /// Every reason except treat-as-withdraw leaves the route in the
    /// pre-policy Adj-RIB-In, across insert, reason replacement, eviction,
    /// removal and clear.
    #[test]
    fn resident_reject_counts_exclude_only_treat_as_withdraw() {
        let mut store = RejectedRouteStore::with_capacity(4);
        store.insert(key(1), entry(ImportRejectReason::PolicyReject));
        store.insert(key(2), entry(ImportRejectReason::AsPathLoop));
        store.insert(v6_key(1), entry(ImportRejectReason::OtcRouteLeak));
        store.insert(v6_key(2), entry(ImportRejectReason::TreatAsWithdraw));
        assert_eq!(store.resident_reject_counts(), (2, 1));
        assert_policy_reject_counts(&store, (1, 0));

        store.insert(key(2), entry(ImportRejectReason::TreatAsWithdraw));
        assert_eq!(store.resident_reject_counts(), (1, 1));
        store.insert(v6_key(2), entry(ImportRejectReason::NextHopOwnership));
        assert_eq!(store.resident_reject_counts(), (1, 2));

        // Evicts key(1), the least recently rejected entry.
        assert_eq!(
            store.insert(key(3), entry(ImportRejectReason::RrLoop)),
            Some(1)
        );
        assert_eq!(store.resident_reject_counts(), (1, 2));
        assert_policy_reject_counts(&store, (0, 0));

        store.remove(&v6_key(1));
        assert_eq!(store.resident_reject_counts(), (1, 1));
        store.clear();
        assert_eq!(store.resident_reject_counts(), (0, 0));
    }

    #[test]
    fn policy_reject_counts_exclude_non_unicast_and_non_ip_families() {
        let mut store = RejectedRouteStore::with_capacity(4);
        let mut vpn = key(1);
        vpn.safi = Safi::MplsVpn;
        let mut l2 = key(2);
        l2.afi = Afi::L2Vpn;
        store.insert(vpn, entry(ImportRejectReason::PolicyReject));
        store.insert(l2, entry(ImportRejectReason::PolicyReject));
        assert_policy_reject_counts(&store, (0, 0));
    }

    #[test]
    fn remove_and_clear() {
        let mut store = RejectedRouteStore::with_capacity(4);
        assert!(store.is_unallocated());
        store.insert(key(1), entry(ImportRejectReason::PolicyReject));
        store.insert(key(2), entry(ImportRejectReason::PolicyReject));
        assert!(!store.is_unallocated());
        store.remove(&key(1));
        assert_eq!(store.len(), 1);
        store.remove(&key(9)); // absent → no-op
        store.clear();
        assert!(store.is_empty());
        assert_eq!(store.evictions_since_reset(), 0);
        assert_policy_reject_counts(&store, (0, 0));
        assert!(
            store.is_unallocated(),
            "session reset must release the backing LRU allocation"
        );
    }

    #[test]
    fn eviction_count_saturates() {
        let mut store = RejectedRouteStore::with_capacity(1);
        store.insert(key(1), entry(ImportRejectReason::PolicyReject));
        store.evictions_since_reset = u64::MAX;
        assert_eq!(
            store.insert(key(2), entry(ImportRejectReason::PolicyReject)),
            Some(u64::MAX)
        );
    }

    #[test]
    fn snapshot_is_sorted_by_key() {
        let mut store = RejectedRouteStore::with_capacity(8);
        store.insert(key(9), entry(ImportRejectReason::PolicyReject));
        store.insert(key(1), entry(ImportRejectReason::PolicyReject));
        store.insert(key(5), entry(ImportRejectReason::PolicyReject));
        let keys: Vec<_> = store.snapshot().into_iter().map(|(k, _)| k).collect();
        assert_eq!(keys, vec![key(1), key(5), key(9)]);
    }

    #[test]
    fn zero_capacity_is_clamped_to_at_least_one() {
        let mut store = RejectedRouteStore::with_capacity(0);
        store.insert(key(1), entry(ImportRejectReason::PolicyReject));
        assert_eq!(store.len(), 1);
        assert_eq!(store.capacity(), 1);
    }

    /// Maximal wire-derived data is truncated at insert time: strings
    /// carry the marker, community vectors carry the dropped counts,
    /// and an already-bounded entry passes through untouched.
    #[test]
    fn insert_enforces_byte_bounds_with_truncation_markers() {
        let mut store = RejectedRouteStore::with_capacity(4);
        let mut oversized = entry(ImportRejectReason::PolicyReject);
        oversized.as_path = (0..2000).map(|_| "65001 ").collect();
        oversized.detail = Some("p".repeat(500));
        oversized.communities = (0..300).collect();
        oversized.large_communities = (0..300)
            .map(|i| LargeCommunity {
                global_admin: 65001,
                local_data1: i,
                local_data2: 0,
            })
            .collect();
        store.insert(key(1), oversized);
        let (_, bounded) = &store.snapshot()[0];
        assert!(bounded.as_path.len() <= MAX_RETAINED_AS_PATH_BYTES);
        assert!(bounded.as_path.ends_with(RETENTION_TRUNCATION_MARKER));
        let detail = bounded.detail.as_deref().unwrap();
        assert!(detail.len() <= MAX_RETAINED_DETAIL_BYTES);
        assert!(detail.ends_with(RETENTION_TRUNCATION_MARKER));
        assert_eq!(bounded.communities.len(), MAX_RETAINED_COMMUNITIES);
        assert_eq!(
            bounded.communities_dropped as usize,
            300 - MAX_RETAINED_COMMUNITIES
        );
        assert_eq!(
            bounded.large_communities.len(),
            MAX_RETAINED_LARGE_COMMUNITIES
        );
        assert_eq!(
            bounded.large_communities_dropped as usize,
            300 - MAX_RETAINED_LARGE_COMMUNITIES
        );
        assert!(
            bounded.communities.capacity() <= MAX_RETAINED_COMMUNITIES,
            "truncation must release the oversized allocation"
        );

        let mut small = entry(ImportRejectReason::OtcRouteLeak);
        small.as_path = "65001 65002".to_owned();
        small.communities = vec![1, 2, 3];
        store.insert(key(2), small);
        let snap = store.snapshot();
        let (_, kept) = snap.iter().find(|(k, _)| *k == key(2)).unwrap();
        assert_eq!(kept.as_path, "65001 65002", "under-cap fields untouched");
        assert_eq!(kept.communities_dropped, 0);
    }

    /// Pin the documented ≤ 512 B per-entry budget against the real
    /// type sizes: worst-case retained heap under the caps plus the
    /// inline key + entry structs must fit. Fails on any field or cap
    /// change that would silently break the module-doc math.
    #[test]
    fn worst_case_entry_fits_documented_byte_budget() {
        let worst_heap = MAX_RETAINED_AS_PATH_BYTES
            + MAX_RETAINED_DETAIL_BYTES
            + MAX_RETAINED_COMMUNITIES * size_of::<u32>()
            + MAX_RETAINED_LARGE_COMMUNITIES * size_of::<LargeCommunity>();
        let inline = size_of::<ImportDecisionKey>() + size_of::<RejectedRouteEntry>();
        assert!(
            worst_heap + inline <= 512,
            "worst-case entry {worst_heap} heap + {inline} inline bytes exceeds the \
             documented 512 B budget — retune the retention caps"
        );
    }

    #[test]
    fn snapshot_page_walks_sorted_entries_without_gaps_or_duplicates() {
        let mut store = RejectedRouteStore::with_capacity(16);
        for octet in [4u8, 1, 3, 2, 5] {
            let key = ImportDecisionKey {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                prefix: Prefix::V4(Ipv4Prefix::new(
                    std::net::Ipv4Addr::new(198, 51, 100, octet),
                    32,
                )),
                path_id: 0,
            };
            store.insert(
                key,
                RejectedRouteEntry {
                    reason: ImportRejectReason::PolicyReject,
                    detail: None,
                    next_hop: None,
                    as_path: String::new(),
                    communities: Vec::new(),
                    communities_dropped: 0,
                    large_communities: Vec::new(),
                    large_communities_dropped: 0,
                    rpki: Some(RpkiValidation::NotFound),
                    aspa: Some(AspaValidation::Unknown),
                    aspa_invalid_hop: None,
                    rejected_at: SystemTime::UNIX_EPOCH,
                },
            );
        }

        let mut collected = Vec::new();
        let mut after = None;
        let mut pages = 0;
        loop {
            let (entries, has_more, total_count) = store.snapshot_page(after.as_ref(), Some(2));
            assert_eq!(total_count, 5);
            pages += 1;
            after = entries.last().map(|(k, _)| k.clone());
            collected.extend(entries.into_iter().map(|(k, _)| k.prefix));
            if !has_more {
                break;
            }
        }
        assert_eq!(pages, 3);
        let expected: Vec<Prefix> = (1u8..=5)
            .map(|o| {
                Prefix::V4(Ipv4Prefix::new(
                    std::net::Ipv4Addr::new(198, 51, 100, o),
                    32,
                ))
            })
            .collect();
        assert_eq!(collected, expected);
    }

    #[test]
    fn snapshot_page_selects_without_sorting_whole_store() {
        const TOTAL: usize = 16_384;
        const PAGE: usize = 16;
        let mut store = RejectedRouteStore::with_capacity(TOTAL);
        let entry = RejectedRouteEntry {
            reason: ImportRejectReason::PolicyReject,
            detail: None,
            next_hop: None,
            as_path: String::new(),
            communities: Vec::new(),
            communities_dropped: 0,
            large_communities: Vec::new(),
            large_communities_dropped: 0,
            rpki: Some(RpkiValidation::NotFound),
            aspa: Some(AspaValidation::Unknown),
            aspa_invalid_hop: None,
            rejected_at: SystemTime::UNIX_EPOCH,
        };
        for raw in 0..TOTAL {
            // Bijective permutation mod 2^14 so keys enter the LRU scrambled.
            let mixed = raw.wrapping_mul(11_035) & (TOTAL - 1);
            let id = mixed ^ (mixed >> 5);
            let b1 = u8::try_from((id >> 8) & 0xff).unwrap();
            let b2 = u8::try_from(id & 0xff).unwrap();
            let key = ImportDecisionKey {
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, b1, b2, 0), 24)),
                path_id: 0,
            };
            store.insert(key, entry.clone());
        }
        assert_eq!(store.len(), TOTAL);

        let sort_key = |k: &ImportDecisionKey| (k.afi as u16, k.safi as u8, k.prefix, k.path_id);
        let mut cmp_count = 0usize;
        let (page1, has_more1, total1) = store.snapshot_page_with_cmp(None, Some(PAGE), |a, b| {
            cmp_count += 1;
            sort_key(a).cmp(&sort_key(b))
        });
        assert_eq!(total1, u64::try_from(TOTAL).unwrap());
        assert!(has_more1);
        assert_eq!(page1.len(), PAGE);
        // Full sort of 16,384 scrambled keys takes ~14*N (~230k+) comparisons;
        // O(N) select_nth_unstable + sort of 16 keys stays well below 6*N.
        assert!(
            cmp_count < 6 * TOTAL,
            "page 1 used {cmp_count} comparisons for {TOTAL} entries (expected O(N) < {})",
            6 * TOTAL
        );
        for (idx, (key, _)) in page1.iter().enumerate() {
            let b2 = u8::try_from(idx).unwrap();
            assert_eq!(
                key.prefix,
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, b2, 0), 24))
            );
        }

        let mut cmp_count2 = 0usize;
        let (page2, has_more2, total2) =
            store.snapshot_page_with_cmp(Some(&page1[PAGE - 1].0), Some(PAGE), |a, b| {
                cmp_count2 += 1;
                sort_key(a).cmp(&sort_key(b))
            });
        assert_eq!(total2, u64::try_from(TOTAL).unwrap());
        assert!(has_more2);
        assert_eq!(page2.len(), PAGE);
        assert!(
            cmp_count2 < 6 * TOTAL,
            "page 2 used {cmp_count2} comparisons for {TOTAL} entries (expected O(N) < {})",
            6 * TOTAL
        );
        for (idx, (key, _)) in page2.iter().enumerate() {
            let b2 = u8::try_from(PAGE + idx).unwrap();
            assert_eq!(
                key.prefix,
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, b2, 0), 24))
            );
        }
    }

    /// Policy names may hold any character. Cutting one in half would panic
    /// and take the session down.
    #[test]
    fn a_long_policy_name_is_cut_between_characters() {
        let policy = format!("{}ééé", "a".repeat(60));
        let detail = policy_reject_detail(Some(&policy), None).unwrap();
        assert_eq!(detail, format!("{}…", "a".repeat(60)));
    }
}
