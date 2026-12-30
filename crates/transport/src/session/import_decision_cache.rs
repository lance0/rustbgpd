//! Per-session import-policy decision cache (ADR-0073).
//!
//! Every import-policy evaluation in [`super::inbound`] — permit and
//! deny alike — records its decision here so an operator can later ask
//! "why didn't this prefix come in?" or "what did the chain do to this
//! one when it was accepted?" via
//! `PolicyService.ExplainImportPolicy`. The cache is deliberately
//! **not** durable: it is bounded transport-session diagnostic state
//! that resets on peer flap and on daemon restart. See ADR-0073 for
//! the contract.
//!
//! Operations:
//!
//! - [`ImportDecisionCache::insert`] — write on every eval; replaces
//!   the existing entry under the same key and refreshes its LRU
//!   position.
//! - [`ImportDecisionCache::mark_withdrawn`] — tombstone an entry on
//!   UPDATE-withdraw, keeping it visible as `WITHDRAWN` until eviction
//!   or session reset.
//! - [`ImportDecisionCache::lookup`] — the explain-side read; returns
//!   `Hit` / `Stale` / `Evicted` / `NotSeen`. STALE detection lives
//!   inside the cache so the caller's response mapping stays a single
//!   `match`.
//!
//! Bound: per-peer LRU cap configured via `[policy.explain] cache_size`
//! ([`DEFAULT_EXPLAIN_CACHE_SIZE`] = 4096). When the cap
//! is reached, the cache tracks displaced keys by fingerprint until the
//! eviction index fills. A write for a key removes its fingerprint, and a
//! live entry always takes precedence. Before overflow a collision can
//! answer `Evicted` for an unseen key or, once the colliding key is
//! re-announced, `NotSeen` for an evicted one; across `n` evicted keys a
//! collision has probability about `n² / 2^65`.
//!
//! The fingerprint memory is capped at `min(4 * cache_size, EVICTED_KEY_LIMIT)`
//! keys per session (see [`EVICTED_KEY_MULTIPLIER`] and [`EVICTED_KEY_LIMIT`]).
//! Once an eviction cannot fit, every unknown key answers `Evicted` until
//! reset, even if later writes free space for new fingerprints.

use std::cmp::Ordering;
use std::collections::BTreeSet;
use std::collections::hash_map::RandomState;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::num::NonZeroUsize;
use std::sync::Arc;
use std::time::SystemTime;

use lru::LruCache;
use rustbgpd_policy::{PolicyAction, RouteModifications, StatementAttribution};
use rustbgpd_wire::{
    Afi, AspaValidation, ExtendedCommunity, LargeCommunity, Prefix, RpkiValidation, Safi,
};
use rustc_hash::FxHashSet;

/// Default per-peer cap. Per ADR-0073 this is a deliberate fabric /
/// partial-table starter size (hundreds–low-thousands of prefixes fully
/// observable), **not** sized for internet full-table retention — a
/// 100k-prefix peer keeps the cache saturated, so operators wanting
/// reliable full-table explain raise `[policy.explain] cache_size`
/// toward their expected retained-prefix count and own the memory.
pub const DEFAULT_EXPLAIN_CACHE_SIZE: usize = 4096;

/// Multiple of `cache_size` remembered in the evicted-key set per session
/// before overflowing to conservative `Evicted` answers. At the default
/// `cache_size = 4096`, this caps evicted fingerprints at 16,384 keys
/// (~310 KB plain, ~550 KB nonzero Add-Path) instead of letting a small
/// cache accumulate tens of megabytes of evicted keys under churn.
pub const EVICTED_KEY_MULTIPLIER: usize = 4;

/// Absolute ceiling on remembered evicted keys per session, regardless of
/// `cache_size`. Allocator-counted requested bytes at this ceiling:
/// 18.9 MB for 1M evicted `path_id` 0 keys and 37.8 MB at 2^21; 27–34 B
/// per nonzero Add-Path key (ordered so an all-paths lookup can enumerate
/// them), up to 72 MB at 2^21.
pub const EVICTED_KEY_LIMIT: usize = 1 << 21;

/// Maximum number of matches in one all-path import explain reply.
pub const ALL_PATH_MATCH_LIMIT: usize = 4096;

/// The complete all-path answer would exceed 4096 matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AllPathMatchLimitExceeded;

/// Identity of a cached import decision.
///
/// Per ADR-0073 the key is `(AFI, SAFI, prefix, path_id)`. `path_id` is
/// always part of the key; for sessions without Add-Path it carries the
/// RFC 7911 implicit value `0`.
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
pub struct ImportDecisionKey {
    pub afi: Afi,
    pub safi: Safi,
    pub prefix: Prefix,
    pub path_id: u32,
}

/// The outcome stored in a cache entry.
///
/// `Permit` and `Deny` are produced by an import-policy evaluation.
/// `Withdrawn` is produced by `ImportDecisionCache::mark_withdrawn`
/// when the peer subsequently withdraws a permitted prefix — the
/// entry is retained as a tombstone rather than dropped to `NotSeen`
/// because the operator distinction matters (see ADR-0073).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CachedOutcome {
    Permit,
    Deny,
    Withdrawn,
}

impl From<PolicyAction> for CachedOutcome {
    fn from(action: PolicyAction) -> Self {
        match action {
            PolicyAction::Permit => Self::Permit,
            PolicyAction::Deny => Self::Deny,
        }
    }
}

/// Compact owned copy of the pre-policy fields the policy evaluator saw.
///
/// This is intentionally narrower than a raw `Vec<PathAttribute>`: import
/// explain only needs these fields to re-derive statement attribution, so the
/// bounded cache does not retain unrelated attributes such as `ORIGIN`,
/// `NEXT_HOP`, `ORIGINATOR_ID`, `CLUSTER_LIST`, or unknown transitive
/// attributes.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct CachedPolicyContext {
    /// Slot order is stable until the next chain install. Shared by all
    /// paths in this UPDATE; no snapshot data survives with the decision.
    pub dataset_generations: Box<[u64]>,
    pub extended_communities: Vec<ExtendedCommunity>,
    pub communities: Vec<u32>,
    pub large_communities: Vec<LargeCommunity>,
    /// Typed `AS_PATH` (owned), so an explain re-derivation of a chain
    /// with `for asn in route.as-path` loops sees the same iteration the
    /// live evaluation saw. Explain-enabled path only.
    ///
    /// The single source of truth for the `AS_PATH` surface: the
    /// `RouteContext.as_path_str` an explain query needs is rendered
    /// from this at query time via
    /// [`rustbgpd_wire::AsPath::to_aspath_string`] — the same formatter
    /// the inbound extractor uses — rather than stored alongside it.
    /// `None` renders as the empty string, exactly as the live path's
    /// `unwrap_or_default` does, so nothing is lost by not storing it.
    pub as_path: Option<rustbgpd_wire::AsPath>,
    pub as_path_len: usize,
    pub origin_asn: Option<u32>,
    pub local_pref: Option<u32>,
    pub med: Option<u32>,
}

/// Shared by unmodified decisions and tombstones, across all sessions.
pub(super) static EMPTY_MODIFICATIONS: std::sync::LazyLock<Arc<RouteModifications>> =
    std::sync::LazyLock::new(Arc::default);

/// A single cached decision. Carries everything required to render an
/// `ExplainImportPolicyResponse` without consulting any other subsystem.
#[derive(Debug, Clone)]
pub struct CachedDecision {
    pub outcome: CachedOutcome,
    /// Decision attribution from
    /// [`rustbgpd_policy::PolicyEvaluation::matched_policy`]. `None` =
    /// inline deny or absent / genuinely empty chain; a nonempty-chain
    /// Permit carries `chain_default_permit`.
    pub matched_policy: Option<Arc<str>>,
    /// RPKI origin-validation state at evaluation time.
    pub rpki: RpkiValidation,
    /// ASPA path-verification state at evaluation time.
    pub aspa: AspaValidation,
    /// One pre-policy snapshot shared by all decisions from the same UPDATE.
    pub policy_context: Arc<CachedPolicyContext>,
    /// The next-hop the evaluation context saw. Stored separately
    /// because it is not part of `policy_context`: MP-unicast routes carry it
    /// in `MP_REACH` framing, which is stripped before route attributes are
    /// stored. Needed so the statement-level explain re-derivation rebuilds
    /// the *exact* evaluation-time `RouteContext`.
    pub next_hop: Option<IpAddr>,
    /// Modifications the policy chain would apply on permit. Carried
    /// for both permit and deny entries — for a deny they describe what
    /// *would* have happened if the chain had reached its inline-deny
    /// terminator (typically empty on a hard deny).
    /// Consecutive equal results in one UPDATE share the same allocation.
    pub modifications: Arc<RouteModifications>,
    /// Wall-clock time of the evaluation. The cache itself doesn't read
    /// this; it's solely for the explain response.
    pub evaluated_at: SystemTime,
    /// The session's import-policy generation at the time of evaluation
    /// (session-local, bumped only on this peer's import-chain hot-apply —
    /// not a global policy-registry counter). The lookup path compares this
    /// to the session's current generation to flag `Stale` entries.
    pub policy_generation: u64,
}

/// Result of a cache lookup.
///
/// `Stale` carries the cached decision so the explain response can
/// still render the *historical* state — the operator's value is
/// "here's what was decided then, against the policy as it was then,
/// noting that the policy has since changed."
#[derive(Debug, Clone)]
pub enum LookupResult {
    Hit(CachedDecision),
    Stale(CachedDecision),
    Evicted,
    NotSeen,
}

/// One resolved path for an explain query. `path_id` is echoed so an
/// all-paths (Add-Path) query can disambiguate the entries it returns.
#[derive(Debug, Clone)]
pub struct ResolvedMatch {
    /// The decision is still useful, but a dataset swap prevents attribution.
    pub trace_superseded_by_dataset: bool,
    pub path_id: u32,
    pub result: LookupResult,
    /// Statement-level attribution, re-derived at query time by the
    /// session command handler (not by the cache — the cache holds no
    /// policy chain). Populated only for current-generation `Hit`
    /// entries with a `Permit` / `Deny` outcome: a `Stale` entry's
    /// chain is gone (re-deriving against the current chain could
    /// contradict the recorded outcome) and a `Withdrawn` tombstone
    /// has shed the attributes the re-derivation needs. Empty
    /// otherwise.
    pub statements: Vec<StatementAttribution>,
}

/// The session's reply to an explain query. Carries the session's
/// current import-policy generation so the caller can render the
/// top-level `current_policy_generation` field and the per-match
/// staleness is internally consistent with it.
///
/// `matches` is empty only when the prefix was never seen on this
/// session (or its only record is a fingerprint collision) — the caller renders that
/// as a single synthetic `NOT_SEEN` when `cache_enabled` is set, or
/// as `CACHE_DISABLED` when it is not (a disabled cache records
/// nothing, so an empty match set says nothing about the prefix).
#[derive(Debug, Clone)]
pub struct ImportExplainReply {
    /// A session task can answer while waiting for the peer to connect.
    pub established: bool,
    pub current_generation: u64,
    /// Whether this session records import decisions at all
    /// (`[policy.explain] enabled`, snapshotted at session build).
    /// `false` means the empty cache is a configuration fact, not an
    /// evaluated "never seen" answer (LAN-320).
    pub cache_enabled: bool,
    /// The session's configured entry cap (`[policy.explain] cache_size`).
    pub cache_size: usize,
    /// Decisions evicted by that cap since the last session reset. Zero
    /// means every decision recorded on this session is still cached.
    pub evictions_since_reset: u64,
    pub matches: Vec<ResolvedMatch>,
}

/// Bounded per-session LRU of import-policy decisions.
///
/// Not `Send`/`Sync` on its own — the session owns it; cross-task
/// readers (the explain RPC) go through an `Arc<Mutex<…>>` wrapper.
#[derive(Debug)]
pub struct ImportDecisionCache {
    /// Per-peer LRU cap, retained so `entries` can be built on demand.
    cap: NonZeroUsize,
    /// `None` until the first `insert`. The LRU index grows with entries,
    /// up to `cap`, rather than reserving the configured ceiling.
    entries: Option<LruCache<ImportDecisionKey, CachedDecision>>,
    /// Bounded history of evicted keys not written again.
    evicted: EvictedKeys,
    /// LRU evictions since the last reset, reported on the explain reply.
    evictions_since_reset: u64,
}

/// Fingerprints of evicted keys, split so the common case stays one
/// `u64` per key: a session without Add-Path receive only ever uses
/// `path_id` 0.
#[derive(Debug, Default)]
struct EvictedKeys {
    /// Per-cache random keys, so a peer cannot choose prefixes whose
    /// fingerprints collide.
    state: RandomState,
    /// `(afi, safi, prefix)` fingerprints whose `path_id` 0 entry was evicted.
    default_path: FxHashSet<u64>,
    /// Evicted nonzero Add-Path keys, ordered so each prefix's paths are
    /// one range an all-paths lookup can enumerate. Every operation is
    /// logarithmic, however many path identifiers one prefix cycles through.
    add_path: BTreeSet<AddPathKey>,
    len: usize,
    /// Set on the first eviction that cannot fit; every unknown key
    /// then answers `Evicted`.
    overflowed: bool,
}

/// An evicted nonzero Add-Path key: `(afi, safi, prefix)` fingerprint, then
/// path identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct AddPathKey {
    prefix: u64,
    path_id: u32,
}

impl Ord for AddPathKey {
    fn cmp(&self, other: &Self) -> Ordering {
        #[cfg(test)]
        ADD_PATH_COMPARISONS.with(|count| count.set(count.get() + 1));
        (self.prefix, self.path_id).cmp(&(other.prefix, other.path_id))
    }
}

impl PartialOrd for AddPathKey {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

#[cfg(test)]
thread_local! {
    /// `AddPathKey` comparisons on this thread, so a test can bound the
    /// work without timing it.
    static ADD_PATH_COMPARISONS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

impl EvictedKeys {
    fn fingerprint(&self, afi: Afi, safi: Safi, prefix: &Prefix) -> u64 {
        self.state.hash_one((afi, safi, prefix))
    }

    fn insert(&mut self, key: &ImportDecisionKey, limit: usize) {
        if self.len >= limit {
            self.overflowed = true;
            return;
        }
        let fp = self.fingerprint(key.afi, key.safi, &key.prefix);
        let added = if key.path_id == 0 {
            self.default_path.insert(fp)
        } else {
            self.add_path.insert(AddPathKey {
                prefix: fp,
                path_id: key.path_id,
            })
        };
        self.len += usize::from(added);
    }

    fn remove(&mut self, key: &ImportDecisionKey) {
        if self.len == 0 {
            return;
        }
        let fp = self.fingerprint(key.afi, key.safi, &key.prefix);
        let removed = if key.path_id == 0 {
            self.default_path.remove(&fp)
        } else {
            self.add_path.remove(&AddPathKey {
                prefix: fp,
                path_id: key.path_id,
            })
        };
        self.len -= usize::from(removed);
    }

    fn contains(&self, key: &ImportDecisionKey) -> bool {
        if self.overflowed {
            return true;
        }
        if self.len == 0 {
            return false;
        }
        let fp = self.fingerprint(key.afi, key.safi, &key.prefix);
        if key.path_id == 0 {
            self.default_path.contains(&fp)
        } else {
            self.add_path.contains(&AddPathKey {
                prefix: fp,
                path_id: key.path_id,
            })
        }
    }

    /// Recorded evicted path identifiers for a prefix.
    fn path_ids(
        &self,
        afi: Afi,
        safi: Safi,
        prefix: &Prefix,
        live_ids: &FxHashSet<u32>,
        remaining: usize,
    ) -> Result<Vec<u32>, AllPathMatchLimitExceeded> {
        let mut ids = Vec::new();
        if self.len > 0 {
            let fp = self.fingerprint(afi, safi, prefix);
            if self.default_path.contains(&fp) && !live_ids.contains(&0) {
                ids.push(0);
            }
            let first = AddPathKey {
                prefix: fp,
                path_id: 1,
            };
            let last = AddPathKey {
                prefix: fp,
                path_id: u32::MAX,
            };
            ids.extend(
                self.add_path
                    .range(first..=last)
                    .map(|k| k.path_id)
                    .filter(|id| !live_ids.contains(id))
                    .take(remaining + 1),
            );
        }
        if ids.len() > remaining {
            Err(AllPathMatchLimitExceeded)
        } else {
            Ok(ids)
        }
    }

    #[cfg(test)]
    fn is_unallocated(&self) -> bool {
        self.default_path.capacity() == 0 && self.add_path.is_empty()
    }
}

impl ImportDecisionCache {
    /// Create a cache with the given per-peer capacity. A zero or
    /// otherwise nonsensical input is clamped to `1` — the cache is
    /// always at least nominally usable.
    ///
    /// Allocates nothing: the LRU is built on first use and the evicted-key
    /// memory on first eviction.
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            cap: NonZeroUsize::new(cap.max(1)).expect("clamped to at least 1"),
            entries: None,
            evicted: EvictedKeys::default(),
            evictions_since_reset: 0,
        }
    }

    /// The configured per-session entry cap.
    #[must_use]
    pub fn capacity(&self) -> usize {
        self.cap.get()
    }

    /// Maximum evicted keys remembered before overflowing to conservative
    /// `Evicted` answers: `min(4 * cache_size, EVICTED_KEY_LIMIT)`.
    #[must_use]
    pub fn evicted_limit(&self) -> usize {
        self.cap
            .get()
            .saturating_mul(EVICTED_KEY_MULTIPLIER)
            .min(EVICTED_KEY_LIMIT)
    }

    /// LRU evictions since the session's last reset.
    #[must_use]
    pub fn evictions_since_reset(&self) -> u64 {
        self.evictions_since_reset
    }

    /// Drop every cached decision and the evicted-key memory.
    ///
    /// Called on session reset (peer flap / `Action::SessionDown`): the
    /// cache is **per-session** diagnostic state, so decisions recorded
    /// on a prior session must not leak into an explain query on the
    /// reconnected session (ADR-0073 "resets on peer session reset").
    /// A reconnecting `PeerSession` is not reconstructed, so without this
    /// a stale decision could answer for any prefix the peer has not yet
    /// re-advertised.
    ///
    /// Drops the backing allocations too, returning the cache to the
    /// state `with_capacity` left it in — a session that is down holds
    /// no cache memory, and the next `insert` grows it on demand.
    pub fn clear(&mut self) {
        self.entries = None;
        self.evicted = EvictedKeys::default();
        self.evictions_since_reset = 0;
    }

    /// Insert or replace an entry and return whether it evicted another
    /// key. The LRU victim's key is remembered so a subsequent `lookup`
    /// for it returns `Evicted` rather than `NotSeen`; a write for a
    /// previously evicted key forgets that record, so lookups see the
    /// fresh decision.
    pub fn insert(&mut self, key: ImportDecisionKey, decision: CachedDecision) -> bool {
        self.evicted.remove(&key);
        let cap = self.cap;
        let evicted_limit = self.evicted_limit();
        let entries = self.entries.get_or_insert_with(|| {
            let mut entries = LruCache::unbounded();
            entries.resize(cap);
            entries
        });
        // `push` also returns the old pair when it replaces `key` in place.
        let replaced = key.clone();
        match entries.push(key, decision) {
            Some((victim, _)) if victim != replaced => {
                self.evicted.insert(&victim, evicted_limit);
                self.evictions_since_reset = self.evictions_since_reset.saturating_add(1);
                true
            }
            _ => false,
        }
    }

    /// Tombstone a permitted path. An explicit withdrawal clears the live
    /// reject listing, but a denied path was never installed: keep its reason.
    ///
    /// The tombstone is **lighter** than a live entry: the cached policy
    /// context and modifications are dropped, keeping only outcome,
    /// decision attribution, RPKI/ASPA state, timestamp, and generation. A
    /// peer that churns announce/withdraw/announce therefore can't fill
    /// the bounded LRU with full-payload dead entries that crowd out
    /// live decisions (ADR-0073). The withdrawn route's context is
    /// the least useful field for the "why is it gone?" question
    /// anyway.
    pub fn mark_withdrawn(&mut self, key: &ImportDecisionKey) {
        if let Some(decision) = self.entries.as_mut().and_then(|e| e.get_mut(key))
            && decision.outcome == CachedOutcome::Permit
        {
            // Tombstones must release the UPDATE without allocating a
            // replacement context for each withdrawn prefix.
            static EMPTY: std::sync::LazyLock<Arc<CachedPolicyContext>> =
                std::sync::LazyLock::new(Arc::default);
            decision.outcome = CachedOutcome::Withdrawn;
            decision.policy_context = Arc::clone(&EMPTY);
            decision.modifications = Arc::clone(&EMPTY_MODIFICATIONS);
        }
    }

    /// Look up a single decision by exact key. Returns `Stale` when the
    /// cached entry's `policy_generation` is older than
    /// `current_generation`.
    ///
    /// Side-effect-free: uses `peek`, so an operator's explain query
    /// does **not** perturb the LRU eviction order. A diagnostic read
    /// keeping a cold entry alive (or aging a hot one) would be
    /// surprising; the hot write path is the sole owner of recency.
    #[must_use]
    pub fn lookup(&self, key: &ImportDecisionKey, current_generation: u64) -> LookupResult {
        if let Some(decision) = self.entries.as_ref().and_then(|e| e.peek(key)) {
            Self::classify(decision.clone(), current_generation)
        } else if self.evicted.contains(key) {
            LookupResult::Evicted
        } else {
            LookupResult::NotSeen
        }
    }

    /// Resolve every cached path for `(afi, safi, prefix)` — the
    /// Add-Path / "operator omitted `--path-id`" case. Returns one
    /// [`ResolvedMatch`] per live entry, ordered by `path_id` for a
    /// stable response. Also include remembered evicted paths. After
    /// overflow, an otherwise empty answer becomes one synthetic
    /// `Evicted` with path ID zero. Returns an
    /// error before collecting more than [`ALL_PATH_MATCH_LIMIT`] matches.
    pub fn lookup_all_paths(
        &self,
        afi: Afi,
        safi: Safi,
        prefix: &Prefix,
        current_generation: u64,
    ) -> Result<Vec<ResolvedMatch>, AllPathMatchLimitExceeded> {
        let mut matches = Vec::new();
        let mut live_ids = FxHashSet::default();
        if let Some(entries) = &self.entries {
            for (key, decision) in entries {
                if key.afi != afi || key.safi != safi || &key.prefix != prefix {
                    continue;
                }
                if matches.len() == ALL_PATH_MATCH_LIMIT {
                    return Err(AllPathMatchLimitExceeded);
                }
                live_ids.insert(key.path_id);
                matches.push(ResolvedMatch {
                    trace_superseded_by_dataset: false,
                    path_id: key.path_id,
                    result: Self::classify(decision.clone(), current_generation),
                    statements: Vec::new(),
                });
            }
        }
        // Fingerprints can collide. A live key wins over an evicted
        // fingerprint with the same path identifier.
        let mut evicted = self.evicted.path_ids(
            afi,
            safi,
            prefix,
            &live_ids,
            ALL_PATH_MATCH_LIMIT - matches.len(),
        )?;
        if matches.is_empty() && evicted.is_empty() && self.evicted.overflowed {
            // Past the memory cap the evicted path identifier is unknown.
            evicted.push(0);
        }
        matches.extend(evicted.into_iter().map(|path_id| ResolvedMatch {
            trace_superseded_by_dataset: false,
            path_id,
            result: LookupResult::Evicted,
            statements: Vec::new(),
        }));
        matches.sort_by_key(|m| m.path_id);
        Ok(matches)
    }

    fn classify(decision: CachedDecision, current_generation: u64) -> LookupResult {
        if decision.policy_generation < current_generation {
            LookupResult::Stale(decision)
        } else {
            LookupResult::Hit(decision)
        }
    }

    /// Number of entries currently held — distinct keys, regardless of
    /// outcome. Withdrawn tombstones count.
    #[cfg(test)]
    fn len(&self) -> usize {
        self.entries.as_ref().map_or(0, LruCache::len)
    }

    // Inspect the retained entries directly: lookup clones its result.
    #[cfg(test)]
    pub(super) fn decisions(&self) -> impl Iterator<Item = &CachedDecision> {
        self.entries
            .iter()
            .flat_map(LruCache::iter)
            .map(|(_, decision)| decision)
    }

    #[cfg(test)]
    fn is_empty(&self) -> bool {
        self.entries.as_ref().is_none_or(LruCache::is_empty)
    }

    /// Whether the cache is holding zero heap allocation — no LRU index
    /// and no evicted-key memory. The structural fact a disabled session
    /// must satisfy: an occupancy assertion (`lookup` returns
    /// `NotSeen`) is satisfied by an eagerly-allocated empty cache too,
    /// so it cannot pin this.
    #[cfg(test)]
    pub(super) fn is_unallocated(&self) -> bool {
        self.entries.is_none() && self.evicted.is_unallocated()
    }
}

impl Default for ImportDecisionCache {
    fn default() -> Self {
        Self::with_capacity(DEFAULT_EXPLAIN_CACHE_SIZE)
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use rustbgpd_wire::Ipv4Prefix;

    use super::*;

    fn key(octet: u8, path_id: u32) -> ImportDecisionKey {
        ImportDecisionKey {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, octet), 32)),
            path_id,
        }
    }

    fn permit_at(generation: u64) -> CachedDecision {
        CachedDecision {
            outcome: CachedOutcome::Permit,
            matched_policy: Some("test-permit".into()),
            rpki: RpkiValidation::NotFound,
            aspa: AspaValidation::Unknown,
            policy_context: Arc::default(),
            next_hop: None,
            modifications: Arc::clone(&EMPTY_MODIFICATIONS),
            evaluated_at: SystemTime::UNIX_EPOCH,
            policy_generation: generation,
        }
    }

    fn deny_at(generation: u64) -> CachedDecision {
        CachedDecision {
            outcome: CachedOutcome::Deny,
            matched_policy: Some("test-deny".into()),
            rpki: RpkiValidation::NotFound,
            aspa: AspaValidation::Unknown,
            policy_context: Arc::default(),
            next_hop: None,
            modifications: Arc::clone(&EMPTY_MODIFICATIONS),
            evaluated_at: SystemTime::UNIX_EPOCH,
            policy_generation: generation,
        }
    }

    #[test]
    fn lookup_unseen_key_is_not_seen() {
        let cache = ImportDecisionCache::with_capacity(4);
        assert!(matches!(cache.lookup(&key(1, 0), 0), LookupResult::NotSeen));
    }

    #[test]
    fn permit_then_lookup_is_hit() {
        let mut cache = ImportDecisionCache::with_capacity(4);
        cache.insert(key(1, 0), permit_at(0));
        match cache.lookup(&key(1, 0), 0) {
            LookupResult::Hit(decision) => {
                assert_eq!(decision.outcome, CachedOutcome::Permit);
                assert_eq!(decision.matched_policy.as_deref(), Some("test-permit"));
            }
            other => panic!("expected Hit, got {other:?}"),
        }
    }

    #[test]
    fn deny_is_retained_and_explainable() {
        // Pin 1 from ADR-0073 plan: denied import is explainable even
        // though no RIB route exists.
        let mut cache = ImportDecisionCache::with_capacity(4);
        cache.insert(key(2, 0), deny_at(0));
        match cache.lookup(&key(2, 0), 0) {
            LookupResult::Hit(decision) => assert_eq!(decision.outcome, CachedOutcome::Deny),
            other => panic!("expected Hit(Deny), got {other:?}"),
        }
    }

    #[test]
    fn insert_replaces_existing_entry() {
        let mut cache = ImportDecisionCache::with_capacity(4);
        cache.insert(key(1, 0), permit_at(0));
        cache.insert(key(1, 0), deny_at(0));
        assert_eq!(cache.len(), 1);
        match cache.lookup(&key(1, 0), 0) {
            LookupResult::Hit(decision) => assert_eq!(decision.outcome, CachedOutcome::Deny),
            other => panic!("expected Hit(Deny), got {other:?}"),
        }
    }

    #[test]
    fn mark_withdrawn_converts_outcome_to_withdrawn() {
        // Pin 5 from ADR-0073 plan: withdraw → WITHDRAWN tombstone, not
        // NotSeen.
        let mut cache = ImportDecisionCache::with_capacity(4);
        cache.insert(key(3, 0), permit_at(0));
        cache.mark_withdrawn(&key(3, 0));
        match cache.lookup(&key(3, 0), 0) {
            LookupResult::Hit(decision) => assert_eq!(decision.outcome, CachedOutcome::Withdrawn),
            other => panic!("expected Hit(Withdrawn), got {other:?}"),
        }
    }

    #[test]
    fn withdraw_drops_stored_payload() {
        // ADR-0073: a WITHDRAWN tombstone must shed its attrs/mods so a
        // churny peer can't fill the LRU with full-payload dead entries.
        let mut cache = ImportDecisionCache::with_capacity(4);
        let mut decision = permit_at(0);
        decision.policy_context = Arc::new(CachedPolicyContext {
            communities: vec![100],
            as_path: Some(rustbgpd_wire::AsPath {
                segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![65002])],
            }),
            as_path_len: 1,
            ..CachedPolicyContext::default()
        });
        let live = Arc::downgrade(&decision.policy_context);
        decision.modifications = Arc::new(RouteModifications {
            set_local_pref: Some(150),
            ..RouteModifications::default()
        });
        let modifications = Arc::downgrade(&decision.modifications);
        cache.insert(key(3, 0), decision);
        cache.mark_withdrawn(&key(3, 0));
        match cache.lookup(&key(3, 0), 0) {
            LookupResult::Hit(d) => {
                assert_eq!(d.outcome, CachedOutcome::Withdrawn);
                assert_eq!(
                    *d.policy_context,
                    CachedPolicyContext::default(),
                    "policy context dropped on withdraw"
                );
                assert!(live.upgrade().is_none());
                assert!(modifications.upgrade().is_none());
                assert!(Arc::ptr_eq(&d.modifications, &EMPTY_MODIFICATIONS));
                // The lightweight fields survive for the explain answer.
                assert_eq!(d.matched_policy.as_deref(), Some("test-permit"));
            }
            other => panic!("expected Hit(Withdrawn), got {other:?}"),
        }
    }

    #[test]
    fn mark_withdrawn_on_unseen_key_is_noop() {
        let mut cache = ImportDecisionCache::with_capacity(4);
        cache.mark_withdrawn(&key(4, 0));
        assert!(cache.is_empty());
        assert!(matches!(cache.lookup(&key(4, 0), 0), LookupResult::NotSeen));
    }

    #[test]
    fn stale_returned_when_entry_generation_lags() {
        // Pin 6 from ADR-0073 plan: policy reload yields STALE.
        let mut cache = ImportDecisionCache::with_capacity(4);
        cache.insert(key(1, 0), permit_at(7));
        // Generation has moved forward — the cached entry now reads stale.
        match cache.lookup(&key(1, 0), 8) {
            LookupResult::Stale(decision) => {
                assert_eq!(decision.outcome, CachedOutcome::Permit);
                assert_eq!(decision.policy_generation, 7);
            }
            other => panic!("expected Stale, got {other:?}"),
        }
    }

    #[test]
    fn same_generation_lookup_is_hit_not_stale() {
        let mut cache = ImportDecisionCache::with_capacity(4);
        cache.insert(key(1, 0), permit_at(5));
        assert!(matches!(cache.lookup(&key(1, 0), 5), LookupResult::Hit(_)));
    }

    #[test]
    fn evicted_lookup_reports_evicted_not_not_seen() {
        // Pin: EVICTED tracker distinguishes evicted from never-seen.
        let mut cache = ImportDecisionCache::with_capacity(2);
        cache.insert(key(1, 0), permit_at(0));
        cache.insert(key(2, 0), permit_at(0));
        // This third insert evicts key(1, 0) (least recently touched).
        cache.insert(key(3, 0), permit_at(0));
        assert!(matches!(cache.lookup(&key(1, 0), 0), LookupResult::Evicted));
        assert!(matches!(
            cache.lookup(&key(99, 0), 0),
            LookupResult::NotSeen
        ));
    }

    #[test]
    fn reinserting_an_evicted_key_clears_the_eviction_record() {
        // The evicted-key memory must be cleared on a write — once the
        // operator's peer re-sends the prefix, the cache must report
        // the fresh decision and never spuriously surface Evicted.
        let mut cache = ImportDecisionCache::with_capacity(2);
        cache.insert(key(1, 0), permit_at(0));
        cache.insert(key(2, 0), permit_at(0));
        cache.insert(key(3, 0), permit_at(0)); // evicts key(1)
        assert!(matches!(cache.lookup(&key(1, 0), 0), LookupResult::Evicted));
        cache.insert(key(1, 0), permit_at(0)); // peer re-advertises
        assert!(matches!(cache.lookup(&key(1, 0), 0), LookupResult::Hit(_)));
    }

    #[test]
    fn lookup_is_side_effect_free_on_eviction_order() {
        // An operator's explain query must not perturb the LRU order.
        // key(1) is the oldest; reading it repeatedly must NOT rescue
        // it from being the next eviction victim.
        let mut cache = ImportDecisionCache::with_capacity(2);
        cache.insert(key(1, 0), permit_at(0));
        cache.insert(key(2, 0), permit_at(0));
        for _ in 0..3 {
            assert!(matches!(cache.lookup(&key(1, 0), 0), LookupResult::Hit(_)));
        }
        // Inserting a third entry still evicts key(1) (the genuine LRU),
        // not key(2) — the reads above were peeks, not touches.
        cache.insert(key(3, 0), permit_at(0));
        assert!(matches!(cache.lookup(&key(1, 0), 0), LookupResult::Evicted));
        assert!(matches!(cache.lookup(&key(2, 0), 0), LookupResult::Hit(_)));
    }

    #[test]
    fn lookup_all_paths_returns_every_live_path_sorted() {
        let mut cache = ImportDecisionCache::with_capacity(8);
        cache.insert(key(1, 3), permit_at(0));
        cache.insert(key(1, 1), deny_at(0));
        cache.insert(key(1, 2), permit_at(0));
        // A different prefix that must not leak into the result.
        cache.insert(key(2, 1), permit_at(0));
        let prefix = key(1, 0).prefix;
        let matches = cache
            .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &prefix, 0)
            .expect("all paths fit");
        let path_ids: Vec<u32> = matches.iter().map(|m| m.path_id).collect();
        assert_eq!(path_ids, vec![1, 2, 3], "sorted, prefix-scoped");
    }

    #[test]
    fn lookup_all_paths_surfaces_evicted_when_no_live_entry() {
        let mut cache = ImportDecisionCache::with_capacity(2);
        cache.insert(key(1, 7), permit_at(0));
        cache.insert(key(2, 0), permit_at(0));
        cache.insert(key(3, 0), permit_at(0)); // evicts key(1, 7)
        let prefix = key(1, 0).prefix;
        let matches = cache
            .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &prefix, 0)
            .expect("all paths fit");
        assert_eq!(matches.len(), 1);
        assert_eq!(matches[0].path_id, 7);
        assert!(matches!(matches[0].result, LookupResult::Evicted));
    }

    #[test]
    fn lookup_all_paths_empty_when_never_seen() {
        let cache = ImportDecisionCache::with_capacity(4);
        let prefix = key(5, 0).prefix;
        assert!(
            cache
                .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &prefix, 0)
                .expect("all paths fit")
                .is_empty()
        );
    }

    #[test]
    fn path_id_disambiguates_add_path_entries() {
        let mut cache = ImportDecisionCache::with_capacity(4);
        cache.insert(key(1, 1), permit_at(0));
        cache.insert(key(1, 2), deny_at(0));
        assert_eq!(cache.len(), 2);
        match cache.lookup(&key(1, 1), 0) {
            LookupResult::Hit(d) => assert_eq!(d.outcome, CachedOutcome::Permit),
            other => panic!("expected Hit(Permit) for path_id=1, got {other:?}"),
        }
        match cache.lookup(&key(1, 2), 0) {
            LookupResult::Hit(d) => assert_eq!(d.outcome, CachedOutcome::Deny),
            other => panic!("expected Hit(Deny) for path_id=2, got {other:?}"),
        }
    }

    #[test]
    fn zero_capacity_is_clamped_to_at_least_one() {
        let mut cache = ImportDecisionCache::with_capacity(0);
        cache.insert(key(1, 0), permit_at(0));
        assert!(matches!(cache.lookup(&key(1, 0), 0), LookupResult::Hit(_)));
    }

    #[test]
    fn cache_allocates_nothing_until_first_insert() {
        // Structural, not behavioural: an eagerly-built cache answers
        // every lookup identically, so only the allocation state can
        // distinguish the two. A session with `[policy.explain]
        // enabled = false` never inserts and must therefore cost
        // nothing.
        let mut cache = ImportDecisionCache::with_capacity(DEFAULT_EXPLAIN_CACHE_SIZE);
        assert!(
            cache.is_unallocated(),
            "a cache with no entries must hold no LRU index and no evicted-key memory",
        );
        // Reads must not allocate either.
        let _ = cache.lookup(&key(1, 0), 0);
        let _ = cache
            .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &key(1, 0).prefix, 0)
            .expect("all paths fit");
        cache.mark_withdrawn(&key(1, 0));
        assert!(
            cache.is_unallocated(),
            "lookups and withdraws must not build the cache"
        );

        cache.insert(key(1, 0), permit_at(0));
        assert!(!cache.is_unallocated(), "the first insert builds the LRU");
        assert_eq!(cache.len(), 1);

        // A session reset returns the peer to zero resident cost.
        cache.clear();
        assert!(
            cache.is_unallocated(),
            "clear releases the backing allocations"
        );
        assert!(matches!(cache.lookup(&key(1, 0), 0), LookupResult::NotSeen));
    }

    /// A distinct /32 per index, for pushing a cache far past its cap.
    fn nth_key(i: u32, path_id: u32) -> ImportDecisionKey {
        ImportDecisionKey {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000 | i), 32)),
            path_id,
        }
    }

    /// More evictions than the 512-key ring that used to back `Evicted`.
    const MANY: u32 = 256 + 512 + 64;

    #[test]
    fn evicted_key_stays_evicted_after_many_evictions() {
        let mut cache = ImportDecisionCache::with_capacity(256);
        for i in 0..MANY {
            cache.insert(nth_key(i, 0), permit_at(0));
        }
        assert!(
            matches!(cache.lookup(&nth_key(0, 0), 0), LookupResult::Evicted),
            "the first key was announced, then evicted: it must not read as never seen",
        );
        assert!(matches!(
            cache.lookup(&nth_key(MANY, 0), 0),
            LookupResult::NotSeen
        ));
        let evicted = cache
            .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &nth_key(0, 0).prefix, 0)
            .expect("all paths fit");
        assert_eq!(evicted.len(), 1);
        assert_eq!(evicted[0].path_id, 0);
        assert!(matches!(evicted[0].result, LookupResult::Evicted));
        assert!(
            cache
                .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &nth_key(MANY, 0).prefix, 0)
                .expect("all paths fit")
                .is_empty()
        );
        assert_eq!(cache.evictions_since_reset(), u64::from(MANY - 256));
        assert_eq!(cache.capacity(), 256);

        // Re-announcing clears the evicted record.
        cache.insert(nth_key(0, 0), deny_at(0));
        assert!(matches!(
            cache.lookup(&nth_key(0, 0), 0),
            LookupResult::Hit(_)
        ));
        let live = cache
            .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &nth_key(0, 0).prefix, 0)
            .expect("all paths fit");
        assert_eq!(live.len(), 1);
        assert!(matches!(live[0].result, LookupResult::Hit(_)));
        // Evicted again, it reads as evicted again.
        for i in MANY..MANY + 256 {
            cache.insert(nth_key(i, 0), permit_at(0));
        }
        assert!(matches!(
            cache.lookup(&nth_key(0, 0), 0),
            LookupResult::Evicted
        ));
    }

    #[test]
    fn add_path_evictions_are_exact_per_path_id() {
        let mut cache = ImportDecisionCache::with_capacity(256);
        for path_id in 1..=3 {
            cache.insert(nth_key(0, path_id), permit_at(0));
        }
        for i in 1..MANY {
            cache.insert(nth_key(i, 1), permit_at(0));
        }
        let prefix = nth_key(0, 0).prefix;
        assert!(matches!(
            cache.lookup(&nth_key(0, 2), 0),
            LookupResult::Evicted
        ));
        assert!(matches!(
            cache.lookup(&nth_key(0, 9), 0),
            LookupResult::NotSeen
        ));
        assert!(matches!(
            cache.lookup(&nth_key(0, 0), 0),
            LookupResult::NotSeen
        ));
        let evicted = cache
            .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &prefix, 0)
            .expect("all paths fit");
        assert_eq!(
            evicted.iter().map(|m| m.path_id).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert!(
            evicted
                .iter()
                .all(|m| matches!(m.result, LookupResult::Evicted))
        );

        // Re-announcing one path clears only that path; the all-paths
        // answer lists it live beside its still-evicted siblings.
        cache.insert(nth_key(0, 2), permit_at(0));
        let mixed = cache
            .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &prefix, 0)
            .expect("all paths fit");
        assert_eq!(
            mixed.iter().map(|m| m.path_id).collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert!(matches!(mixed[0].result, LookupResult::Evicted));
        assert!(matches!(mixed[1].result, LookupResult::Hit(_)));
        assert!(matches!(mixed[2].result, LookupResult::Evicted));
    }

    #[test]
    fn cycling_add_path_ids_on_one_prefix_stays_logarithmic() {
        // Add-Path receive is unlimited by default and decisions are
        // recorded before admission, so one prefix can cycle through any
        // number of path identifiers. Each evict, re-announce and lookup
        // must stay logarithmic in that number, not linear.
        const PATHS: u32 = 20_000;
        const CAP: usize = (PATHS as usize) / EVICTED_KEY_MULTIPLIER + 1;
        let mut cache = ImportDecisionCache::with_capacity(CAP);
        ADD_PATH_COMPARISONS.with(|count| count.set(0));
        for path_id in 1..=PATHS {
            cache.insert(nth_key(0, path_id), permit_at(0));
        }
        let evicted_end = PATHS - u32::try_from(CAP).unwrap() + 1;
        for path_id in 1..evicted_end {
            assert!(matches!(
                cache.lookup(&nth_key(0, path_id), 0),
                LookupResult::Evicted
            ));
        }
        for path_id in 1..evicted_end {
            cache.insert(nth_key(0, path_id), permit_at(0));
        }
        let comparisons = ADD_PATH_COMPARISONS.with(std::cell::Cell::get);
        let operations = 4 * PATHS as usize;
        // Measured at about 32 comparisons per operation; a per-prefix list would
        // need about PATHS² / 2 comparisons in total.
        assert!(
            comparisons < operations * 64,
            "{comparisons} comparisons for {operations} operations",
        );
        assert!(!cache.evicted.overflowed);
        assert_eq!(cache.evicted.add_path.len(), PATHS as usize - CAP);
        assert!(matches!(
            cache.lookup(&nth_key(0, evicted_end - 1), 0),
            LookupResult::Hit(_)
        ));
    }

    #[test]
    fn all_path_limit_rejects_incomplete_answers_but_preserves_point_lookups() {
        let cap = ALL_PATH_MATCH_LIMIT / EVICTED_KEY_MULTIPLIER;
        let mut cache = ImportDecisionCache::with_capacity(cap);
        let prefix = nth_key(0, 1).prefix;
        let limit = u32::try_from(ALL_PATH_MATCH_LIMIT).expect("path limit fits u32");
        for path_id in 1..limit {
            cache.insert(nth_key(0, path_id), permit_at(0));
        }
        assert_eq!(
            cache
                .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &prefix, 0)
                .expect("below limit")
                .len(),
            ALL_PATH_MATCH_LIMIT - 1
        );
        cache.insert(nth_key(0, limit), deny_at(0));
        let exact = cache
            .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &prefix, 0)
            .expect("at limit");
        assert_eq!(exact.len(), ALL_PATH_MATCH_LIMIT);
        assert!(matches!(exact.last().unwrap().result, LookupResult::Hit(_)));
        cache.mark_withdrawn(&nth_key(0, limit));
        cache.insert(nth_key(0, limit + 1), permit_at(0));
        assert!(matches!(
            cache.lookup_all_paths(Afi::Ipv4, Safi::Unicast, &prefix, 0),
            Err(AllPathMatchLimitExceeded)
        ));
        assert!(matches!(
            cache.lookup(&nth_key(0, 1), 0),
            LookupResult::Evicted
        ));
        assert!(matches!(
            cache.lookup(&nth_key(0, limit + 1), 0),
            LookupResult::Hit(_)
        ));
    }

    #[test]
    fn live_path_wins_over_matching_evicted_fingerprint() {
        let mut cache = ImportDecisionCache::with_capacity(1);
        let key = nth_key(0, 7);
        cache.insert(key.clone(), permit_at(0));
        // Simulate a collision: the fingerprint index cannot tell this
        // entry from an evicted key with the same path ID.
        let limit = cache.evicted_limit();
        cache.evicted.insert(&key, limit);
        let matches = cache
            .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &key.prefix, 0)
            .expect("one live path");
        assert_eq!(matches.len(), 1);
        assert!(matches!(matches[0].result, LookupResult::Hit(_)));
    }

    #[test]
    fn all_path_limit_counts_live_entries_too() {
        let mut cache = ImportDecisionCache::with_capacity(ALL_PATH_MATCH_LIMIT + 1);
        let prefix = nth_key(0, 1).prefix;
        let limit = u32::try_from(ALL_PATH_MATCH_LIMIT).expect("path limit fits u32");
        for path_id in 1..=limit {
            cache.insert(nth_key(0, path_id), permit_at(0));
        }
        assert_eq!(
            cache
                .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &prefix, 0)
                .expect("at limit")
                .len(),
            ALL_PATH_MATCH_LIMIT
        );
        cache.insert(nth_key(0, limit + 1), deny_at(0));
        assert!(matches!(
            cache.lookup_all_paths(Afi::Ipv4, Safi::Unicast, &prefix, 0),
            Err(AllPathMatchLimitExceeded)
        ));
        assert_eq!(cache.evictions_since_reset(), 0);
    }

    #[test]
    fn replacing_a_live_entry_is_not_an_eviction() {
        let mut cache = ImportDecisionCache::with_capacity(1);
        assert!(!cache.insert(key(1, 0), permit_at(0)));
        assert!(!cache.insert(key(1, 0), deny_at(0)));
        assert_eq!(cache.evictions_since_reset(), 0);
        assert!(matches!(cache.lookup(&key(1, 0), 0), LookupResult::Hit(_)));
        assert!(cache.insert(key(2, 0), permit_at(0)));
        assert_eq!(cache.evictions_since_reset(), 1);
    }

    #[test]
    fn clear_forgets_evictions() {
        let mut cache = ImportDecisionCache::with_capacity(1);
        cache.insert(key(1, 0), permit_at(0));
        cache.insert(key(2, 0), permit_at(0));
        assert!(matches!(cache.lookup(&key(1, 0), 0), LookupResult::Evicted));
        cache.clear();
        assert!(cache.is_unallocated());
        assert_eq!(cache.evictions_since_reset(), 0);
        assert!(matches!(cache.lookup(&key(1, 0), 0), LookupResult::NotSeen));
    }

    #[test]
    fn evicted_memory_past_its_limit_never_claims_not_seen() {
        let mut cache = ImportDecisionCache::with_capacity(1);
        // Real evictions fill the 4*cap limit (4 evicted keys), then overflow.
        for i in 1..=6 {
            cache.insert(key(i, 0), permit_at(0));
        }
        assert!(cache.evicted.overflowed);
        assert_eq!(cache.evicted.len, cache.evicted_limit());
        assert!(matches!(cache.lookup(&key(5, 0), 0), LookupResult::Evicted));
        assert!(
            matches!(cache.lookup(&key(99, 0), 0), LookupResult::Evicted),
            "past the limit an unknown key may have been evicted",
        );
        let unknown = cache
            .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &key(99, 0).prefix, 0)
            .expect("all paths fit");
        assert_eq!(unknown.len(), 1);
        assert!(matches!(unknown[0].result, LookupResult::Evicted));
        assert!(matches!(cache.lookup(&key(6, 0), 0), LookupResult::Hit(_)));
        let live = cache
            .lookup_all_paths(Afi::Ipv4, Safi::Unicast, &key(6, 0).prefix, 0)
            .expect("all paths fit");
        assert_eq!(live.len(), 1, "a live path is not also reported evicted");
        assert!(matches!(live[0].result, LookupResult::Hit(_)));
        cache.clear();
        assert!(matches!(
            cache.lookup(&key(99, 0), 0),
            LookupResult::NotSeen
        ));
    }

    #[test]
    fn evicted_key_memory_is_bounded_by_cache_size_multiple() {
        assert_eq!(
            ImportDecisionCache::with_capacity(0).evicted_limit(),
            EVICTED_KEY_MULTIPLIER
        );
        assert_eq!(
            ImportDecisionCache::with_capacity(DEFAULT_EXPLAIN_CACHE_SIZE).evicted_limit(),
            DEFAULT_EXPLAIN_CACHE_SIZE * EVICTED_KEY_MULTIPLIER
        );
        assert_eq!(
            ImportDecisionCache::with_capacity(EVICTED_KEY_LIMIT).evicted_limit(),
            EVICTED_KEY_LIMIT
        );
        for cap in [1usize, 4, 64] {
            let mut cache = ImportDecisionCache::with_capacity(cap);
            let limit = cap * EVICTED_KEY_MULTIPLIER;
            let total = u32::try_from(cap + limit + 50).unwrap();
            for i in 0..total {
                cache.insert(nth_key(i, 0), permit_at(0));
            }
            assert!(
                cache.evicted.len <= limit,
                "cap={cap}: evicted.len={} exceeded 4*cap ({limit})",
                cache.evicted.len
            );
            assert!(
                cache.evicted.overflowed,
                "cap={cap}: expected overflowed once evictions pass 4*cap ({limit})"
            );
            assert!(matches!(
                cache.lookup(&nth_key(0, 0), 0),
                LookupResult::Evicted
            ));
            assert!(matches!(
                cache.lookup(&nth_key(total + 1, 0), 0),
                LookupResult::Evicted
            ));
        }
    }
}
