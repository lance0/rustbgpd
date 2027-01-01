//! Path-attribute sets with a cached best-path selection summary.
//!
//! Unicast best-path comparison reads seven attribute-derived values per route. As
//! `find_map` scans over the `PathAttribute` values, an equal compare
//! walked the attribute list about a dozen times. [`AttrSet`] computes those
//! values once, when the set is built, and interning shares one set (and so
//! one summary) across every route that carries the same attributes.
//! The VPN and labeled-unicast comparisons read the summary as well. The
//! remaining route families share this container and use its cached LLGR
//! tier; their other selection accessors still read the attribute list.
//!
//! The summary cannot go stale: the attribute list is private, reads go
//! through `Deref`, and the only mutation path, [`AttrSet::edit`], rebuilds
//! the summary after the edit. Debug builds also check every set that enters
//! the intern table, and tests every set that is dropped, against a fresh
//! computation.

use std::net::Ipv4Addr;
use std::ops::Deref;
use std::sync::Arc;

use rustbgpd_wire::{COMMUNITY_LLGR_STALE, COMMUNITY_NO_ADVERTISE, Origin, PathAttribute};

/// The attribute-derived inputs of best-path selection, with the defaults
/// the comparator applies to absent attributes. Each field follows the first
/// matching attribute, as the `Route` accessors do.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SelectionSummary {
    /// `LOCAL_PREF`, default 100.
    pub local_pref: u32,
    /// `MULTI_EXIT_DISC`, default 0.
    pub med: u32,
    /// `AS_PATH` length for selection (`AS_SET` counts as 1), default 0.
    pub as_path_len: u32,
    /// `CLUSTER_LIST` length, default 0.
    pub cluster_list_len: u32,
    /// `ORIGINATOR_ID`, if present.
    pub originator_id: Option<Ipv4Addr>,
    /// `ORIGIN`, default `Incomplete`.
    pub origin: Origin,
    /// Whether the first COMMUNITIES attribute carries `LLGR_STALE`
    /// (RFC 9494 §4.3).
    pub(crate) llgr_rank: crate::route::PathStatus,
}

impl SelectionSummary {
    /// Whether the first community list carries `LLGR_STALE`.
    #[must_use]
    pub fn llgr_stale(&self) -> bool {
        self.llgr_rank.is_llgr_stale()
    }

    fn compute(attrs: &[PathAttribute]) -> Self {
        let mut local_pref = None;
        let mut med = None;
        let mut as_path_len = None;
        let mut cluster_list_len = None;
        let mut originator_id = None;
        let mut origin = None;
        let mut llgr_stale = None;
        for attr in attrs {
            match attr {
                PathAttribute::LocalPref(v) => {
                    local_pref.get_or_insert(*v);
                }
                PathAttribute::Med(v) => {
                    med.get_or_insert(*v);
                }
                PathAttribute::AsPath(path) => {
                    as_path_len.get_or_insert_with(|| saturating_u32(path.len()));
                }
                PathAttribute::ClusterList(ids) => {
                    cluster_list_len.get_or_insert_with(|| saturating_u32(ids.len()));
                }
                PathAttribute::OriginatorId(id) => {
                    originator_id.get_or_insert(*id);
                }
                PathAttribute::Origin(o) => {
                    origin.get_or_insert(*o);
                }
                other => {
                    if let Some(values) = other.communities() {
                        llgr_stale.get_or_insert_with(|| values.contains(&COMMUNITY_LLGR_STALE));
                    }
                }
            }
        }
        Self {
            local_pref: local_pref.unwrap_or(100),
            med: med.unwrap_or(0),
            as_path_len: as_path_len.unwrap_or(0),
            cluster_list_len: cluster_list_len.unwrap_or(0),
            originator_id,
            origin: origin.unwrap_or(Origin::Incomplete),
            llgr_rank: llgr_stale.unwrap_or(false).into(),
        }
    }
}

/// Wire limits keep both lengths far below `u32::MAX`; saturating keeps the
/// order of any larger value.
fn saturating_u32(len: usize) -> u32 {
    u32::try_from(len).unwrap_or(u32::MAX)
}

/// Whether the attributes carry the RFC 1997 `NO_ADVERTISE` community.
pub(crate) fn has_no_advertise(attrs: &[PathAttribute]) -> bool {
    attrs
        .iter()
        .find_map(PathAttribute::communities)
        .is_some_and(|values| values.contains(&COMMUNITY_NO_ADVERTISE))
}

/// An immutable path-attribute list plus its [`SelectionSummary`].
///
/// Equality and hashing include policy provenance: equal attributes can
/// still encode different MEDs, identify different announcing ASNs for a
/// route-server control prepend, or differ in who added `NO_ADVERTISE`.
pub struct AttrSet {
    attrs: Vec<PathAttribute>,
    summary: SelectionSummary,
    export_policy_med: bool,
    // Number of leading ASNs that export policy added: a route-server
    // control prepend repeats the ASN after them. It follows from the policy
    // alone, so a changed control tag never makes equal exports differ.
    export_prepend_len: u8,
    // `NO_ADVERTISE` came from a route-server client and no policy of ours
    // added it. Never set without the community in the list.
    relays_no_advertise: bool,
    // Allocation provenance only, never part of equality or the cached hash.
    export_lifetime: Option<rustbgpd_telemetry::metrics::LiveExportAttrSet>,
    /// Mix the list and policy provenance once per edit, not on every
    /// shard lookup, table probe and rehash.
    hash: u64,
}

impl Clone for AttrSet {
    fn clone(&self) -> Self {
        // An interned export result can also be used by incoming routes.
        // A fresh copy (e.g. LLGR promotion) is not another export result
        // until export policy actually runs against it.
        Self {
            attrs: self.attrs.clone(),
            summary: self.summary,
            export_policy_med: self.export_policy_med,
            export_prepend_len: self.export_prepend_len,
            relays_no_advertise: self.relays_no_advertise,
            export_lifetime: None,
            hash: self.hash,
        }
    }
}

/// Fx over the attribute list, finished with the murmur3 64-bit mixer. The
/// table hashes this value again with Fx, whose multiply carries only low
/// bits upward; the mixer makes every bit of the cached value depend on every
/// input bit, so that second pass still spreads the bucket bits.
fn content_hash(attrs: &Vec<PathAttribute>) -> u64 {
    use std::hash::BuildHasher;
    let mut hash = crate::fast_hash::FastState::default().hash_one(attrs);
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xff51_afd7_ed55_8ccd);
    hash ^= hash >> 33;
    hash = hash.wrapping_mul(0xc4ce_b9fe_1a85_ec53);
    hash ^ (hash >> 33)
}

impl AttrSet {
    /// Build a shared attribute set and its selection summary.
    #[must_use]
    pub fn new(attrs: Vec<PathAttribute>) -> Arc<Self> {
        Self::build(attrs, false)
    }

    /// [`Self::new`] for attributes as a route-server client sent them: a
    /// `NO_ADVERTISE` among them may pass to other transparent clients.
    #[must_use]
    pub fn from_route_server_client(attrs: Vec<PathAttribute>) -> Arc<Self> {
        let relays_no_advertise = has_no_advertise(&attrs);
        Self::build(attrs, relays_no_advertise)
    }

    fn build(attrs: Vec<PathAttribute>, relays_no_advertise: bool) -> Arc<Self> {
        let summary = SelectionSummary::compute(&attrs);
        let mut set = Self {
            attrs,
            summary,
            export_policy_med: false,
            export_prepend_len: 0,
            relays_no_advertise,
            export_lifetime: None,
            hash: 0,
        };
        set.hash = set.identity_hash();
        Arc::new(set)
    }

    fn identity_hash(&self) -> u64 {
        content_hash(&self.attrs)
            ^ u64::from(self.export_policy_med)
            ^ (u64::from(self.export_prepend_len) << 1)
            ^ (u64::from(self.relays_no_advertise) << 9)
    }

    /// The cached selection summary.
    #[inline]
    #[must_use]
    pub fn summary(&self) -> &SelectionSummary {
        &self.summary
    }

    /// Check the cached values against the attribute list in debug builds.
    #[inline]
    pub(crate) fn debug_check_cached(&self) {
        debug_assert_eq!(
            self.summary,
            SelectionSummary::compute(&self.attrs),
            "stale attribute selection summary"
        );
        debug_assert_eq!(self.hash, self.identity_hash(), "stale attribute hash");
    }

    /// Edit the attribute list copy-on-write (`Arc::make_mut`) and rebuild
    /// the summary and hash, including if the callback unwinds.
    pub fn edit<R>(this: &mut Arc<Self>, f: impl FnOnce(&mut Vec<PathAttribute>) -> R) -> R {
        Arc::make_mut(this).edit_identity(|set| f(&mut set.attrs))
    }

    fn edit_identity<R>(&mut self, f: impl FnOnce(&mut Self) -> R) -> R {
        struct RebuildSummary<'a>(&'a mut AttrSet);

        impl Drop for RebuildSummary<'_> {
            fn drop(&mut self) {
                self.0.summary = SelectionSummary::compute(&self.0.attrs);
                self.0.relays_no_advertise &= has_no_advertise(&self.0.attrs);
                self.0.hash = self.0.identity_hash();
            }
        }

        let guard = RebuildSummary(self);
        f(guard.0)
    }

    /// Whether the local export policy supplied the MED on this advertisement.
    #[must_use]
    pub fn export_policy_med(&self) -> bool {
        self.export_policy_med
    }

    pub(crate) fn export_prepend_len(&self) -> usize {
        usize::from(self.export_prepend_len)
    }

    /// The prepend boundary is an input to route-server rewriting, not part
    /// of the resulting advertisement. Interning still needs the boundary.
    pub(crate) fn same_export(&self, other: &Self) -> bool {
        (self.hash == other.hash || self.export_prepend_len != other.export_prepend_len)
            && self.export_policy_med == other.export_policy_med
            && self.relays_no_advertise == other.relays_no_advertise
            && self.attrs == other.attrs
    }

    /// Whether the `NO_ADVERTISE` in this set is a route-server client's own
    /// and not one that import policy, `honor_blackhole` or export policy
    /// added. A policy that adds the community to a route that already
    /// carried it counts as adding it.
    #[must_use]
    pub fn relays_no_advertise(&self) -> bool {
        self.relays_no_advertise
    }

    /// Apply an import policy result.
    pub fn apply_import_modifications(
        this: &mut Arc<Self>,
        mods: &rustbgpd_policy::RouteModifications,
    ) -> Option<rustbgpd_policy::NextHopAction> {
        Arc::make_mut(this).edit_identity(|set| set.apply_policy(mods))
    }

    /// Called inside `edit_identity`; a `NO_ADVERTISE` policy adds is ours.
    fn apply_policy(
        &mut self,
        mods: &rustbgpd_policy::RouteModifications,
    ) -> Option<rustbgpd_policy::NextHopAction> {
        self.relays_no_advertise &= !mods.communities_add.contains(&COMMUNITY_NO_ADVERTISE);
        rustbgpd_policy::apply_modifications(&mut self.attrs, mods)
    }

    /// Apply an outbound policy result, retaining the provenance needed at
    /// the eBGP encoding boundary.
    ///
    /// # Panics
    /// Panics if the edits prepend more than 255 ASNs, which policy refuses.
    pub fn apply_export_modifications(
        this: &mut Arc<Self>,
        mods: &rustbgpd_policy::RouteModifications,
    ) -> Option<rustbgpd_policy::NextHopAction> {
        let len = u8::try_from(mods.prepend_len()).expect("policy caps prepends at 255 ASNs");
        Self::edit_export(this, mods, len)
    }

    /// Rewrite a staged export for one member, keeping what policy recorded.
    pub(crate) fn apply_control_modifications(
        this: &mut Arc<Self>,
        mods: &rustbgpd_policy::RouteModifications,
    ) {
        let len = this.export_prepend_len;
        Self::edit_export(this, mods, len);
    }

    fn edit_export(
        this: &mut Arc<Self>,
        mods: &rustbgpd_policy::RouteModifications,
        export_prepend_len: u8,
    ) -> Option<rustbgpd_policy::NextHopAction> {
        Arc::make_mut(this).edit_identity(|set| {
            set.export_prepend_len = export_prepend_len;
            let next_hop = set.apply_policy(mods);
            set.export_policy_med |= mods.set_med.is_some();
            if !mods.is_empty() {
                set.export_lifetime.get_or_insert_default();
            }
            next_hop
        })
    }

    /// The attributes other than `NEXT_HOP`, for an encoder that emits the
    /// next hop itself (see [`crate::Route::attributes_except_next_hop`]).
    /// MP-family encoders also use it: a stored `NEXT_HOP` must not appear
    /// beside `MP_REACH_NLRI` (RFC 4760 §3).
    pub fn except_next_hop(&self) -> impl Iterator<Item = &PathAttribute> + Clone {
        self.attrs
            .iter()
            .filter(|attr| !matches!(attr, PathAttribute::NextHop(_)))
    }

    /// Extended communities carried by this attribute set, if any.
    #[must_use]
    pub fn extended_communities(&self) -> &[rustbgpd_wire::ExtendedCommunity] {
        self.attrs
            .iter()
            .find_map(PathAttribute::extended_communities)
            .unwrap_or(&[])
    }
}

#[cfg(test)]
impl Drop for AttrSet {
    fn drop(&mut self) {
        if !std::thread::panicking() {
            self.debug_check_cached();
        }
    }
}

impl Deref for AttrSet {
    type Target = Vec<PathAttribute>;

    fn deref(&self) -> &Self::Target {
        &self.attrs
    }
}

impl PartialEq for AttrSet {
    fn eq(&self, other: &Self) -> bool {
        self.export_prepend_len == other.export_prepend_len && self.same_export(other)
    }
}

impl Eq for AttrSet {}

impl PartialEq<Vec<PathAttribute>> for AttrSet {
    fn eq(&self, other: &Vec<PathAttribute>) -> bool {
        self.attrs == *other
    }
}

impl std::hash::Hash for AttrSet {
    fn hash<H: std::hash::Hasher>(&self, state: &mut H) {
        state.write_u64(self.hash);
    }
}

impl std::fmt::Debug for AttrSet {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.attrs.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use std::hash::BuildHasher;

    use rustbgpd_wire::{AsPath, AsPathSegment};

    use super::*;

    #[test]
    fn summary_takes_first_match_and_defaults() {
        let set = AttrSet::new(vec![
            PathAttribute::Med(7),
            PathAttribute::Med(9),
            PathAttribute::CommunitiesPartial(vec![COMMUNITY_LLGR_STALE]),
            PathAttribute::Communities(vec![]),
            PathAttribute::AsPath(AsPath {
                segments: vec![
                    AsPathSegment::AsSequence(vec![1, 2]),
                    AsPathSegment::AsSet(vec![3, 4, 5]),
                ],
            }),
        ]);
        assert_eq!(
            *set.summary(),
            SelectionSummary {
                local_pref: 100,
                med: 7,
                as_path_len: 3,
                cluster_list_len: 0,
                originator_id: None,
                origin: Origin::Incomplete,
                llgr_rank: true.into(),
            }
        );
    }

    #[test]
    fn export_med_policy_identity_survives_interning() {
        let mut received = AttrSet::new(vec![PathAttribute::Med(0)]);
        let mut outbound = Arc::clone(&received);
        AttrSet::apply_export_modifications(
            &mut outbound,
            &rustbgpd_policy::RouteModifications {
                set_med: Some(0),
                ..Default::default()
            },
        );
        let mut table = crate::attr_intern::AttrInternTable::new();
        table.intern(&mut received);
        table.intern(&mut outbound);
        assert_eq!(received.as_slice(), outbound.as_slice());
        assert_ne!(received, outbound);
        assert!(!received.export_policy_med());
        assert!(outbound.export_policy_med());
    }

    #[test]
    fn a_clients_no_advertise_keeps_its_origin_until_policy_adds_or_removes_it() {
        let add = |values: &[u32]| rustbgpd_policy::RouteModifications {
            communities_add: values.to_vec(),
            ..Default::default()
        };
        let attrs = || {
            vec![PathAttribute::CommunitiesPartial(vec![
                COMMUNITY_NO_ADVERTISE,
            ])]
        };
        let client = AttrSet::from_route_server_client(attrs());
        assert!(client.relays_no_advertise());
        assert!(!AttrSet::new(attrs()).relays_no_advertise());
        assert!(!AttrSet::from_route_server_client(vec![]).relays_no_advertise());

        // Interning must not hand one origin's set to the other.
        let mut table = crate::attr_intern::AttrInternTable::new();
        let (mut received, mut added) = (Arc::clone(&client), AttrSet::new(attrs()));
        table.intern(&mut received);
        table.intern(&mut added);
        assert_eq!(received.as_slice(), added.as_slice());
        assert_ne!(received, added);
        assert!(received.relays_no_advertise() && !added.relays_no_advertise());

        // Edits that leave the community alone keep the origin.
        let mut edited = Arc::clone(&client);
        AttrSet::edit(&mut edited, |attrs| attrs.push(PathAttribute::Med(1)));
        AttrSet::apply_import_modifications(&mut edited, &add(&[7]));
        AttrSet::apply_export_modifications(&mut edited, &add(&[8]));
        assert!(edited.relays_no_advertise());

        // Adding it, even where it already is, or removing it ends that.
        for apply in [
            AttrSet::apply_import_modifications,
            AttrSet::apply_export_modifications,
        ] {
            let mut ours = Arc::clone(&client);
            apply(&mut ours, &add(&[COMMUNITY_NO_ADVERTISE]));
            assert_eq!(ours.as_slice(), client.as_slice());
            assert!(!ours.relays_no_advertise());
            assert_eq!(ours, added);
            assert!(Arc::ptr_eq(&table.get(&ours).unwrap(), &added));
        }
        let mut removed = Arc::clone(&client);
        AttrSet::edit(&mut removed, Vec::clear);
        assert_eq!(removed, AttrSet::new(vec![]));

        let mut removed = Arc::clone(&client);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            AttrSet::edit(&mut removed, |attrs| {
                attrs.clear();
                panic!("interrupted after removing NO_ADVERTISE");
            });
        }));
        assert!(result.is_err());
        assert_eq!(removed, AttrSet::new(vec![]));
    }

    #[test]
    fn edit_rebuilds_summary_and_leaves_sharers_alone() {
        let mut set = AttrSet::new(vec![PathAttribute::LocalPref(50)]);
        let shared = Arc::clone(&set);
        AttrSet::edit(&mut set, |attrs| {
            attrs.insert(0, PathAttribute::LocalPref(200));
            attrs.push(PathAttribute::Communities(vec![COMMUNITY_LLGR_STALE]));
        });
        assert_eq!(set.summary().local_pref, 200);
        assert!(set.summary().llgr_stale());
        assert_eq!(shared.summary().local_pref, 50);
        assert!(!shared.summary().llgr_stale());
    }

    #[test]
    fn edit_rebuilds_summary_when_callback_unwinds() {
        let mut set = AttrSet::new(vec![PathAttribute::LocalPref(50)]);
        let shared = Arc::clone(&set);
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            AttrSet::edit(&mut set, |attrs| {
                attrs.insert(0, PathAttribute::LocalPref(200));
                panic!("edit interrupted after changing attributes");
            });
        }));

        assert!(result.is_err());
        assert_eq!(set[0], PathAttribute::LocalPref(200));
        assert_eq!(set.summary().local_pref, 200);
        assert_eq!(shared[0], PathAttribute::LocalPref(50));
        assert_eq!(shared.summary().local_pref, 50);
    }

    /// The cached hash follows every edit, including one whose callback
    /// unwinds, so an edited set still hashes and compares equal to a fresh
    /// set with the same attributes and unequal to its former sharers.
    #[test]
    fn cached_hash_follows_edits_and_unwinds() {
        let hash = |set: &AttrSet| crate::fast_hash::FastState::default().hash_one(set);
        let mut set = AttrSet::new(vec![PathAttribute::LocalPref(50)]);
        let shared = Arc::clone(&set);
        AttrSet::edit(&mut set, |attrs| attrs.push(PathAttribute::Med(7)));
        let fresh = AttrSet::new(vec![PathAttribute::LocalPref(50), PathAttribute::Med(7)]);
        assert_eq!(set.hash, content_hash(&set.attrs));
        assert_eq!(hash(&set), hash(&fresh));
        assert_eq!(set, fresh);
        assert_ne!(set, shared);
        assert_ne!(hash(&set), hash(&shared));

        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            AttrSet::edit(&mut set, |attrs| {
                attrs.push(PathAttribute::Med(9));
                panic!("edit interrupted after changing attributes");
            });
        }));
        assert!(result.is_err());
        let fresh = AttrSet::new(vec![
            PathAttribute::LocalPref(50),
            PathAttribute::Med(7),
            PathAttribute::Med(9),
        ]);
        assert_eq!(set.hash, content_hash(&set.attrs));
        assert_eq!(hash(&set), hash(&fresh));
        assert_eq!(set, fresh);
    }

    /// The table hashes the cached `u64` again with Fx. Sets that differ in
    /// one field must still spread over hashbrown's top-7 tag bits, its low
    /// bucket bits and the `ShardedMap` shard bits.
    #[test]
    fn cached_hashes_spread_tag_bucket_and_shard_bits() {
        use std::collections::HashSet;
        const KEYS: u64 = 4096;
        let sets: Vec<Arc<AttrSet>> = (0..KEYS)
            .map(|med| {
                AttrSet::new(vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::Med(u32::try_from(med).unwrap()),
                ])
            })
            .collect();
        let hashes: Vec<u64> = sets
            .iter()
            .map(|set| crate::fast_hash::FastState::default().hash_one(&**set))
            .collect();
        let tags = hashes.iter().map(|h| h >> 57).collect::<HashSet<_>>();
        let starts = hashes
            .iter()
            .map(|h| h & (KEYS - 1))
            .collect::<HashSet<_>>();
        let shards = sets
            .iter()
            .map(|set| crate::fast_hash::shard_index(&**set))
            .collect::<HashSet<_>>();
        // Uniform hashing gives all 128 tags, about 63% of the 4096 starting
        // buckets and all 16 shards.
        assert!(tags.len() >= 120, "{} distinct tags", tags.len());
        assert!(
            starts.len() >= 2300,
            "{} distinct starting buckets",
            starts.len()
        );
        assert_eq!(shards.len(), crate::fast_hash::SHARDS);
    }
}
