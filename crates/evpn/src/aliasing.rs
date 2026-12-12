//! EVPN aliasing resolver for Gate 8b multi-homing (RFC 7432 §14).
//!
//! When a peer announces a Type 2 MAC/IP route with a non-zero
//! Ethernet Segment Identifier, the multi-homed CE the route names
//! is reachable via *all* PEs that announce a Type 1 EAD-per-EVI
//! route for the same `(VNI, ESI, Ethernet Tag)`. The receiver should
//! treat those PE next-hops as alternative paths for the MAC, both
//! for ECMP load balancing and for fast failover when the primary
//! path goes away.
//!
//! ## What this module does
//!
//! Pure-logic indexing and portable-intent shaping for aliasing:
//!
//! - Given a stream of `(VNI, ESI, EthTag, PE_IP)` tuples extracted
//!   from the receiver's RIB best-path EAD-per-EVI routes, build
//!   an [`AliasIndex`] that answers `vtep_ips_for(vni, esi, eth_tag)`
//!   in O(log n). Self-originated routes are filtered at the
//!   caller (the resolver doesn't know which PE *we* are).
//! - [`alias_resolved_next_hops`] combines a Type 2 route's
//!   primary next-hop with the index's aliasing alternatives,
//!   primary-first and deduped. The projection layer
//!   ([`crate::projection::project_evpn_routes_with_aliases`])
//!   consumes this to populate
//!   [`crate::mac::RemoteMacEntry::alias_vtep_ips`] and
//!   [`crate::mac::RemoteMacEntry::alias_group_key`].
//! - [`group_members`] returns the canonical FDB nexthop group
//!   membership for an entry (`remote_vtep_ip` ∪
//!   `alias_vtep_ips`, sorted + deduped). This is the portable
//!   intent the Linux dataplane will consume in ADR-0059 slice
//!   3+ when it programs FDB nexthop groups via
//!   `RTM_NEWNEXTHOP` + `NHA_FDB`.
//! - [`SingleActiveEligibleIndex`] derives the ADR-0083
//!   single-active eligible-PE set and backup PE per
//!   `(VNI, ESI, EthTag)` — the receive-side backup-path companion to
//!   the all-active index above. The projection
//!   ([`crate::projection::project_evpn_routes_with_backup_paths`])
//!   consumes it (ADR-0083 slice 2) to give single-active MAC
//!   entries a one-member group key plus the pre-create-backup
//!   intent ([`crate::mac::RemoteMacEntry::single_active_backup_vtep_ip`]).
//!
//! ## What this module does NOT do
//!
//! - Touch the kernel. FDB nexthop group programming
//!   (`RTM_NEWNEXTHOP` with `NHA_FDB`, `NDA_NH_ID` on the FDB
//!   row) is owned by `crates/evpn-linux` and lives behind
//!   ADR-0059 slices 2-4. Today's `LinuxDataplane` still
//!   programs one `dst` per MAC; the [`group_members`] surface
//!   is the bridge to the future FDB-NHG installer.
//! - Decide best-path among aliased PEs. RFC 7432 §14 describes
//!   the receiver's responsibilities (treat them as ECMP); choice
//!   of policy (round-robin, hash-based, weighted) is a
//!   forwarding-layer decision separate from this control-plane
//!   resolution.
//! - Tie aliasing to DF role. The Non-DF / DF distinction governs
//!   BUM forwarding (Gate 8b BUM-suppression primitive) but does
//!   *not* gate aliasing for known-unicast — both DF and Non-DF
//!   PEs that have a local interface on the segment are valid
//!   aliasing alternatives for known-unicast traffic.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use rustbgpd_wire::{EthernetSegmentIdentifier, EthernetTagId};

use crate::EvpnInstanceId;
use crate::mac::RemoteMacEntry;

/// One EAD-per-EVI advertisement, trimmed to the fields the resolver
/// needs. Built by the daemon at the boundary between the RIB's
/// `EvpnRoute::EadPerEvi` and the resolver here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AliasEadPerEvi {
    /// Local VNI whose import policy admitted this advertisement.
    pub vni: EvpnInstanceId,
    /// Ethernet Segment Identifier the EAD-per-EVI route names.
    pub esi: EthernetSegmentIdentifier,
    /// Ethernet Tag within the local VNI and Ethernet Segment.
    pub ethernet_tag: EthernetTagId,
    /// Next-hop / VTEP IP advertised on the EAD-per-EVI route. The
    /// resolver dedupes by IP before returning, so the caller
    /// doesn't need to pre-trim duplicate entries.
    pub vtep_ip: IpAddr,
}

/// Built index of `(VNI, ESI, EthTag) -> [VTEP IP]` for fast lookup.
///
/// Construction is O(n log n) on the input length; lookups are
/// O(log m) where m is the number of distinct `(VNI, ESI, EthTag)`
/// keys. The index is read-only after `build`; rebuild on every
/// projection pass to stay aligned with the RIB best-path snapshot.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct AliasIndex {
    by_key: BTreeMap<(EvpnInstanceId, EthernetSegmentIdentifier, EthernetTagId), Vec<IpAddr>>,
}

impl AliasIndex {
    /// Empty index. Lookup returns `None` for every key.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Build from a stream of EAD-per-EVI advertisements. Single-
    /// homed entries (`ESI == ZERO`) are filtered out — they'd
    /// never resolve aliasing alternatives even if the caller
    /// somehow surfaced them. Duplicate `(VNI, ESI, EthTag, VTEP IP)`
    /// rows are deduped to keep the result list minimal.
    #[must_use]
    pub fn build<I>(rows: I) -> Self
    where
        I: IntoIterator<Item = AliasEadPerEvi>,
    {
        let mut staged: BTreeMap<
            (EvpnInstanceId, EthernetSegmentIdentifier, EthernetTagId),
            std::collections::BTreeSet<IpAddr>,
        > = BTreeMap::new();

        for row in rows {
            if row.esi == EthernetSegmentIdentifier::ZERO {
                continue;
            }
            staged
                .entry((row.vni, row.esi, row.ethernet_tag))
                .or_default()
                .insert(row.vtep_ip);
        }

        let by_key = staged
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
        Self { by_key }
    }

    /// VTEP IPs that advertise an EAD-per-EVI for `(vni, esi, eth_tag)`.
    /// Returns `None` if there are no aliasing alternatives — the
    /// caller treats that as "use the Type 2's own next-hop only."
    #[must_use]
    pub fn vtep_ips_for(
        &self,
        vni: EvpnInstanceId,
        esi: EthernetSegmentIdentifier,
        eth_tag: EthernetTagId,
    ) -> Option<&[IpAddr]> {
        self.by_key.get(&(vni, esi, eth_tag)).map(Vec::as_slice)
    }

    /// Number of `(VNI, ESI, EthTag)` keys with at least one
    /// aliasing alternative.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    /// `true` if the index has no aliasing alternatives.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }
}

/// Convenience: combine an Type 2 route's primary next-hop with any
/// aliasing alternatives from the index, deduped. The primary always
/// appears first so callers that don't yet support ECMP get the
/// existing behavior; downstream wiring can take all entries when
/// ready.
#[must_use]
pub fn alias_resolved_next_hops(
    vni: EvpnInstanceId,
    primary_next_hop: IpAddr,
    esi: EthernetSegmentIdentifier,
    eth_tag: EthernetTagId,
    index: &AliasIndex,
) -> Vec<IpAddr> {
    if esi == EthernetSegmentIdentifier::ZERO {
        return vec![primary_next_hop];
    }
    let aliases = index.vtep_ips_for(vni, esi, eth_tag).unwrap_or_default();
    with_primary(primary_next_hop, aliases)
}

fn with_primary<T: Copy + Eq>(primary: T, aliases: &[T]) -> Vec<T> {
    // AliasIndex::build already sorted and deduplicated each ESI's VTEPs.
    let mut out = Vec::with_capacity(aliases.len() + 1);
    out.push(primary);
    out.extend(aliases.iter().copied().filter(|ip| *ip != primary));
    out
}

/// Canonical FDB nexthop group membership for `entry`: the union of
/// `remote_vtep_ip` and `alias_vtep_ips`, sorted by `IpAddr` natural
/// order and deduplicated. This is the set the dataplane keys an
/// FDB nexthop group on (ADR-0059 slice 2+ wiring).
///
/// Returns a single-element `Vec` for single-homed entries (the
/// primary VTEP only). For multi-homed entries the order is stable
/// regardless of how `alias_vtep_ips` was populated — `BTreeSet`
/// gives sort + dedup in one pass so two entries with the same
/// member set always produce the same canonical group, which is
/// what the dataplane needs to spot "membership unchanged" without
/// re-emitting a `NLM_F_REPLACE`.
///
/// Dedup is defensive: the projection layer (`projection.rs`)
/// already prevents the primary from appearing in `alias_vtep_ips`,
/// but future operator-static entries or hand-rolled tests could
/// trip the kernel if duplicates leaked through.
#[must_use]
pub fn group_members(entry: &RemoteMacEntry) -> Vec<IpAddr> {
    let mut set: BTreeSet<IpAddr> = BTreeSet::new();
    set.insert(entry.remote_vtep_ip);
    for ip in &entry.alias_vtep_ips {
        set.insert(*ip);
    }
    set.into_iter().collect()
}

/// One EAD-per-ES advertisement, trimmed to the fields the
/// single-active eligible-set fold needs. Built by the daemon at the
/// boundary between the RIB's `EvpnRoute::EadPerEs` and the resolver
/// here, with `single_active` decoded from the ESI Label extended
/// community flag (RFC 7432 §7.5). Self-originated routes are
/// filtered at the caller, same as [`AliasEadPerEvi`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EadPerEsMode {
    /// Ethernet Segment Identifier the EAD-per-ES route names.
    pub esi: EthernetSegmentIdentifier,
    /// Next-hop / VTEP IP advertised on the EAD-per-ES route.
    pub vtep_ip: IpAddr,
    /// Single-Active bit from the ESI Label extended community.
    /// Duplicate rows for the same `(VTEP, ESI)` are OR-folded by
    /// [`SingleActiveEligibleIndex::build`], so a transient
    /// RD-changing duplicate can never flip a segment back to
    /// all-active depending on arrival order.
    pub single_active: bool,
}

/// The portable single-active backup view for one `(VNI, ESI, EthTag)`
/// given a primary PE — what ADR-0083 slice 2 consumes to decide
/// whether to program the NHG indirection (eligible set beyond the
/// primary?) and which per-VTEP nexthop object to pre-create (the
/// backup).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SingleActiveBackupView {
    /// Eligible-PE set, sorted by `IpAddr` natural order. Membership is
    /// purely advertisement-derived — the current primary appears only
    /// while its own EAD pair is present, and drops out during the
    /// post-failover window. Sorted by
    /// order (ADR-0083 decision 2: PEs advertising *both* a
    /// single-active EAD-per-ES and an EAD-per-EVI for the key).
    pub eligible_pes: Vec<IpAddr>,
    /// Backup PE: numerically lowest VTEP IP in the eligible set
    /// excluding the primary; `None` when the primary is the only
    /// eligible PE (decision 1's single-dst fallback applies there).
    pub backup_pe: Option<IpAddr>,
}

/// Built index of single-active `(VNI, ESI, EthTag) -> eligible-PE set`
/// for the ADR-0083 receive-side backup path.
///
/// The eligible set for `(VNI, ESI, EthTag)` is every PE (VTEP IP)
/// advertising *both* an EAD-per-ES with the Single-Active bit set
/// *and* an EAD-per-EVI for that `(VNI, ESI, EthTag)` — RFC 7432 §8.4's
/// "reachable via any PE" set (ADR-0083 decision
/// 2). All-active segments never appear here; they stay on the
/// [`AliasIndex`] ECMP path.
///
/// Like [`AliasIndex`], the index is read-only after `build` and is
/// rebuilt on every projection pass from the RIB snapshot — desired
/// state is a pure function of the EVPN RIB (ADR-0083 decision 5),
/// so crash-restart, the drift sweep, and the EAD-withdrawal event
/// path all converge on the same answer with no hidden state and no
/// ordering dependence.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SingleActiveEligibleIndex {
    by_key: BTreeMap<(EvpnInstanceId, EthernetSegmentIdentifier, EthernetTagId), Vec<IpAddr>>,
    /// `(VTEP, ESI)` pairs whose EAD-per-ES rows OR-fold to
    /// single-active. Retained from the build's mode fold so the
    /// projection can ask "is this MAC route's origin pair
    /// single-active?" without re-deriving the fold — the gate that
    /// routes an entry down the ADR-0083 backup path instead of the
    /// all-active aliasing path.
    single_active_pairs: BTreeSet<(IpAddr, EthernetSegmentIdentifier)>,
    /// Every `(VTEP, ESI)` pair with at least one EAD-per-ES row of
    /// *either* mode. The ADR-0083 slice-3 swap arm needs to
    /// distinguish "the MAC's origin lost its EAD-per-ES entirely"
    /// (the RFC 7432 §8.2 mass-withdraw window — retarget at the
    /// backup) from "the origin advertises an all-active EAD-per-ES"
    /// (mixed-mode segment — the all-active aliasing path stays
    /// authoritative for that origin, slice-2 pinned behavior).
    pairs_with_ead_per_es: BTreeSet<(IpAddr, EthernetSegmentIdentifier)>,
}

impl SingleActiveEligibleIndex {
    /// Empty index. Lookup returns `None` for every key.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Build from EAD-per-ES and EAD-per-EVI advertisement streams.
    ///
    /// EAD-per-ES rows are OR-folded per `(VTEP, ESI)`: if ANY row
    /// for a key advertises single-active, the pair is single-active
    /// — the same deterministic fold the daemon's
    /// `fold_ead_per_es_modes` applies before suppressing all-active
    /// aliasing, so the two derivations can never disagree on a
    /// segment's mode. Single-homed entries (`ESI == ZERO`) are
    /// filtered out on both streams; duplicate triples are deduped.
    #[must_use]
    pub fn build<E, V>(ead_per_es: E, ead_per_evi: V) -> Self
    where
        E: IntoIterator<Item = EadPerEsMode>,
        V: IntoIterator<Item = AliasEadPerEvi>,
    {
        let mut modes: BTreeMap<(IpAddr, EthernetSegmentIdentifier), bool> = BTreeMap::new();
        for row in ead_per_es {
            if row.esi == EthernetSegmentIdentifier::ZERO {
                continue;
            }
            let entry = modes.entry((row.vtep_ip, row.esi)).or_insert(false);
            *entry = *entry || row.single_active;
        }

        let mut staged: BTreeMap<
            (EvpnInstanceId, EthernetSegmentIdentifier, EthernetTagId),
            BTreeSet<IpAddr>,
        > = BTreeMap::new();
        for row in ead_per_evi {
            if row.esi == EthernetSegmentIdentifier::ZERO {
                continue;
            }
            // Eligibility requires BOTH route types: an EAD-per-EVI
            // only counts when the same VTEP also advertises a
            // single-active EAD-per-ES for the segment. A VTEP whose
            // EAD-per-ES folds all-active belongs to the AliasIndex
            // ECMP path, never to a single-active eligible set.
            if modes.get(&(row.vtep_ip, row.esi)).copied() != Some(true) {
                continue;
            }
            staged
                .entry((row.vni, row.esi, row.ethernet_tag))
                .or_default()
                .insert(row.vtep_ip);
        }

        let by_key = staged
            .into_iter()
            .map(|(k, v)| (k, v.into_iter().collect()))
            .collect();
        let pairs_with_ead_per_es = modes.keys().copied().collect();
        let single_active_pairs = modes
            .into_iter()
            .filter(|&(_, single_active)| single_active)
            .map(|((vtep_ip, esi), _)| (vtep_ip, esi))
            .collect();
        Self {
            by_key,
            single_active_pairs,
            pairs_with_ead_per_es,
        }
    }

    /// `true` when the `(vtep_ip, esi)` pair's EAD-per-ES rows
    /// OR-fold to single-active — the same fold the daemon's
    /// `fold_ead_per_es_modes` applies. The projection uses this on
    /// a MAC route's `(next-hop, ESI)` to decide whether the entry
    /// takes the ADR-0083 single-active backup path (decision 1) or
    /// the all-active aliasing path. A pair without any EAD-per-ES
    /// row, or whose rows all fold all-active, returns `false`.
    #[must_use]
    pub fn pair_is_single_active(&self, vtep_ip: IpAddr, esi: EthernetSegmentIdentifier) -> bool {
        self.single_active_pairs.contains(&(vtep_ip, esi))
    }

    /// `true` when the `(vtep_ip, esi)` pair has at least one
    /// EAD-per-ES row of *either* mode in the snapshot the index was
    /// built from. `false` means the VTEP currently claims no
    /// reachability for the segment at all — for a MAC route's
    /// origin pair this is exactly the RFC 7432 §8.2 mass-withdraw
    /// condition, and the ADR-0083 slice-3 swap arm fires iff this is
    /// `false` while [`Self::backup_pe`] still derives a survivor.
    /// A pair advertising an all-active EAD-per-ES returns `true`, so
    /// mixed-mode segments keep the slice-2 "the origin's own mode is
    /// authoritative" behavior instead of being swapped onto a
    /// single-active survivor.
    #[must_use]
    pub fn pair_has_ead_per_es(&self, vtep_ip: IpAddr, esi: EthernetSegmentIdentifier) -> bool {
        self.pairs_with_ead_per_es.contains(&(vtep_ip, esi))
    }

    /// Eligible PEs for `(vni, esi, eth_tag)`, sorted by `IpAddr` natural
    /// order; the current primary is present only while its own EAD pair
    /// is advertised. Returns `None` when no PE qualifies
    /// — the key is not a single-active segment we know a path for.
    #[must_use]
    pub fn eligible_pes(
        &self,
        vni: EvpnInstanceId,
        esi: EthernetSegmentIdentifier,
        eth_tag: EthernetTagId,
    ) -> Option<&[IpAddr]> {
        self.by_key.get(&(vni, esi, eth_tag)).map(Vec::as_slice)
    }

    /// Backup PE for `(vni, esi, eth_tag)` given the primary (the MAC
    /// routes' advertising next-hop): the numerically lowest VTEP IP
    /// in the eligible set excluding the primary (ADR-0083 decision
    /// 2 — the `BTreeSet<IpAddr>` total order, IPv4 before IPv6; an
    /// honest tie-break, not a preference signal, since wrong picks
    /// drop at the blocked non-DF egress and never loop). The
    /// primary need not be in the eligible set: post-failover the
    /// dead primary's MAC routes can outlive its EAD-per-ES, and the
    /// derivation still yields the lowest survivor (decision 5's
    /// "primary ineligible → backup" window). Returns `None` when no
    /// non-primary eligible PE exists.
    #[must_use]
    pub fn backup_pe(
        &self,
        vni: EvpnInstanceId,
        esi: EthernetSegmentIdentifier,
        eth_tag: EthernetTagId,
        primary: IpAddr,
    ) -> Option<IpAddr> {
        self.eligible_pes(vni, esi, eth_tag)?
            .iter()
            .copied()
            .find(|&ip| ip != primary)
    }

    /// Combined [`SingleActiveBackupView`] for `(vni, esi, eth_tag)`
    /// given the primary. Returns `None` when the key has no
    /// eligible set at all (not single-active, or no PE advertises
    /// both route types).
    #[must_use]
    pub fn backup_view(
        &self,
        vni: EvpnInstanceId,
        esi: EthernetSegmentIdentifier,
        eth_tag: EthernetTagId,
        primary: IpAddr,
    ) -> Option<SingleActiveBackupView> {
        let eligible = self.eligible_pes(vni, esi, eth_tag)?;
        Some(SingleActiveBackupView {
            eligible_pes: eligible.to_vec(),
            backup_pe: eligible.iter().copied().find(|&ip| ip != primary),
        })
    }

    /// Number of `(VNI, ESI, EthTag)` keys with a non-empty eligible set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_key.len()
    }

    /// `true` if no single-active eligible set was derived.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_key.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn vni(value: u32) -> EvpnInstanceId {
        EvpnInstanceId::new(value).unwrap()
    }

    fn esi(seed: u8) -> EthernetSegmentIdentifier {
        EthernetSegmentIdentifier::new([seed; 10])
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn empty_index_resolves_nothing() {
        let idx = AliasIndex::new();
        assert!(idx.is_empty());
        assert!(
            idx.vtep_ips_for(vni(100), esi(1), EthernetTagId(0))
                .is_none()
        );
    }

    #[test]
    fn build_filters_zero_esi() {
        let idx = AliasIndex::build([
            AliasEadPerEvi {
                vni: vni(100),
                esi: EthernetSegmentIdentifier::ZERO,
                ethernet_tag: EthernetTagId(0),
                vtep_ip: ip("10.0.0.1"),
            },
            AliasEadPerEvi {
                vni: vni(100),
                esi: esi(1),
                ethernet_tag: EthernetTagId(0),
                vtep_ip: ip("10.0.0.2"),
            },
        ]);
        assert_eq!(idx.len(), 1);
        assert_eq!(
            idx.vtep_ips_for(vni(100), esi(1), EthernetTagId(0))
                .unwrap()
                .to_vec(),
            vec![ip("10.0.0.2")],
        );
    }

    #[test]
    fn build_dedups_identical_triples() {
        let idx = AliasIndex::build([
            AliasEadPerEvi {
                vni: vni(100),
                esi: esi(1),
                ethernet_tag: EthernetTagId(0),
                vtep_ip: ip("10.0.0.2"),
            },
            AliasEadPerEvi {
                vni: vni(100),
                esi: esi(1),
                ethernet_tag: EthernetTagId(0),
                vtep_ip: ip("10.0.0.2"),
            },
        ]);
        assert_eq!(
            idx.vtep_ips_for(vni(100), esi(1), EthernetTagId(0))
                .unwrap()
                .to_vec(),
            vec![ip("10.0.0.2")],
        );
    }

    #[test]
    fn build_groups_distinct_pes_under_same_key() {
        let idx = AliasIndex::build([
            AliasEadPerEvi {
                vni: vni(100),
                esi: esi(1),
                ethernet_tag: EthernetTagId(100),
                vtep_ip: ip("10.0.0.2"),
            },
            AliasEadPerEvi {
                vni: vni(100),
                esi: esi(1),
                ethernet_tag: EthernetTagId(100),
                vtep_ip: ip("10.0.0.3"),
            },
        ]);
        let ips = idx
            .vtep_ips_for(vni(100), esi(1), EthernetTagId(100))
            .unwrap()
            .to_vec();
        assert_eq!(ips.len(), 2);
        assert!(ips.contains(&ip("10.0.0.2")));
        assert!(ips.contains(&ip("10.0.0.3")));
    }

    #[test]
    fn build_keeps_eth_tags_separate() {
        let idx = AliasIndex::build([
            AliasEadPerEvi {
                vni: vni(100),
                esi: esi(1),
                ethernet_tag: EthernetTagId(100),
                vtep_ip: ip("10.0.0.2"),
            },
            AliasEadPerEvi {
                vni: vni(100),
                esi: esi(1),
                ethernet_tag: EthernetTagId(200),
                vtep_ip: ip("10.0.0.3"),
            },
        ]);
        assert_eq!(
            idx.vtep_ips_for(vni(100), esi(1), EthernetTagId(100))
                .unwrap()
                .to_vec(),
            vec![ip("10.0.0.2")],
        );
        assert_eq!(
            idx.vtep_ips_for(vni(100), esi(1), EthernetTagId(200))
                .unwrap()
                .to_vec(),
            vec![ip("10.0.0.3")],
        );
    }

    #[test]
    fn resolved_next_hops_zero_esi_returns_primary_only() {
        let idx = AliasIndex::build([AliasEadPerEvi {
            vni: vni(100),
            esi: esi(1),
            ethernet_tag: EthernetTagId(0),
            vtep_ip: ip("10.0.0.5"),
        }]);
        let nhs = alias_resolved_next_hops(
            vni(100),
            ip("10.0.0.1"),
            EthernetSegmentIdentifier::ZERO,
            EthernetTagId(0),
            &idx,
        );
        assert_eq!(nhs, vec![ip("10.0.0.1")]);
    }

    #[test]
    fn thousand_aliases_do_not_rescan_earlier_hops() {
        use crate::comparison_count::Counted;
        let work = std::cell::Cell::new(0);
        let aliases = (0..1000).map(|n| Counted(n, &work)).collect::<Vec<_>>();
        let result = with_primary(aliases[481], &aliases);
        assert_eq!(result.len(), 1000);
        assert_eq!(result[0].0, 481);
        assert!(result[1..].iter().all(|hop| hop.0 != 481));
        assert!(work.get() <= 1000, "{} alias comparisons", work.get());
    }

    #[test]
    fn resolved_next_hops_appends_unique_alias_ips() {
        let idx = AliasIndex::build([
            AliasEadPerEvi {
                vni: vni(100),
                esi: esi(1),
                ethernet_tag: EthernetTagId(0),
                vtep_ip: ip("10.0.0.2"),
            },
            AliasEadPerEvi {
                vni: vni(100),
                esi: esi(1),
                ethernet_tag: EthernetTagId(0),
                vtep_ip: ip("10.0.0.3"),
            },
        ]);
        let nhs =
            alias_resolved_next_hops(vni(100), ip("10.0.0.2"), esi(1), EthernetTagId(0), &idx);
        // Primary first, then aliases minus the primary.
        assert_eq!(nhs[0], ip("10.0.0.2"));
        assert_eq!(nhs.len(), 2);
        assert!(nhs.contains(&ip("10.0.0.3")));
    }

    #[test]
    fn resolved_next_hops_dedupes_primary_against_alias() {
        // Primary is also in the alias list; result must dedupe.
        let idx = AliasIndex::build([AliasEadPerEvi {
            vni: vni(100),
            esi: esi(1),
            ethernet_tag: EthernetTagId(0),
            vtep_ip: ip("10.0.0.2"),
        }]);
        let nhs =
            alias_resolved_next_hops(vni(100), ip("10.0.0.2"), esi(1), EthernetTagId(0), &idx);
        assert_eq!(nhs, vec![ip("10.0.0.2")]);
    }

    #[test]
    fn resolved_next_hops_no_aliases_returns_primary_only() {
        let idx = AliasIndex::new();
        let nhs =
            alias_resolved_next_hops(vni(100), ip("10.0.0.2"), esi(1), EthernetTagId(0), &idx);
        assert_eq!(nhs, vec![ip("10.0.0.2")]);
    }

    fn entry_with_aliases(primary: &str, aliases: &[&str]) -> RemoteMacEntry {
        RemoteMacEntry {
            remote_vtep_ip: ip(primary),
            mobility_sequence: None,
            alias_vtep_ips: aliases.iter().map(|s| ip(s)).collect(),
            alias_group_key: None,
            single_active_backup_vtep_ip: None,
            source: crate::mac::RemoteMacSource::EvpnRibBestPath,
        }
    }

    #[test]
    fn group_members_returns_primary_only_when_no_aliases() {
        let entry = entry_with_aliases("10.0.0.2", &[]);
        assert_eq!(group_members(&entry), vec![ip("10.0.0.2")]);
    }

    #[test]
    fn group_members_combines_primary_and_aliases_sorted() {
        // Insert in non-sorted order; output must be IpAddr-sorted.
        let entry = entry_with_aliases("10.0.0.5", &["10.0.0.3", "10.0.0.7"]);
        assert_eq!(
            group_members(&entry),
            vec![ip("10.0.0.3"), ip("10.0.0.5"), ip("10.0.0.7")],
        );
    }

    #[test]
    fn group_members_dedupes_primary_in_alias_list() {
        // Defensive: if the primary leaks into alias_vtep_ips (shouldn't
        // happen via projection, but could via operator-static or
        // hand-rolled construction), group_members must still emit a
        // single canonical membership set.
        let entry = entry_with_aliases("10.0.0.2", &["10.0.0.2", "10.0.0.3"]);
        assert_eq!(group_members(&entry), vec![ip("10.0.0.2"), ip("10.0.0.3")],);
    }

    // --- ADR-0083 slice 1: single-active eligible set + backup PE ---

    fn es_row(seed: u8, vtep: &str, single_active: bool) -> EadPerEsMode {
        EadPerEsMode {
            esi: esi(seed),
            vtep_ip: ip(vtep),
            single_active,
        }
    }

    fn evi_row(seed: u8, tag: u32, vtep: &str) -> AliasEadPerEvi {
        AliasEadPerEvi {
            vni: vni(100),
            esi: esi(seed),
            ethernet_tag: EthernetTagId(tag),
            vtep_ip: ip(vtep),
        }
    }

    #[test]
    fn eligible_set_empty_index_resolves_nothing() {
        let idx = SingleActiveEligibleIndex::new();
        assert!(idx.is_empty());
        assert!(
            idx.eligible_pes(vni(100), esi(1), EthernetTagId(0))
                .is_none()
        );
        assert!(
            idx.backup_pe(vni(100), esi(1), EthernetTagId(0), ip("10.0.0.2"))
                .is_none()
        );
        assert!(
            idx.backup_view(vni(100), esi(1), EthernetTagId(0), ip("10.0.0.2"))
                .is_none()
        );
    }

    #[test]
    fn eligible_set_requires_both_ead_route_types() {
        // PE .2: EAD-per-ES only. PE .3: EAD-per-EVI only. PE .4: both.
        // Only .4 is eligible (ADR-0083 decision 2).
        let idx = SingleActiveEligibleIndex::build(
            [es_row(1, "10.0.0.2", true), es_row(1, "10.0.0.4", true)],
            [evi_row(1, 100, "10.0.0.3"), evi_row(1, 100, "10.0.0.4")],
        );
        assert_eq!(
            idx.eligible_pes(vni(100), esi(1), EthernetTagId(100))
                .unwrap(),
            &[ip("10.0.0.4")],
        );
    }

    #[test]
    fn eligible_set_ead_per_es_alone_yields_no_key() {
        let idx = SingleActiveEligibleIndex::build([es_row(1, "10.0.0.2", true)], []);
        assert!(idx.is_empty());
        assert!(
            idx.eligible_pes(vni(100), esi(1), EthernetTagId(0))
                .is_none()
        );
    }

    #[test]
    fn eligible_set_ead_per_evi_alone_yields_no_key() {
        let idx = SingleActiveEligibleIndex::build([], [evi_row(1, 0, "10.0.0.2")]);
        assert!(idx.is_empty());
        assert!(
            idx.eligible_pes(vni(100), esi(1), EthernetTagId(0))
                .is_none()
        );
    }

    #[test]
    fn all_active_ead_per_es_never_contributes() {
        // PE .2's EAD-per-ES is all-active: it belongs to the
        // AliasIndex ECMP path, never to a single-active eligible
        // set, even though it advertises a matching EAD-per-EVI.
        let idx = SingleActiveEligibleIndex::build(
            [es_row(1, "10.0.0.2", false), es_row(1, "10.0.0.3", true)],
            [evi_row(1, 0, "10.0.0.2"), evi_row(1, 0, "10.0.0.3")],
        );
        assert_eq!(
            idx.eligible_pes(vni(100), esi(1), EthernetTagId(0))
                .unwrap(),
            &[ip("10.0.0.3")],
        );
    }

    #[test]
    fn or_fold_duplicate_ead_per_es_single_active_wins_both_orders() {
        // Duplicate (e.g. RD-changing transient) EAD-per-ES rows for
        // the same (VTEP, ESI) with conflicting flags must OR-fold to
        // single-active regardless of arrival order — the same rule
        // as the daemon's fold_ead_per_es_modes.
        for rows in [
            [es_row(1, "10.0.0.2", false), es_row(1, "10.0.0.2", true)],
            [es_row(1, "10.0.0.2", true), es_row(1, "10.0.0.2", false)],
        ] {
            let idx = SingleActiveEligibleIndex::build(rows, [evi_row(1, 0, "10.0.0.2")]);
            assert_eq!(
                idx.eligible_pes(vni(100), esi(1), EthernetTagId(0))
                    .unwrap(),
                &[ip("10.0.0.2")],
                "single-active must win the (VTEP, ESI) fold",
            );
        }
    }

    #[test]
    fn build_filters_zero_esi_rows() {
        let idx = SingleActiveEligibleIndex::build(
            [EadPerEsMode {
                esi: EthernetSegmentIdentifier::ZERO,
                vtep_ip: ip("10.0.0.2"),
                single_active: true,
            }],
            [AliasEadPerEvi {
                vni: vni(100),
                esi: EthernetSegmentIdentifier::ZERO,
                ethernet_tag: EthernetTagId(0),
                vtep_ip: ip("10.0.0.2"),
            }],
        );
        assert!(idx.is_empty());
    }

    fn three_pe_index() -> SingleActiveEligibleIndex {
        SingleActiveEligibleIndex::build(
            [
                es_row(1, "10.0.0.2", true),
                es_row(1, "10.0.0.3", true),
                es_row(1, "10.0.0.4", true),
            ],
            [
                evi_row(1, 0, "10.0.0.2"),
                evi_row(1, 0, "10.0.0.3"),
                evi_row(1, 0, "10.0.0.4"),
            ],
        )
    }

    #[test]
    fn backup_pe_is_lowest_excluding_primary_when_primary_is_lowest() {
        let idx = three_pe_index();
        assert_eq!(
            idx.backup_pe(vni(100), esi(1), EthernetTagId(0), ip("10.0.0.2")),
            Some(ip("10.0.0.3")),
        );
    }

    #[test]
    fn backup_pe_is_lowest_excluding_primary_when_primary_is_not_lowest() {
        let idx = three_pe_index();
        assert_eq!(
            idx.backup_pe(vni(100), esi(1), EthernetTagId(0), ip("10.0.0.3")),
            Some(ip("10.0.0.2")),
        );
        assert_eq!(
            idx.backup_pe(vni(100), esi(1), EthernetTagId(0), ip("10.0.0.4")),
            Some(ip("10.0.0.2")),
        );
    }

    #[test]
    fn backup_pe_primary_absent_from_eligible_set_yields_lowest_survivor() {
        // ADR-0083 decision 5 post-failover window: the dead
        // primary's MAC routes can outlive its EAD-per-ES; the
        // derivation must still yield the lowest surviving PE.
        let idx = SingleActiveEligibleIndex::build(
            [es_row(1, "10.0.0.3", true), es_row(1, "10.0.0.4", true)],
            [evi_row(1, 0, "10.0.0.3"), evi_row(1, 0, "10.0.0.4")],
        );
        assert_eq!(
            idx.backup_pe(vni(100), esi(1), EthernetTagId(0), ip("10.0.0.2")),
            Some(ip("10.0.0.3")),
        );
    }

    #[test]
    fn sole_eligible_pe_yields_no_backup() {
        let idx = SingleActiveEligibleIndex::build(
            [es_row(1, "10.0.0.2", true)],
            [evi_row(1, 0, "10.0.0.2")],
        );
        assert!(
            idx.backup_pe(vni(100), esi(1), EthernetTagId(0), ip("10.0.0.2"))
                .is_none()
        );
        let view = idx
            .backup_view(vni(100), esi(1), EthernetTagId(0), ip("10.0.0.2"))
            .unwrap();
        assert_eq!(view.eligible_pes, vec![ip("10.0.0.2")]);
        assert_eq!(view.backup_pe, None);
    }

    #[test]
    fn backup_view_carries_eligible_set_and_backup() {
        let idx = three_pe_index();
        let view = idx
            .backup_view(vni(100), esi(1), EthernetTagId(0), ip("10.0.0.3"))
            .unwrap();
        assert_eq!(
            view.eligible_pes,
            vec![ip("10.0.0.2"), ip("10.0.0.3"), ip("10.0.0.4")],
        );
        assert_eq!(view.backup_pe, Some(ip("10.0.0.2")));
    }

    #[test]
    fn ethernet_tags_derive_independently() {
        // Same ESI, two tags, different EAD-per-EVI advertisement
        // sets: derivations must not bleed across tags.
        let idx = SingleActiveEligibleIndex::build(
            [es_row(1, "10.0.0.2", true), es_row(1, "10.0.0.3", true)],
            [
                evi_row(1, 100, "10.0.0.2"),
                evi_row(1, 100, "10.0.0.3"),
                evi_row(1, 200, "10.0.0.2"),
            ],
        );
        assert_eq!(
            idx.eligible_pes(vni(100), esi(1), EthernetTagId(100))
                .unwrap(),
            &[ip("10.0.0.2"), ip("10.0.0.3")],
        );
        assert_eq!(
            idx.eligible_pes(vni(100), esi(1), EthernetTagId(200))
                .unwrap(),
            &[ip("10.0.0.2")],
        );
        assert_eq!(
            idx.backup_pe(vni(100), esi(1), EthernetTagId(100), ip("10.0.0.2")),
            Some(ip("10.0.0.3")),
        );
        assert!(
            idx.backup_pe(vni(100), esi(1), EthernetTagId(200), ip("10.0.0.2"))
                .is_none()
        );
    }

    #[test]
    fn withdrawing_either_route_type_removes_pe_from_eligible_set() {
        // Pure-function convergence: rebuilding without PE .3's
        // EAD-per-ES (or its EAD-per-EVI) must drop it from the
        // eligible set — no incremental state to invalidate.
        let full = SingleActiveEligibleIndex::build(
            [es_row(1, "10.0.0.2", true), es_row(1, "10.0.0.3", true)],
            [evi_row(1, 0, "10.0.0.2"), evi_row(1, 0, "10.0.0.3")],
        );
        assert_eq!(
            full.eligible_pes(vni(100), esi(1), EthernetTagId(0))
                .unwrap(),
            &[ip("10.0.0.2"), ip("10.0.0.3")],
        );

        let without_es = SingleActiveEligibleIndex::build(
            [es_row(1, "10.0.0.2", true)],
            [evi_row(1, 0, "10.0.0.2"), evi_row(1, 0, "10.0.0.3")],
        );
        assert_eq!(
            without_es
                .eligible_pes(vni(100), esi(1), EthernetTagId(0))
                .unwrap(),
            &[ip("10.0.0.2")],
        );

        let without_evi = SingleActiveEligibleIndex::build(
            [es_row(1, "10.0.0.2", true), es_row(1, "10.0.0.3", true)],
            [evi_row(1, 0, "10.0.0.2")],
        );
        assert_eq!(
            without_evi
                .eligible_pes(vni(100), esi(1), EthernetTagId(0))
                .unwrap(),
            &[ip("10.0.0.2")],
        );
    }

    #[test]
    fn build_is_insertion_order_independent() {
        // ADR-0083 decision 5: desired state is a pure function of
        // the RIB. Every permutation of the same advertisement sets
        // must derive an identical index.
        let es_rows = [
            es_row(1, "10.0.0.4", true),
            es_row(1, "10.0.0.2", true),
            es_row(2, "10.0.0.3", true),
            es_row(1, "10.0.0.2", false),
        ];
        let evi_rows = [
            evi_row(1, 100, "10.0.0.2"),
            evi_row(2, 100, "10.0.0.3"),
            evi_row(1, 100, "10.0.0.4"),
            evi_row(1, 200, "10.0.0.4"),
        ];
        let reference = SingleActiveEligibleIndex::build(es_rows, evi_rows);
        let mut es_rev = es_rows;
        es_rev.reverse();
        let mut evi_rev = evi_rows;
        evi_rev.reverse();
        assert_eq!(
            SingleActiveEligibleIndex::build(es_rev, evi_rows),
            reference,
        );
        assert_eq!(
            SingleActiveEligibleIndex::build(es_rows, evi_rev),
            reference,
        );
        assert_eq!(SingleActiveEligibleIndex::build(es_rev, evi_rev), reference,);
    }

    #[test]
    fn pair_is_single_active_reflects_or_fold() {
        let idx = SingleActiveEligibleIndex::build(
            [
                es_row(1, "10.0.0.2", true),
                es_row(1, "10.0.0.3", false),
                // Duplicate rows OR-fold: any single-active row wins.
                es_row(2, "10.0.0.4", false),
                es_row(2, "10.0.0.4", true),
            ],
            // No EAD-per-EVI rows at all — pair modes are derived
            // from EAD-per-ES alone, independent of eligibility.
            [],
        );
        assert!(idx.pair_is_single_active(ip("10.0.0.2"), esi(1)));
        assert!(idx.pair_is_single_active(ip("10.0.0.4"), esi(2)));
        // All-active pair → false.
        assert!(!idx.pair_is_single_active(ip("10.0.0.3"), esi(1)));
        // Unknown pair (no EAD-per-ES observed) → false.
        assert!(!idx.pair_is_single_active(ip("10.0.0.9"), esi(1)));
        assert!(!idx.pair_is_single_active(ip("10.0.0.2"), esi(2)));
    }

    #[test]
    fn pair_has_ead_per_es_covers_both_modes() {
        // ADR-0083 slice 3: the swap arm fires only when the MAC's
        // origin pair has NO EAD-per-ES at all. Both single-active
        // and all-active rows count as "has" — an all-active origin
        // on a mixed-mode segment must not be treated as withdrawn.
        let idx = SingleActiveEligibleIndex::build(
            [es_row(1, "10.0.0.2", true), es_row(1, "10.0.0.3", false)],
            [],
        );
        assert!(idx.pair_has_ead_per_es(ip("10.0.0.2"), esi(1)));
        assert!(
            idx.pair_has_ead_per_es(ip("10.0.0.3"), esi(1)),
            "all-active rows count: the pair claims segment reachability"
        );
        // No EAD-per-ES observed → false (the mass-withdraw window).
        assert!(!idx.pair_has_ead_per_es(ip("10.0.0.9"), esi(1)));
        assert!(!idx.pair_has_ead_per_es(ip("10.0.0.2"), esi(2)));
        // Empty index → false everywhere.
        assert!(!SingleActiveEligibleIndex::new().pair_has_ead_per_es(ip("10.0.0.2"), esi(1)));
    }

    #[test]
    fn backup_pe_with_withdrawn_primary_yields_lowest_survivor() {
        // The decision-5 post-failover window: the dead primary has
        // no EAD pair, so it is absent from the eligible set; the
        // derivation yields the lowest survivor, and the survivor's
        // own backup is the next-lowest (the slice-3 re-pin source).
        let idx = SingleActiveEligibleIndex::build(
            [es_row(1, "10.0.0.3", true), es_row(1, "10.0.0.4", true)],
            [evi_row(1, 0, "10.0.0.3"), evi_row(1, 0, "10.0.0.4")],
        );
        let dead_primary = ip("10.0.0.2");
        let member = idx
            .backup_pe(vni(100), esi(1), EthernetTagId(0), dead_primary)
            .expect("survivors exist");
        assert_eq!(member, ip("10.0.0.3"));
        // New standby for the swapped group: lowest excluding the
        // new member (the dead primary is not eligible anyway).
        assert_eq!(
            idx.backup_pe(vni(100), esi(1), EthernetTagId(0), member),
            Some(ip("10.0.0.4")),
        );
    }

    #[test]
    fn mixed_address_families_ipv4_sorts_before_ipv6() {
        // ADR-0083 decision 2: the IpAddr total order puts IPv4
        // before IPv6 — a tie-break, not a preference signal.
        let idx = SingleActiveEligibleIndex::build(
            [
                es_row(1, "10.0.0.9", true),
                es_row(1, "2001:db8::1", true),
                es_row(1, "2001:db8::2", true),
            ],
            [
                evi_row(1, 0, "10.0.0.9"),
                evi_row(1, 0, "2001:db8::1"),
                evi_row(1, 0, "2001:db8::2"),
            ],
        );
        assert_eq!(
            idx.eligible_pes(vni(100), esi(1), EthernetTagId(0))
                .unwrap(),
            &[ip("10.0.0.9"), ip("2001:db8::1"), ip("2001:db8::2")],
        );
        // IPv4 primary: backup is the lowest IPv6.
        assert_eq!(
            idx.backup_pe(vni(100), esi(1), EthernetTagId(0), ip("10.0.0.9")),
            Some(ip("2001:db8::1")),
        );
        // IPv6 primary: the IPv4 PE is the lowest non-primary.
        assert_eq!(
            idx.backup_pe(vni(100), esi(1), EthernetTagId(0), ip("2001:db8::1")),
            Some(ip("10.0.0.9")),
        );
    }
}
