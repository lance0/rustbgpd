//! RFC 7947 §2.3.2 / RFC 8195 route-server control communities.
//!
//! A route-server client steers per-target-peer distribution by tagging
//! its announcements with control communities keyed on the TARGET
//! peer's ASN (the route server cannot know a member's selective
//! peering policy any other way — RFC 7947 is explicit that only the
//! RS performs outbound filtering for its clients). Enforcement is a
//! per-target export-staging decision, gated by the per-peer
//! `rs_control_communities` knob (default on for route-server-client
//! sessions) which arrives as the session's RS-side local ASN via
//! [`crate::update::RibUpdate::SetPeerRsControl`].
//!
//! The recognized matrix, with `RS` the route server's ASN and `PEER`
//! the target peer's ASN (a standard form exists when every ASN in it
//! fits 16 bits; the large forms are the RFC 8195 idiom and work for 4-byte
//! ASNs — extended-community control forms are deliberately not
//! implemented; draft-ietf-grow-ixp-ext-comms, an expired WG draft, is
//! retained as rationale, not as a normative requirement):
//!
//! | Action                     | Standard    | Large           |
//! |----------------------------|-------------|-----------------|
//! | Do not announce to `PEER`  | `0:PEER`    | `RS:0:PEER`     |
//! | Announce to `PEER` (override of announce-to-none) | `RS:PEER` | `RS:1:PEER` |
//! | Do not announce to any peer| `0:RS`      | `RS:0:0`        |
//! | Prepend client ASN 1x toward `PEER` | —  | `RS:101:PEER`   |
//! | Prepend client ASN 2x toward `PEER` | —  | `RS:102:PEER`   |
//! | Prepend client ASN 3x toward `PEER` | —  | `RS:103:PEER`   |
//! | Prepend toward every peer  | —           | `RS:10x:0`      |
//!
//! Evaluation order (the deny-specific ladder every major IXP
//! documents): a target-specific "do not announce" always suppresses;
//! otherwise "announce to none" suppresses unless a target-specific
//! "announce to" overrides it; otherwise the route is announced.
//! Prepending applies only to announced routes and prepends the
//! path's leftmost ASN before export policy (the announcing client; the RS
//! never inserts its own ASN). The largest target-specific count wins;
//! only when none exists may a global target-zero count apply.
//!
//! Control communities are acted on by the RS and scrubbed from the
//! outbound announcement toward enabled targets: standard communities
//! whose administrator field is `0` or `RS` (the RFC 1997 well-known
//! `0xFFFF____` space is excluded), and large communities with global
//! administrator `RS` and a control function (`0`, `1`, `101`–`103`).
//! Informational large communities under the RS ASN with other
//! function values pass through untouched. Sessions with the knob off
//! keep full transparency: nothing is interpreted or scrubbed.

use crate::attr_set::AttrSet;

use rustbgpd_policy::RouteModifications;
use rustbgpd_wire::{AsPath, AsPathSegment, LargeCommunity};

/// Large-community function values for the prepend actions, paired
/// with their prepend counts.
const PREPEND_FUNCTIONS: [(u32, u8); 3] = [(101, 1), (102, 2), (103, 3)];

/// Count `entries` community-list entries visited by one verdict scan, so
/// work-count tests can see a per-target rescan.
#[cfg(test)]
fn scanned(entries: usize) {
    crate::manager::slice_timing::record_work("rs_control_scan", entries);
}

#[cfg(not(test))]
fn scanned(_entries: usize) {}

/// Standard community `admin:value`, only representable when both
/// halves fit 16 bits.
fn std_community(admin: u32, value: u32) -> Option<u32> {
    (admin <= 0xFFFF && value <= 0xFFFF).then_some((admin << 16) | value)
}

/// RFC 7947 §2.3.2 per-target announce decision on the SOURCE route
/// (pre-policy, like the RFC 1997 gates): `true` when the control
/// communities forbid announcing this route to `peer_asn`.
pub(super) fn rs_control_export_suppressed(
    communities: &[u32],
    large_communities: &[LargeCommunity],
    rs_asn: u32,
    peer_asn: u32,
) -> bool {
    scanned(communities.len() + large_communities.len());
    let has_std =
        |admin, value| std_community(admin, value).is_some_and(|c| communities.contains(&c));
    let has_large = |data1: u32, data2: u32| {
        large_communities.iter().any(|lc| {
            lc.global_admin == rs_asn && lc.local_data1 == data1 && lc.local_data2 == data2
        })
    };
    // Target-specific deny always wins.
    if has_std(0, peer_asn) || has_large(0, peer_asn) {
        return true;
    }
    // Announce-to-none, overridable by a target-specific announce.
    if has_std(0, rs_asn) || has_large(0, 0) {
        return !(has_std(rs_asn, peer_asn) || has_large(1, peer_asn));
    }
    false
}

/// Prepend count toward `peer_asn`: the largest matching
/// `RS:101|102|103:PEER` (target-specific), otherwise the largest
/// `RS:10x:0` (every target) large community, `0` when none match.
pub(in crate::manager) fn rs_control_prepend_count(
    large_communities: &[LargeCommunity],
    rs_asn: u32,
    peer_asn: u32,
) -> u8 {
    scanned(large_communities.len());
    let mut target_count = 0u8;
    let mut global_count = 0u8;
    for lc in large_communities {
        if lc.global_admin != rs_asn || (lc.local_data2 != peer_asn && lc.local_data2 != 0) {
            continue;
        }
        if let Some(&(_, n)) = PREPEND_FUNCTIONS
            .iter()
            .find(|&&(f, _)| f == lc.local_data1)
        {
            if lc.local_data2 == peer_asn {
                target_count = target_count.max(n);
            } else if lc.local_data2 == 0 {
                global_count = global_count.max(n);
            }
        }
    }
    if target_count > 0 {
        target_count
    } else {
        global_count
    }
}

/// The part of a SOURCE route's communities that can decide a suppress or
/// prepend verdict for one of `rs_asns`: standard communities administered
/// by `0` or by one of them, and large communities with one of them as
/// global administrator and a control function. Sorted and deduplicated, so
/// two routes with equal projections get equal verdicts toward every target.
pub(in crate::manager) fn rs_control_projection(
    communities: &[u32],
    large_communities: &[LargeCommunity],
    rs_asns: &[u32],
) -> (
    smallvec::SmallVec<[u32; 4]>,
    smallvec::SmallVec<[LargeCommunity; 4]>,
) {
    let mut standard: smallvec::SmallVec<[u32; 4]> = communities
        .iter()
        .copied()
        .filter(|&community| {
            let admin = community >> 16;
            admin == 0 || rs_asns.contains(&admin)
        })
        .collect();
    standard.sort_unstable();
    standard.dedup();
    let mut large: smallvec::SmallVec<[LargeCommunity; 4]> = large_communities
        .iter()
        .copied()
        .filter(|lc| {
            rs_asns.contains(&lc.global_admin) && is_large_control_function(lc.local_data1)
        })
        .collect();
    large.sort_unstable_by_key(|lc| (lc.global_admin, lc.local_data1, lc.local_data2));
    large.dedup();
    (standard, large)
}

/// The verdict toward every target peer a set does not name:
/// `(suppressed, prepend count)`, the reference for
/// [`RsControlVerdicts::generic`]. A target-specific form can only change
/// the verdict for the ASN it names.
#[cfg(test)]
pub(in crate::manager) fn rs_control_generic_verdict(
    communities: &[u32],
    large_communities: &[LargeCommunity],
    rs_asn: u32,
) -> (bool, u8) {
    scanned(communities.len() + large_communities.len());
    let suppressed = std_community(0, rs_asn).is_some_and(|c| communities.contains(&c))
        || large_communities
            .iter()
            .any(|lc| lc.global_admin == rs_asn && lc.local_data1 == 0 && lc.local_data2 == 0);
    let prepend = large_communities
        .iter()
        .filter(|lc| lc.global_admin == rs_asn && lc.local_data2 == 0)
        .filter_map(|lc| {
            PREPEND_FUNCTIONS
                .iter()
                .find(|&&(function, _)| function == lc.local_data1)
                .map(|&(_, count)| count)
        })
        .max()
        .unwrap_or(0);
    (suppressed, prepend)
}

/// The control facts one community set states about one named target.
#[derive(Clone, Copy, Default)]
struct TargetFacts {
    /// `0:PEER` or `RS:0:PEER`.
    deny: bool,
    /// `RS:PEER` or `RS:1:PEER`.
    allow: bool,
    /// The largest `RS:10x:PEER` count.
    prepend: u8,
}

/// Every verdict one community set decides toward `rs_asn`'s targets, from
/// one pass over the set: the verdict toward every target it does not name,
/// and each named target's facts. Each verdict then costs one lookup, so a
/// set naming C targets costs O(C), not a rescan per target. Exactly
/// `rs_control_verdict` for every target.
pub(in crate::manager) struct RsControlVerdicts {
    /// Announce-to-none: `0:RS` or `RS:0:0`.
    none: bool,
    /// The largest `RS:10x:0` count.
    global_prepend: u8,
    named: crate::fast_hash::FastMap<u32, TargetFacts>,
}

impl RsControlVerdicts {
    pub(in crate::manager) fn new(
        communities: &[u32],
        large_communities: &[LargeCommunity],
        rs_asn: u32,
    ) -> Self {
        scanned(communities.len() + large_communities.len());
        let mut verdicts = Self {
            none: false,
            global_prepend: 0,
            named: crate::fast_hash::FastMap::default(),
        };
        for &community in communities {
            let (admin, value) = (community >> 16, community & 0xFFFF);
            if admin == 0 {
                verdicts.named.entry(value).or_default().deny = true;
                verdicts.none |= value == rs_asn;
            }
            if admin == rs_asn {
                verdicts.named.entry(value).or_default().allow = true;
            }
        }
        for lc in large_communities {
            if lc.global_admin != rs_asn {
                continue;
            }
            let target = lc.local_data2;
            match lc.local_data1 {
                0 => {
                    verdicts.named.entry(target).or_default().deny = true;
                    verdicts.none |= target == 0;
                }
                1 => verdicts.named.entry(target).or_default().allow = true,
                function => {
                    if let Some(&(_, count)) =
                        PREPEND_FUNCTIONS.iter().find(|&&(f, _)| f == function)
                    {
                        let facts = verdicts.named.entry(target).or_default();
                        facts.prepend = facts.prepend.max(count);
                        if target == 0 {
                            verdicts.global_prepend = verdicts.global_prepend.max(count);
                        }
                    }
                }
            }
        }
        verdicts
    }

    /// The verdict toward every target the set does not name.
    pub(in crate::manager) fn generic(&self) -> (bool, u8) {
        (self.none, self.global_prepend)
    }

    /// Each named target with its exact verdict, a superset of the targets
    /// whose verdict differs from [`Self::generic`].
    pub(in crate::manager) fn named(&self) -> impl Iterator<Item = (u32, (bool, u8))> + '_ {
        self.named
            .iter()
            .map(|(&target, &facts)| (target, self.decide(facts)))
    }

    /// The exact verdict toward `peer_asn`.
    #[cfg(test)]
    pub(in crate::manager) fn verdict(&self, peer_asn: u32) -> (bool, u8) {
        self.decide(self.named.get(&peer_asn).copied().unwrap_or_default())
    }

    fn decide(&self, facts: TargetFacts) -> (bool, u8) {
        let prepend = if facts.prepend > 0 {
            facts.prepend
        } else {
            self.global_prepend
        };
        (facts.deny || (self.none && !facts.allow), prepend)
    }
}

/// The exact verdict toward `(rs_asn, peer_asn)`: `(suppressed, prepend)`,
/// the reference [`RsControlVerdicts`] is tested against.
#[cfg(test)]
pub(in crate::manager) fn rs_control_verdict(
    communities: &[u32],
    large_communities: &[LargeCommunity],
    rs_asn: u32,
    peer_asn: u32,
) -> (bool, u8) {
    (
        rs_control_export_suppressed(communities, large_communities, rs_asn, peer_asn),
        rs_control_prepend_count(large_communities, rs_asn, peer_asn),
    )
}

/// A standard community in the control space: administered by `0` or
/// `RS`, excluding the RFC 1997 well-known `0xFFFF____` space.
fn is_std_control(community: u32, rs_asn: u32) -> bool {
    let admin = community >> 16;
    admin != 0xFFFF && (admin == 0 || admin == rs_asn)
}

/// A large community in the control space: global administrator `RS`
/// with a control function (`0`, `1`, `101`–`103`).
fn is_large_control(lc: &LargeCommunity, rs_asn: u32) -> bool {
    lc.global_admin == rs_asn && is_large_control_function(lc.local_data1)
}

fn is_large_control_function(local_data1: u32) -> bool {
    local_data1 <= 1 || PREPEND_FUNCTIONS.iter().any(|&(f, _)| f == local_data1)
}

/// Every RS ASN for which [`rs_control_route_tagged`] holds on at least one
/// recorded route, collected in one pass so a cohort of route-server members
/// with distinct RS ASNs needs one table walk, not one per ASN. A standard
/// community administered by `0` tags every RS ASN; any other control-space
/// standard administrator, and the global administrator of a large community
/// with a control function, tags only that ASN.
#[derive(Default)]
pub(in crate::manager) struct ControlTagInventory {
    every_asn: bool,
    asns: std::collections::HashSet<u32>,
}

impl ControlTagInventory {
    pub(in crate::manager) fn record(
        &mut self,
        communities: &[u32],
        large_communities: &[LargeCommunity],
    ) {
        for &community in communities {
            match community >> 16 {
                0 => self.every_asn = true,
                0xFFFF => {}
                admin => {
                    self.asns.insert(admin);
                }
            }
        }
        for lc in large_communities {
            if is_large_control_function(lc.local_data1) {
                self.asns.insert(lc.global_admin);
            }
        }
    }

    /// Whether any recorded route is tagged for `rs_asn`.
    pub(in crate::manager) fn tagged(&self, rs_asn: u32) -> bool {
        self.every_asn || self.asns.contains(&rs_asn)
    }
}

/// Route-granular classification for the emit-time filter (LAN-474):
/// does this route carry ANY control-form community for `rs_asn`? The
/// domain is exactly the scrub domain — every suppression, override,
/// and prepend form is also a scrub form — so untagged routes (the
/// overwhelming majority) provably need no per-target divergence and
/// keep riding the shared update-group emission.
pub(in crate::manager) fn rs_control_route_tagged(
    communities: &[u32],
    large_communities: &[LargeCommunity],
    rs_asn: u32,
) -> bool {
    communities.iter().any(|&c| is_std_control(c, rs_asn))
        || large_communities
            .iter()
            .any(|lc| is_large_control(lc, rs_asn))
}

/// Per-target suppression at the group emit seams: `rs` is
/// `(rs_asn, target_peer_asn)` for an enabled session, `None` when the
/// knob is off (never suppressed). The community slices MUST be the
/// SOURCE route's — the staged group-table route is post-policy, and
/// deciding on it would leak a source-prohibited route when policy
/// strips the tag (or spuriously steer on a policy-added one).
pub(in crate::manager) fn rs_control_suppressed(
    communities: &[u32],
    large_communities: &[LargeCommunity],
    rs: Option<(u32, u32)>,
) -> bool {
    rs.is_some_and(|(rs_asn, peer_asn)| {
        rs_control_export_suppressed(communities, large_communities, rs_asn, peer_asn)
    })
}

/// Per-target egress rewrite at the group emit seams, for a route
/// already cleared by [`rs_control_suppressed`]: prepend decided on
/// the SOURCE route's large communities (like the suppression gate),
/// scrub applied to the post-policy `route` so policy-added control
/// communities are scrubbed too — the ungrouped path's exact split.
/// No-op (and allocation-free) for untagged routes or a disabled
/// session.
pub(in crate::manager) fn rs_control_route_rewrite(
    route: &mut crate::route::Route,
    source_large_communities: &[LargeCommunity],
    rs: Option<(u32, u32)>,
) {
    if let Some((rs_asn, peer_asn)) = rs {
        let prepend = rs_control_prepend_count(source_large_communities, rs_asn, peer_asn);
        apply_rs_control_egress(route, rs_asn, prepend);
    }
}

/// The control communities present on an outbound attribute set that
/// must be scrubbed before the wire: standard communities administered
/// by `0` or `RS` (excluding the RFC 1997 well-known `0xFFFF____`
/// space), and large communities `RS:{0,1,101,102,103}:*`.
fn scrub_lists(
    communities: &[u32],
    large_communities: &[LargeCommunity],
    rs_asn: u32,
) -> (Vec<u32>, Vec<LargeCommunity>) {
    let std_remove = communities
        .iter()
        .copied()
        .filter(|&c| is_std_control(c, rs_asn))
        .collect();
    let large_remove = large_communities
        .iter()
        .filter(|lc| is_large_control(lc, rs_asn))
        .copied()
        .collect();
    (std_remove, large_remove)
}

/// Skip export prepends, which may share a sequence with the source
/// or occupy a separate segment. Never guess through an `AS_SET`.
pub(in crate::manager) fn announcing_asn(as_path: Option<&AsPath>, mut skip: usize) -> Option<u32> {
    for segment in &as_path?.segments {
        let AsPathSegment::AsSequence(seq) = segment else {
            return None;
        };
        if skip < seq.len() || skip == 0 {
            return seq.get(skip).copied();
        }
        skip -= seq.len();
    }
    None
}

/// Apply the outbound control-community actions to a staged per-peer
/// route clone: prepend the announcing client's ASN `prepend` times
/// and scrub the control communities. Reuses the policy crate's
/// `apply_modifications` (attribute-drop on emptied community lists,
/// tested prepend segment handling). `Arc::make_mut` keeps shared
/// attribute `Arc`s (shared `ExportMemo`, group-table shells)
/// copy-on-write — only TAGGED routes pay a per-target attribute
/// clone; untagged routes never reach this rewrite on the grouped
/// emit-filter path (LAN-474). Returns whether a prepend took effect.
pub(in crate::manager) fn apply_rs_control_egress(
    route: &mut crate::route::Route,
    rs_asn: u32,
    prepend: u8,
) -> bool {
    let (communities_remove, large_communities_remove) =
        scrub_lists(route.communities(), route.large_communities(), rs_asn);
    let as_path_prepend: Vec<_> = (prepend > 0)
        .then(|| announcing_asn(route.as_path(), route.attributes.export_prepend_len()))
        .flatten()
        .map(|asn| rustbgpd_policy::AsPathPrepend::asn(asn, prepend))
        .into_iter()
        .collect();
    if communities_remove.is_empty()
        && large_communities_remove.is_empty()
        && as_path_prepend.is_empty()
    {
        return false;
    }
    let prepended = !as_path_prepend.is_empty();
    let mods = RouteModifications {
        communities_remove,
        large_communities_remove,
        as_path_prepend,
        ..RouteModifications::default()
    };
    AttrSet::apply_control_modifications(&mut route.attributes, &mods);
    prepended
}

#[cfg(test)]
mod tests {
    use super::*;

    const RS: u32 = 65000;
    const PEER_A: u32 = 65001;
    const PEER_B: u32 = 65002;

    fn large(global_admin: u32, data1: u32, data2: u32) -> LargeCommunity {
        LargeCommunity {
            global_admin,
            local_data1: data1,
            local_data2: data2,
        }
    }

    fn std(admin: u32, value: u32) -> u32 {
        (admin << 16) | value
    }

    #[test]
    fn untagged_route_announced_to_everyone() {
        assert!(!rs_control_export_suppressed(&[], &[], RS, PEER_A));
        assert!(!rs_control_export_suppressed(
            &[std(64999, 7)],
            &[large(64999, 0, PEER_A)], // wrong global admin — not ours
            RS,
            PEER_A
        ));
    }

    #[test]
    fn do_not_announce_to_target_std_and_large() {
        // 0:PEER suppresses toward PEER only.
        assert!(rs_control_export_suppressed(
            &[std(0, PEER_A)],
            &[],
            RS,
            PEER_A
        ));
        assert!(!rs_control_export_suppressed(
            &[std(0, PEER_A)],
            &[],
            RS,
            PEER_B
        ));
        // RS:0:PEER — the 4-byte-safe form.
        let lc = [large(RS, 0, PEER_A)];
        assert!(rs_control_export_suppressed(&[], &lc, RS, PEER_A));
        assert!(!rs_control_export_suppressed(&[], &lc, RS, PEER_B));
    }

    #[test]
    fn announce_to_none_std_and_large() {
        assert!(rs_control_export_suppressed(&[std(0, RS)], &[], RS, PEER_A));
        assert!(rs_control_export_suppressed(&[std(0, RS)], &[], RS, PEER_B));
        let lc = [large(RS, 0, 0)];
        assert!(rs_control_export_suppressed(&[], &lc, RS, PEER_A));
        assert!(rs_control_export_suppressed(&[], &lc, RS, PEER_B));
    }

    #[test]
    fn announce_only_to_target_overrides_announce_to_none() {
        // std form: 0:RS + RS:PEER_A ⇒ only PEER_A.
        let cs = [std(0, RS), std(RS, PEER_A)];
        assert!(!rs_control_export_suppressed(&cs, &[], RS, PEER_A));
        assert!(rs_control_export_suppressed(&cs, &[], RS, PEER_B));
        // large form: RS:0:0 + RS:1:PEER_A ⇒ only PEER_A.
        let lc = [large(RS, 0, 0), large(RS, 1, PEER_A)];
        assert!(!rs_control_export_suppressed(&[], &lc, RS, PEER_A));
        assert!(rs_control_export_suppressed(&[], &lc, RS, PEER_B));
        // Mixed encodings compose: std announce-to-none + large override.
        let cs = [std(0, RS)];
        let lc = [large(RS, 1, PEER_A)];
        assert!(!rs_control_export_suppressed(&cs, &lc, RS, PEER_A));
        assert!(rs_control_export_suppressed(&cs, &lc, RS, PEER_B));
    }

    #[test]
    fn target_specific_deny_outranks_announce_override() {
        // RS:1:PEER cannot resurrect a route that also carries the
        // target-specific deny — deny-specific always wins.
        let lc = [large(RS, 0, PEER_A), large(RS, 1, PEER_A)];
        assert!(rs_control_export_suppressed(&[], &lc, RS, PEER_A));
    }

    #[test]
    fn four_byte_asns_have_no_std_form() {
        // A 4-byte RS ASN: 0:RS cannot be encoded, so a random standard
        // community must not be misread; the large forms still work.
        let big_rs = 4_200_000_000;
        assert!(!rs_control_export_suppressed(
            &[std(0, 1234)],
            &[],
            big_rs,
            PEER_A
        ));
        assert!(rs_control_export_suppressed(
            &[],
            &[large(big_rs, 0, PEER_A)],
            big_rs,
            PEER_A
        ));
    }

    #[test]
    fn max_sixteen_bit_asn_uses_the_standard_form() {
        const MAX_ASN: u32 = 0xFFFF;
        // Both halves of the 16-bit standard form include 0xFFFF.
        assert!(rs_control_export_suppressed(
            &[std(0, MAX_ASN)],
            &[],
            MAX_ASN,
            PEER_A
        ));
        assert!(rs_control_export_suppressed(
            &[std(0, MAX_ASN)],
            &[],
            RS,
            MAX_ASN
        ));
        // An announce-to override administered by the max ASN still overrides.
        let cs = [std(0, MAX_ASN), std(MAX_ASN, PEER_A)];
        assert!(!rs_control_export_suppressed(&cs, &[], MAX_ASN, PEER_A));
        assert!(rs_control_export_suppressed(&cs, &[], MAX_ASN, PEER_B));
    }

    #[test]
    fn prepend_prefers_target_specific_count_before_global_count() {
        let lc = [large(RS, 102, PEER_A)];
        assert_eq!(rs_control_prepend_count(&lc, RS, PEER_A), 2);
        assert_eq!(rs_control_prepend_count(&lc, RS, PEER_B), 0);
        // Wildcard target 0 hits every peer.
        let lc = [large(RS, 101, 0)];
        assert_eq!(rs_control_prepend_count(&lc, RS, PEER_A), 1);
        assert_eq!(rs_control_prepend_count(&lc, RS, PEER_B), 1);
        // A target-specific count wins even when the global count is larger.
        let lc = [
            large(RS, 101, PEER_A),
            large(RS, 103, 0),
            large(64999, 103, PEER_A),
        ];
        assert_eq!(rs_control_prepend_count(&lc, RS, PEER_A), 1);
        assert_eq!(rs_control_prepend_count(&lc, RS, PEER_B), 3);
        // The largest target-specific count wins before a smaller global count.
        let lc = [large(RS, 101, 0), large(RS, 103, PEER_A)];
        assert_eq!(rs_control_prepend_count(&lc, RS, PEER_A), 3);
        assert_eq!(rs_control_prepend_count(&lc, RS, PEER_B), 1);
        // Wrong global admin never counts.
        let lc = [large(64999, 103, PEER_A)];
        assert_eq!(rs_control_prepend_count(&lc, RS, PEER_A), 0);
    }

    /// The one-pass inventory answers exactly as the per-route predicate
    /// over the same routes, for every RS ASN shape: zero, 16-bit, 4-byte,
    /// the RFC 1997 well-known administrator, and absent ones.
    #[test]
    fn control_tag_inventory_matches_per_route_predicate() {
        let routes: [(Vec<u32>, Vec<LargeCommunity>); 7] = [
            (vec![], vec![]),
            (vec![std(65_000, 7)], vec![]),
            (vec![std(0, 65_010)], vec![]),
            (vec![std(0xFFFF, 1)], vec![]),
            (vec![], vec![large(4_200_000_000, 0, 1)]),
            (vec![], vec![large(65_020, 102, 5)]),
            (vec![], vec![large(65_030, 7, 1)]),
        ];
        let asns = [
            0,
            1,
            65_000,
            65_010,
            65_020,
            65_030,
            0xFFFF,
            4_200_000_000,
            4_200_000_001,
        ];
        for mask in 0..(1_u32 << routes.len()) {
            let chosen: Vec<_> = routes
                .iter()
                .enumerate()
                .filter(|(index, _)| mask & (1 << index) != 0)
                .map(|(_, route)| route)
                .collect();
            let mut inventory = ControlTagInventory::default();
            for (communities, large_communities) in &chosen {
                inventory.record(communities, large_communities);
            }
            for rs_asn in asns {
                let expected = chosen.iter().any(|(communities, large_communities)| {
                    rs_control_route_tagged(communities, large_communities, rs_asn)
                });
                assert_eq!(
                    inventory.tagged(rs_asn),
                    expected,
                    "mask {mask} rs {rs_asn}"
                );
            }
        }
    }

    #[test]
    fn tagged_predicate_matches_exactly_the_scrub_domain() {
        // Untagged: no communities, foreign admins, well-known space,
        // informational large under the RS admin.
        assert!(!rs_control_route_tagged(&[], &[], RS));
        assert!(!rs_control_route_tagged(
            &[
                std(64999, 42),
                rustbgpd_wire::COMMUNITY_NO_EXPORT,
                rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN
            ],
            &[large(RS, 1000, 7), large(64999, 0, PEER_A)],
            RS
        ));
        // Tagged: each control form flips the predicate on its own.
        assert!(rs_control_route_tagged(&[std(0, PEER_A)], &[], RS));
        assert!(rs_control_route_tagged(&[std(RS, PEER_A)], &[], RS));
        assert!(rs_control_route_tagged(&[], &[large(RS, 0, PEER_A)], RS));
        assert!(rs_control_route_tagged(&[], &[large(RS, 1, PEER_A)], RS));
        assert!(rs_control_route_tagged(&[], &[large(RS, 102, 0)], RS));
    }

    #[test]
    fn scrub_matches_control_forms_only() {
        let communities = [
            std(0, PEER_A),                             // control: scrubbed
            std(RS, PEER_B),                            // control: scrubbed
            std(64999, 42),                             // foreign: kept
            rustbgpd_wire::COMMUNITY_NO_EXPORT,         // well-known: kept
            rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN, // well-known: kept
        ];
        let large_communities = [
            large(RS, 0, PEER_A),    // control: scrubbed
            large(RS, 1, PEER_B),    // control: scrubbed
            large(RS, 102, 0),       // control: scrubbed
            large(RS, 1000, 7),      // informational under RS admin: kept
            large(64999, 0, PEER_A), // foreign admin: kept
        ];
        let (std_remove, large_remove) = scrub_lists(&communities, &large_communities, RS);
        assert_eq!(std_remove, vec![std(0, PEER_A), std(RS, PEER_B)]);
        assert_eq!(
            large_remove,
            vec![
                large(RS, 0, PEER_A),
                large(RS, 1, PEER_B),
                large(RS, 102, 0)
            ]
        );
    }

    /// Every target the named set omits gets the generic verdict, and the
    /// projection decides exactly what the full community lists decide.
    /// Exhaustive over a small domain of ASNs, functions and targets.
    #[test]
    fn generic_verdict_and_projection_match_the_exact_verdict() {
        const OTHER_RS: u32 = 65010;
        let asns = [0, 7, PEER_A, PEER_B, RS, OTHER_RS, 70_000];
        let functions = [0, 1, 2, 101, 102, 103];
        let mut standard_pool = vec![std(65_400, 1), rustbgpd_wire::COMMUNITY_NO_EXPORT];
        for admin in [0, RS, OTHER_RS] {
            for &value in &asns {
                if let Some(community) = std_community(admin, value) {
                    standard_pool.push(community);
                }
            }
        }
        let mut large_pool = vec![large(64_999, 0, PEER_A), large(RS, 1000, 7)];
        for admin in [RS, OTHER_RS] {
            for function in functions {
                for &target in &asns {
                    large_pool.push(large(admin, function, target));
                }
            }
        }
        // A fixed xorshift sequence keeps the cases reproducible.
        let mut state = 0x9E37_79B9_7F4A_7C15_u64;
        let mut next = |bound: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state % bound as u64).unwrap()
        };
        for _ in 0..20_000 {
            let communities: Vec<u32> = (0..next(4))
                .map(|_| standard_pool[next(standard_pool.len())])
                .collect();
            let large_communities: Vec<LargeCommunity> = (0..next(5))
                .map(|_| large_pool[next(large_pool.len())])
                .collect();
            let (projected, projected_large) =
                rs_control_projection(&communities, &large_communities, &[RS, OTHER_RS]);
            for rs_asn in [RS, OTHER_RS] {
                let verdicts = RsControlVerdicts::new(&communities, &large_communities, rs_asn);
                let named: Vec<u32> = verdicts.named().map(|(target, _)| target).collect();
                let generic = rs_control_generic_verdict(&communities, &large_communities, rs_asn);
                assert_eq!(generic, verdicts.generic());
                assert_eq!(
                    generic,
                    rs_control_generic_verdict(&projected, &projected_large, rs_asn)
                );
                for peer_asn in asns.iter().copied().chain([65_003, 4_200_000_000]) {
                    let exact =
                        rs_control_verdict(&communities, &large_communities, rs_asn, peer_asn);
                    assert_eq!(
                        exact,
                        rs_control_verdict(&projected, &projected_large, rs_asn, peer_asn),
                        "{communities:?} {large_communities:?} rs {rs_asn} peer {peer_asn}"
                    );
                    assert_eq!(
                        exact,
                        verdicts.verdict(peer_asn),
                        "{communities:?} {large_communities:?} rs {rs_asn} peer {peer_asn}"
                    );
                    if !named.contains(&peer_asn) {
                        assert_eq!(
                            exact, generic,
                            "{communities:?} {large_communities:?} rs {rs_asn} peer {peer_asn}"
                        );
                    }
                }
                for (target, verdict) in verdicts.named() {
                    assert_eq!(
                        verdict,
                        rs_control_verdict(&communities, &large_communities, rs_asn, target)
                    );
                }
            }
        }
    }

    /// A set naming hundreds of targets: every target's indexed verdict is
    /// the exact scan's, named or not.
    #[test]
    fn indexed_verdicts_match_the_exact_verdict_for_wide_sets() {
        let mut state = 0x2545_F491_4F6C_DD1D_u64;
        let mut next = |bound: u32| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            u32::try_from(state % u64::from(bound)).unwrap()
        };
        for _ in 0..20 {
            let mut communities = Vec::new();
            let mut large_communities = Vec::new();
            for _ in 0..500 {
                let target = 1 + next(300);
                match next(7) {
                    0 => communities.push(target),
                    1 => communities.push((RS << 16) | target),
                    2 => large_communities.push(large(RS, 0, target)),
                    3 => large_communities.push(large(RS, 1, target)),
                    function => large_communities.push(large(RS, 97 + function, target)),
                }
            }
            // Announce-to-none and a global prepend, each in half the sets.
            if next(2) == 0 {
                large_communities.push(large(RS, 0, 0));
            }
            if next(2) == 0 {
                large_communities.push(large(RS, 102, 0));
            }
            if next(2) == 0 {
                communities.push(std(0, RS));
            }
            let verdicts = RsControlVerdicts::new(&communities, &large_communities, RS);
            assert!(verdicts.named().count() >= 200);
            for peer_asn in 0..=302 {
                assert_eq!(
                    verdicts.verdict(peer_asn),
                    rs_control_verdict(&communities, &large_communities, RS, peer_asn),
                    "peer {peer_asn}"
                );
            }
        }
    }

    #[test]
    fn announcing_asn_shapes() {
        assert_eq!(announcing_asn(None, 0), None);
        let empty = AsPath { segments: vec![] };
        assert_eq!(announcing_asn(Some(&empty), 0), None);
        let seq = AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![PEER_A, 64999])],
        };
        assert_eq!(announcing_asn(Some(&seq), 0), Some(PEER_A));
        let set_led = AsPath {
            segments: vec![
                AsPathSegment::AsSet(vec![PEER_A]),
                AsPathSegment::AsSequence(vec![64999]),
            ],
        };
        assert_eq!(announcing_asn(Some(&set_led), 0), None);
        assert_eq!(announcing_asn(Some(&seq), 1), Some(64999));
        assert_eq!(announcing_asn(Some(&seq), 2), None);
        let mut split = seq;
        split
            .segments
            .insert(0, AsPathSegment::AsSequence(vec![65000; 255]));
        assert_eq!(announcing_asn(Some(&split), 255), Some(PEER_A));
        let mut set = set_led;
        set.segments
            .insert(0, AsPathSegment::AsSequence(vec![65000]));
        assert_eq!(announcing_asn(Some(&set), 1), None);
    }
}
