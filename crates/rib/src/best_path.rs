//! Best-path selection per RFC 4271 §9.1.2.
//!
//! Compares MED between any two candidates, regardless of neighboring AS
//! (always-compare), for order-independent selection. `GoBGP` behaves this way
//! only with `always-compare-med` set.

use std::cmp::Ordering;
use std::net::Ipv4Addr;

use rustbgpd_wire::{AsPath, AspaValidation, COMMUNITY_LLGR_STALE, RpkiValidation};

use crate::route::{Route, RouteOrigin};
use crate::{PeerEndpoint, PeerId};

/// Whether RPKI and ASPA validation states rank unicast paths before
/// `LOCAL_PREF` (steps 0.5 and 0.7, `[rpki] rank_by_validation`).
///
/// Off by default: RFC 8481 §5 leaves every use of the validation state to
/// operator configuration (ADR-0149). Every comparator takes the choice, so
/// no selection can miss it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
pub enum ValidationRanking {
    /// Validation states do not take part in selection.
    #[default]
    Off = 0,
    /// Steps 0.5 and 0.7 apply. The value keeps the validation bits of
    /// `selection_rank`.
    On = 0b111,
}

const DOWN: u8 = crate::route::PathStatus::DOWN;
const LLGR: u8 = crate::route::PathStatus::LLGR;
/// Inverted in the rank, where the lower value wins.
const LISTED: u8 = crate::route::PathStatus::LISTED;

/// Lower preferred: known down last, then local routes for a prefix in
/// `[[networks]]` before every other, then the LLGR tier, then the RPKI state
/// (two bits), then a proven ASPA Invalid (one bit). ASPA Unknown ties with
/// Valid because it includes iBGP and local routes, where edge verification
/// does not apply (ADR-0148).
#[inline]
pub(crate) fn selection_rank(route: &Route, ranking: ValidationRanking) -> u8 {
    let rpki = match route.validation_state {
        RpkiValidation::Valid => 0,
        RpkiValidation::NotFound => 1,
        RpkiValidation::Invalid => 2,
    };
    let aspa = u8::from(route.aspa_state == AspaValidation::Invalid);
    (route.status.rank(route.attributes.summary().llgr_rank) ^ LISTED)
        | (((rpki << 1) | aspa) & ranking as u8)
}

/// RFC 9494 §4.2: ordinary GR does not change preference. Keep the
/// existing rank numbers for normal (0) and least preferred (2).
///
/// Least preferred (RFC 9494 §4.3/§4.4) is a route this speaker holds
/// LLGR-stale **or** any route carrying the `LLGR_STALE` community, which
/// covers one received already tagged by an upstream helper. The rule does
/// not depend on the source session's LLGR state. `has_llgr_stale_community`
/// runs only when the local flag is clear; two least-preferred routes tie
/// here and fall through to normal tie-breaking.
#[inline]
pub(crate) fn stale_tier(
    is_llgr_stale: bool,
    has_llgr_stale_community: impl FnOnce() -> bool,
) -> u8 {
    if is_llgr_stale || has_llgr_stale_community() {
        2
    } else {
        0
    }
}

/// The reason for a decisive stale-tier step, named from the less
/// preferred route: [`BestPathReason::LlgrStaleCommunity`] when it is least
/// preferred only because it carries a received `LLGR_STALE` community,
/// otherwise [`BestPathReason::StalePreference`]. A loser that is locally
/// GR-stale and also carries the community reports `LlgrStaleCommunity`:
/// the community alone makes it least preferred.
pub(crate) fn stale_tier_reason(loser_is_llgr_stale: bool) -> BestPathReason {
    if loser_is_llgr_stale {
        BestPathReason::StalePreference
    } else {
        BestPathReason::LlgrStaleCommunity
    }
}

pub(crate) fn stale_rank(route: &Route) -> u8 {
    stale_tier(route.status.is_llgr_stale(), || {
        route.attributes.summary().llgr_stale()
    })
}

/// Whether a COMMUNITIES list carries `LLGR_STALE`, for rankers of route
/// types without a cached [`crate::attr_set::SelectionSummary`].
pub(crate) fn carries_llgr_stale(communities: &[u32]) -> bool {
    communities.contains(&COMMUNITY_LLGR_STALE)
}

/// The identifier a route is compared by at RFC 4271 §9.1.2.2 step (f),
/// with the RFC 4456 §9 substitution: its `ORIGINATOR_ID` when present,
/// otherwise the BGP Identifier of the peer that advertised it.
///
/// Locally originated routes have no advertising speaker — their
/// `peer_router_id` is an injection placeholder (usually `0.0.0.0`), not
/// a BGP Identifier — so they yield `None`, which [`compare_bgp_identifier`]
/// ranks ahead of every identifier.
#[must_use]
pub(crate) fn effective_bgp_identifier(
    origin_type: RouteOrigin,
    originator_id: Option<Ipv4Addr>,
    peer_router_id: Ipv4Addr,
) -> Option<Ipv4Addr> {
    match origin_type {
        RouteOrigin::Local => None,
        RouteOrigin::Ebgp | RouteOrigin::Ibgp => Some(originator_id.unwrap_or(peer_router_id)),
    }
}

/// Decide step (f) for a pair of routes, each given as
/// `(origin_type, originator_id, peer_router_id)`.
///
/// A locally originated route ranks ahead of every session-learned route
/// at this step, and two locally originated routes tie. Every route
/// therefore has a key here: without one, a local route tied two
/// session routes that the step orders, and the comparator was not
/// transitive. Local routes already won the later `CLUSTER_LIST` and
/// peer-address steps against session routes (they carry no
/// `CLUSTER_LIST` and the `0.0.0.0` local peer), so this decides no
/// daemon-built pair differently.
///
/// `None` when the step does not decide (equal keys). The reason is
/// [`BestPathReason::LowerOriginatorId`] when both routes were compared
/// by `ORIGINATOR_ID` and [`BestPathReason::LowerBgpIdentifier`]
/// otherwise.
#[must_use]
pub(crate) fn compare_bgp_identifier(
    a: (RouteOrigin, Option<Ipv4Addr>, Ipv4Addr),
    b: (RouteOrigin, Option<Ipv4Addr>, Ipv4Addr),
) -> Option<(Ordering, BestPathReason)> {
    let id_a = effective_bgp_identifier(a.0, a.1, a.2);
    let id_b = effective_bgp_identifier(b.0, b.1, b.2);
    // `Option` orders `None` (locally originated) before any identifier;
    // the bits order like the octets without a byte-wise compare.
    let cmp = id_a
        .map(Ipv4Addr::to_bits)
        .cmp(&id_b.map(Ipv4Addr::to_bits));
    if cmp == Ordering::Equal {
        return None;
    }
    let reason = if id_a.and(a.1).is_some() && id_b.and(b.1).is_some() {
        BestPathReason::LowerOriginatorId
    } else {
        BestPathReason::LowerBgpIdentifier
    };
    Some((cmp, reason))
}

/// The step (f) inputs of a unicast [`Route`].
fn bgp_identity(route: &Route) -> (RouteOrigin, Option<Ipv4Addr>, Ipv4Addr) {
    (
        route.origin_type,
        route.originator_id(),
        route.peer_router_id,
    )
}

/// The decisive step in a best-path comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BestPathReason {
    /// RFC 9252 §7: no valid applicable `SRv6` service SID.
    Srv6SidInvalid,
    /// Known unreachable next hops lose even to a retained path (RFC 9494 §5).
    NextHopUnreachable,
    /// The prefix is in `[[networks]]`, so a local route wins over every
    /// received one.
    ConfiguredNetwork,
    /// Step 0: a locally LLGR-stale route loses within its reachability tier.
    StalePreference,
    /// Step 0: the less preferred route carries an `LLGR_STALE` community
    /// it was received with, so it is least preferred (RFC 9494 §4.3/§4.4).
    LlgrStaleCommunity,
    /// Step 0.5, only with [`ValidationRanking::On`]: prefer a Valid
    /// origin to an Invalid one.
    RpkiPreference,
    /// Step 0.7, only with [`ValidationRanking::On`]: Valid and Unknown both
    /// outrank Invalid.
    AspaPreference,
    /// Step 1: higher `LOCAL_PREF` wins.
    HigherLocalPref,
    /// Step 2: shorter `AS_PATH` wins.
    ShorterAsPath,
    /// Step 3: lower ORIGIN type wins (IGP < EGP < Incomplete).
    LowerOrigin,
    /// Step 4: lower MED wins (always-compare).
    LowerMed,
    /// Step 5: eBGP preferred over iBGP.
    EbgpOverIbgp,
    /// Step 5.3 (RFC 9107 ORR only): lower vantage interior cost to
    /// `NEXT_HOP` wins; a known cost beats an unknown one. Never produced
    /// by the Loc-RIB ladder (`best_path_cmp_with_reason` carries no
    /// vantage costs) — only [`best_path_cmp_orr_with_reason`] yields it.
    OrrInteriorCost,
    /// Step 5.5: lower `ORIGINATOR_ID` wins when both routes carry the
    /// attribute (RFC 4456 §9 substitution for the BGP Identifier).
    LowerOriginatorId,
    /// Step 5.5: lower effective BGP Identifier wins (RFC 4271 §9.1.2.2
    /// step (f)) when at least one side fell back to the advertising
    /// peer's BGP Identifier because it carries no `ORIGINATOR_ID`.
    LowerBgpIdentifier,
    /// Step 5.6: shorter `CLUSTER_LIST` wins (RFC 4456 §9).
    ShorterClusterList,
    /// Step 6: lower peer address. An exact endpoint tie between two live
    /// handles of one neighbor is ordered by the immutable handle and
    /// reported under this step, with the handle named in the detail.
    LowerPeerAddress,
    /// Step 6.1: lower inbound Add-Path identifier as a deterministic
    /// same-peer route-identity tiebreaker. RFC 7911 gives the identifier
    /// no preference semantics; it is considered only after every BGP
    /// decision criterion and the peer address tie.
    LowerPathId,
    /// EVPN Type 2 only: higher MAC Mobility sequence number wins, with
    /// sticky-MAC preservation (RFC 7432 §15.1).
    EvpnMacMobility,
}

impl BestPathReason {
    /// Stable `snake_case` identifier for this step (the string behind
    /// `Display` — usable where a `&'static str` code is required).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::Srv6SidInvalid => "srv6_sid_invalid",
            Self::NextHopUnreachable => "next_hop_unreachable",
            Self::ConfiguredNetwork => "configured_network",
            Self::StalePreference => "stale_preference",
            Self::LlgrStaleCommunity => "llgr_stale_community",
            Self::RpkiPreference => "rpki_preference",
            Self::AspaPreference => "aspa_preference",
            Self::HigherLocalPref => "higher_local_pref",
            Self::ShorterAsPath => "shorter_as_path",
            Self::LowerOrigin => "lower_origin",
            Self::LowerMed => "lower_med",
            Self::EbgpOverIbgp => "ebgp_over_ibgp",
            Self::OrrInteriorCost => "orr_interior_cost",
            Self::LowerOriginatorId => "lower_originator_id",
            Self::LowerBgpIdentifier => "lower_bgp_identifier",
            Self::ShorterClusterList => "shorter_cluster_list",
            Self::LowerPeerAddress => "lower_peer_address",
            Self::LowerPathId => "lower_path_id",
            Self::EvpnMacMobility => "evpn_mac_mobility",
        }
    }
}

impl std::fmt::Display for BestPathReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.code())
    }
}

/// Compare two routes and return the decisive reason.
///
/// Same logic as [`best_path_cmp`] but also returns which step broke the tie.
#[must_use]
pub fn best_path_cmp_with_reason(
    a: &Route,
    b: &Route,
    ranking: ValidationRanking,
) -> (Ordering, BestPathReason) {
    ranked_cmp_with_reason(a, b, ranking)
}

pub(crate) fn ranked_cmp_with_reason(
    a: &Route,
    b: &Route,
    ranking: ValidationRanking,
) -> (Ordering, BestPathReason) {
    let (rank_a, rank_b) = (selection_rank(a, ranking), selection_rank(b, ranking));
    let cmp = rank_a.cmp(&rank_b);
    if cmp != Ordering::Equal {
        // The highest differing bits decided: next hop, `[[networks]]`, LLGR,
        // RPKI, then ASPA.
        let reason = match rank_a ^ rank_b {
            DOWN.. => BestPathReason::NextHopUnreachable,
            LISTED.. => BestPathReason::ConfiguredNetwork,
            LLGR.. => {
                let loser = if cmp == Ordering::Less { b } else { a };
                stale_tier_reason(loser.status.is_llgr_stale())
            }
            0b010.. => BestPathReason::RpkiPreference,
            _ => BestPathReason::AspaPreference,
        };
        return (cmp, reason);
    }

    let (sa, sb) = (a.attributes.summary(), b.attributes.summary());
    let cmp = sb.local_pref.cmp(&sa.local_pref);
    if cmp != Ordering::Equal {
        return (cmp, BestPathReason::HigherLocalPref);
    }

    let cmp = sa.as_path_len.cmp(&sb.as_path_len);
    if cmp != Ordering::Equal {
        return (cmp, BestPathReason::ShorterAsPath);
    }

    let cmp = sa.origin.cmp(&sb.origin);
    if cmp != Ordering::Equal {
        return (cmp, BestPathReason::LowerOrigin);
    }

    let cmp = sa.med.cmp(&sb.med);
    if cmp != Ordering::Equal {
        return (cmp, BestPathReason::LowerMed);
    }

    let cmp = b.is_ebgp().cmp(&a.is_ebgp());
    if cmp != Ordering::Equal {
        return (cmp, BestPathReason::EbgpOverIbgp);
    }

    if let Some(decided) = compare_bgp_identifier(bgp_identity(a), bgp_identity(b)) {
        return decided;
    }

    let cmp = sa.cluster_list_len.cmp(&sb.cluster_list_len);
    if cmp != Ordering::Equal {
        return (cmp, BestPathReason::ShorterClusterList);
    }

    peer_tiebreak((a.peer, a.path_id), (b.peer, b.path_id))
}

/// The final selection steps every family shares: the lower peer endpoint
/// (numeric address, then interface name compared bytewise, so two
/// neighbors on one link-local address order by interface), then, for two
/// paths from the same peer, the lower inbound Add-Path identifier. The
/// identifier has no preference semantics (RFC 7911 §2); it only makes
/// distinct same-peer routes a total order. When two live handles of one
/// neighbor still share the endpoint and path identifier (a replaced dynamic
/// neighbor whose retained routes await deletion), their immutable `PeerId`
/// order settles the tie without reading the slot's superseded flag or
/// letting map iteration choose the winner.
pub(crate) fn peer_tiebreak(a: (PeerId, u32), b: (PeerId, u32)) -> (Ordering, BestPathReason) {
    let cmp = a.0.cmp_selection(b.0);
    if cmp != Ordering::Equal {
        return (cmp, BestPathReason::LowerPeerAddress);
    }
    let cmp = a.1.cmp(&b.1);
    if cmp != Ordering::Equal {
        return (cmp, BestPathReason::LowerPathId);
    }
    let cmp = a.0.cmp(&b.0);
    if cmp == Ordering::Equal {
        // Preserve the historical reason for two identical route identities;
        // `lower_path_id` is the tail step's equal-route label.
        (cmp, BestPathReason::LowerPathId)
    } else {
        (cmp, BestPathReason::LowerPeerAddress)
    }
}

/// The two endpoints when the peer tie-break was decided by interface: two
/// neighbors on one (link-local) address. Explain text then names each
/// neighbor's scope; the machine reason stays `lower_peer_address`.
pub(crate) fn scope_tie(a: PeerId, b: PeerId) -> Option<(PeerEndpoint, PeerEndpoint)> {
    let (a, b) = (a.endpoint()?, b.endpoint()?);
    (a.addr == b.addr && a != b).then_some((a, b))
}

/// Compare two routes under RFC 9107 ORR and return the decisive reason.
///
/// Same ordering as [`best_path_cmp_orr`], derived by composition rather
/// than a third hand-maintained ladder: the plain reason ladder decides
/// unless its decisive step is one of the tiebreakers *below* the ORR
/// interior-cost step (BGP Identifier, `CLUSTER_LIST`, peer address,
/// inbound Add-Path identifier) — in that case the vantage cost gets first
/// shot and, when decisive, yields [`BestPathReason::OrrInteriorCost`].
#[must_use]
pub fn best_path_cmp_orr_with_reason(
    a: &Route,
    b: &Route,
    cost_a: Option<u64>,
    cost_b: Option<u64>,
    ranking: ValidationRanking,
) -> (Ordering, BestPathReason) {
    ranked_cmp_orr_with_reason(a, b, cost_a, cost_b, ranking)
}

pub(crate) fn ranked_cmp_orr_with_reason(
    a: &Route,
    b: &Route,
    cost_a: Option<u64>,
    cost_b: Option<u64>,
    ranking: ValidationRanking,
) -> (Ordering, BestPathReason) {
    let (ord, reason) = ranked_cmp_with_reason(a, b, ranking);
    let below_orr_step = matches!(
        reason,
        BestPathReason::LowerOriginatorId
            | BestPathReason::LowerBgpIdentifier
            | BestPathReason::ShorterClusterList
            | BestPathReason::LowerPeerAddress
            | BestPathReason::LowerPathId
    );
    if ord != Ordering::Equal && !below_orr_step {
        return (ord, reason);
    }
    let cost_cmp = match (cost_a, cost_b) {
        (Some(x), Some(y)) => x.cmp(&y),
        (Some(_), None) => Ordering::Less,
        (None, Some(_)) => Ordering::Greater,
        (None, None) => Ordering::Equal,
    };
    if cost_cmp != Ordering::Equal {
        return (cost_cmp, BestPathReason::OrrInteriorCost);
    }
    (ord, reason)
}

/// Render an ORR vantage cost for explain output: the interior metric,
/// or `unreachable` when the vantage has no known cost to the next-hop.
fn orr_cost_str(cost: Option<u64>) -> String {
    cost.map_or_else(|| "unreachable".to_string(), |c| c.to_string())
}

/// Render the compared vantage costs behind a decisive
/// [`BestPathReason::OrrInteriorCost`], `a`'s cost on the left —
/// e.g. `"orr_cost 12 < 40"` or `"orr_cost 12 < unreachable"` (RFC 9107
/// §3.1: an unknown metric-to-next-hop is least preferred).
///
/// Explain-only, like [`best_path_reason_detail`] — the costs live on
/// the ORR distribution path, not on [`Route`], so they are passed in.
#[must_use]
pub fn orr_interior_cost_detail(cost_a: Option<u64>, cost_b: Option<u64>) -> String {
    let symbol = match (cost_a, cost_b) {
        (Some(x), Some(y)) => cmp_symbol(&x, &y),
        (Some(_), None) => "<",
        (None, Some(_)) => ">",
        (None, None) => "=",
    };
    format!(
        "orr_cost {} {symbol} {}",
        orr_cost_str(cost_a),
        orr_cost_str(cost_b)
    )
}

/// Relational symbol for a compared pair, read left-to-right:
/// `a < b`, `a = b`, or `a > b`.
fn cmp_symbol<T: Ord>(a: &T, b: &T) -> &'static str {
    match a.cmp(b) {
        Ordering::Less => "<",
        Ordering::Equal => "=",
        Ordering::Greater => ">",
    }
}

/// Operator-facing name for a route's stale tier (see [`stale_rank`]).
fn stale_tier_name(route: &Route) -> &'static str {
    match stale_rank(route) {
        0 if route.is_stale => "gr_stale",
        0 => "fresh",
        _ => "llgr_stale",
    }
}

fn origin_name(route: &Route) -> &'static str {
    match route.origin_type {
        RouteOrigin::Ebgp => "ebgp",
        RouteOrigin::Ibgp => "ibgp",
        RouteOrigin::Local => "local",
    }
}

/// [`origin_name`] that tells the two kinds of local routes apart.
fn source_name(route: &Route) -> &'static str {
    match route.origin_type {
        _ if route.is_configured() => "config",
        RouteOrigin::Local => "injected",
        _ => origin_name(route),
    }
}

/// Render the compared values behind a decisive [`BestPathReason`] for
/// the pair `(a, b)`, e.g. `"local_pref 100 < 200"` — `a`'s value on
/// the left, `b`'s on the right.
///
/// Explain-only: this allocates per call and exists solely for the
/// on-demand `ExplainBestPath` query. It must never be called from the
/// live comparator path ([`best_path_cmp`] stays allocation-free).
#[must_use]
pub fn best_path_reason_detail(reason: BestPathReason, a: &Route, b: &Route) -> String {
    match reason {
        BestPathReason::Srv6SidInvalid => crate::srv6::INVALID_DETAIL.to_string(),
        BestPathReason::StalePreference | BestPathReason::LlgrStaleCommunity => {
            let suffix = if reason == BestPathReason::LlgrStaleCommunity {
                " (received LLGR_STALE community)"
            } else {
                ""
            };
            format!(
                "stale_tier {} vs {}{suffix}",
                stale_tier_name(a),
                stale_tier_name(b)
            )
        }
        BestPathReason::NextHopUnreachable => {
            format!("next_hop {} vs {}", a.next_hop, b.next_hop)
        }
        BestPathReason::ConfiguredNetwork => format!("{} vs {}", source_name(a), source_name(b)),
        BestPathReason::RpkiPreference => {
            format!("rpki {} vs {}", a.validation_state, b.validation_state)
        }
        BestPathReason::AspaPreference => {
            format!("aspa {} vs {}", a.aspa_state, b.aspa_state)
        }
        BestPathReason::HigherLocalPref => {
            let (x, y) = (a.local_pref(), b.local_pref());
            format!("local_pref {x} {} {y}", cmp_symbol(&x, &y))
        }
        BestPathReason::ShorterAsPath => {
            let x = a.as_path().map_or(0, AsPath::len);
            let y = b.as_path().map_or(0, AsPath::len);
            format!("as_path_len {x} {} {y}", cmp_symbol(&x, &y))
        }
        BestPathReason::LowerOrigin => {
            format!("origin {} vs {}", a.origin(), b.origin()).to_ascii_lowercase()
        }
        BestPathReason::LowerMed => {
            let (x, y) = (a.med(), b.med());
            format!("med {x} {} {y}", cmp_symbol(&x, &y))
        }
        BestPathReason::EbgpOverIbgp => {
            format!("{} vs {}", origin_name(a), origin_name(b))
        }
        BestPathReason::ShorterClusterList => {
            let (x, y) = (a.cluster_list().len(), b.cluster_list().len());
            format!("cluster_list_len {x} {} {y}", cmp_symbol(&x, &y))
        }
        BestPathReason::LowerOriginatorId => match (a.originator_id(), b.originator_id()) {
            (Some(x), Some(y)) => format!("originator_id {x} {} {y}", cmp_symbol(&x, &y)),
            // Defensive: the comparator only returns this reason when
            // both routes carry ORIGINATOR_ID.
            _ => "originator_id absent".to_string(),
        },
        BestPathReason::LowerBgpIdentifier => {
            let (x, y) = (
                effective_bgp_identifier(a.origin_type, a.originator_id(), a.peer_router_id),
                effective_bgp_identifier(b.origin_type, b.originator_id(), b.peer_router_id),
            );
            // `None` is a locally originated route, which the comparator
            // ranks first; `Option` ordering keeps the symbol consistent.
            let show =
                |id: Option<Ipv4Addr>| id.map_or_else(|| "local".to_string(), |id| id.to_string());
            format!(
                "bgp_identifier {} {} {}",
                show(x),
                cmp_symbol(&x, &y),
                show(y)
            )
        }
        BestPathReason::LowerPeerAddress => match scope_tie(a.peer, b.peer) {
            Some((x, y)) => format!(
                "peer {x} {} {y} (scope tie-break)",
                cmp_symbol(&x.interface, &y.interface)
            ),
            None if a.peer != b.peer && a.peer.endpoint() == b.peer.endpoint() => {
                let (left, right) = (a.peer.handle_parts(), b.peer.handle_parts());
                format!(
                    "peer {} handle {}.{} {} {}.{} (handle tie-break)",
                    a.peer,
                    left.0,
                    left.1,
                    cmp_symbol(&left, &right),
                    right.0,
                    right.1
                )
            }
            None => format!(
                "peer {} {} {}",
                a.peer,
                cmp_symbol(&a.peer.addr(), &b.peer.addr()),
                b.peer
            ),
        },
        BestPathReason::LowerPathId => {
            format!(
                "path_id {} {} {}",
                a.path_id,
                cmp_symbol(&a.path_id, &b.path_id),
                b.path_id
            )
        }
        // Not produced by the unicast ladder; EVPN MAC mobility carries
        // its sequence in EVPN-specific route state, not on `Route`.
        BestPathReason::EvpnMacMobility => "mac_mobility_sequence".to_string(),
        // Not produced by `best_path_cmp_with_reason` either — the
        // vantage costs live on the ORR distribution path, not on
        // `Route`; callers with costs use `orr_interior_cost_detail`.
        BestPathReason::OrrInteriorCost => "orr_interior_cost_to_next_hop".to_string(),
    }
}

/// Use the decision already made by the ladder; no second next-hop lookup.
pub(crate) fn ranked_reason_detail(
    (order, reason): (Ordering, BestPathReason),
    a: &Route,
    b: &Route,
) -> String {
    if reason == BestPathReason::NextHopUnreachable {
        let loser = if order.is_gt() { a } else { b };
        format!("next_hop {} unreachable", loser.next_hop)
    } else {
        best_path_reason_detail(reason, a, b)
    }
}

/// How a candidate relates to the best route under the ADR-0066
/// equal-cost (ECMP) grouping rules — the "multipath cut".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MultipathEligibility {
    /// Not co-installable with the best route under any setting.
    None,
    /// Co-installable under the strict default (exact `AS_PATH` match).
    Eligible,
    /// Co-installable only with multipath-relax (`AS_PATH` length match,
    /// ADR-0066 / FRR `as-path multipath-relax`).
    RelaxOnly,
}

impl std::fmt::Display for MultipathEligibility {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::None => write!(f, "none"),
            Self::Eligible => write!(f, "eligible"),
            Self::RelaxOnly => write!(f, "relax_only"),
        }
    }
}

/// Classify `other`'s ECMP grouping vs `best` under both the strict
/// default and multipath-relax.
///
/// Explain-only enrichment for the `ExplainBestPath` point query. The
/// live multipath cut keeps using [`multipath_equal`] with the
/// operator's actual per-table `relax` knob; this reports both answers
/// because the explain query does not know which knob a given FIB table
/// uses.
#[must_use]
pub fn multipath_eligibility(
    best: &Route,
    other: &Route,
    ranking: ValidationRanking,
) -> MultipathEligibility {
    ranked_multipath_eligibility(best, other, ranking)
}

pub(crate) fn ranked_multipath_eligibility(
    best: &Route,
    other: &Route,
    ranking: ValidationRanking,
) -> MultipathEligibility {
    if ranked_multipath_equal(best, other, false, ranking) {
        MultipathEligibility::Eligible
    } else if ranked_multipath_equal(best, other, true, ranking) {
        MultipathEligibility::RelaxOnly
    } else {
        MultipathEligibility::None
    }
}

/// Compare two routes for best-path selection.
///
/// The preferred route sorts `Less`. Decision steps (RFC 4271 §9.1.2):
/// 0. A known-down next hop loses to every reachable or unknown next hop.
///    For a prefix in `[[networks]]`, the configured route and injected ones
///    then win over every received route. Both kinds need this: an injected
///    route that can beat the configured one and lose to a received one would
///    close a cycle. Local next hops are not tracked, so none is known down.
///    Among the rest, local LLGR and received `LLGR_STALE`
///    rank last (RFC 9494 §4.2–4.4, §5). Ordinary GR does not break ties.
/// 0.5. RPKI origin validation: Invalid last, only with [`ValidationRanking::On`].
///    For a single VRP table, either all paths for the prefix are `NotFound`
///    or none are.
/// 0.7. ASPA path verification: Valid = Unknown > Invalid, only with
///    [`ValidationRanking::On`]
/// 1. Highest `LOCAL_PREF` (default 100)
/// 2. Shortest `AS_PATH` length (default 0)
/// 3. Lowest ORIGIN — IGP < EGP < INCOMPLETE
/// 4. Lowest MED (default 0; always-compare)
/// 5. eBGP over iBGP
///    5.3. ORR interior cost (RFC 9107) — [`best_path_cmp_orr`] only;
///    this comparator never runs it
///    5.5. Lowest effective BGP Identifier (RFC 4271 §9.1.2.2 step (f)):
///    `ORIGINATOR_ID` when present, else the advertising peer's BGP
///    Identifier (RFC 4456 §9); a locally originated route ranks ahead
///    of every session-learned route
///    5.6. Shortest `CLUSTER_LIST` length (RFC 4456 §9)
/// 6. Lowest peer address (tiebreaker)
///    Final identity ties: lowest inbound Add-Path identifier, then the
///    immutable `PeerId` order for two live handles of one endpoint
///    (deterministic same-peer route identity only; RFC 7911 assigns no
///    preference semantics).
#[must_use]
pub fn best_path_cmp(a: &Route, b: &Route, ranking: ValidationRanking) -> Ordering {
    ranked_cmp(a, b, ranking)
}

pub(crate) fn ranked_cmp(a: &Route, b: &Route, ranking: ValidationRanking) -> Ordering {
    best_path_cmp_ranked(a, selection_rank(a, ranking), b, selection_rank(b, ranking))
}

/// [`best_path_cmp`] with each route's [`selection_rank`] computed by the
/// caller. A selection over N candidates can then rank each route once, not
/// on every comparison.
pub(crate) fn best_path_cmp_ranked(a: &Route, rank_a: u8, b: &Route, rank_b: u8) -> Ordering {
    cmp_chain(a, rank_a, b, rank_b, None)
}

/// Compare two routes under RFC 9107 Optimal Route Reflection.
///
/// The standard [`best_path_cmp`] chain with one extra step between
/// step 5 (eBGP over iBGP) and step 5.5 (BGP Identifier): the
/// configured vantage's interior (SPF) cost to each route's `NEXT_HOP`.
/// Lower cost wins; a known cost beats an unknown one (RFC 9107 §3.1:
/// an unknown metric-to-next-hop MUST be least preferred); equal or
/// both-unknown falls through to the BGP Identifier step.
#[must_use]
pub fn best_path_cmp_orr(
    a: &Route,
    b: &Route,
    cost_a: Option<u64>,
    cost_b: Option<u64>,
    ranking: ValidationRanking,
) -> Ordering {
    ranked_cmp_orr(a, b, cost_a, cost_b, ranking)
}

pub(crate) fn ranked_cmp_orr(
    a: &Route,
    b: &Route,
    cost_a: Option<u64>,
    cost_b: Option<u64>,
    ranking: ValidationRanking,
) -> Ordering {
    cmp_chain(
        a,
        selection_rank(a, ranking),
        b,
        selection_rank(b, ranking),
        Some((cost_a, cost_b)),
    )
}

/// The shared decision chain behind [`best_path_cmp`] (`orr_costs =
/// None`) and [`best_path_cmp_orr`] (`orr_costs = Some(..)`).
fn cmp_chain(
    a: &Route,
    rank_a: u8,
    b: &Route,
    rank_b: u8,
    orr_costs: Option<(Option<u64>, Option<u64>)>,
) -> Ordering {
    // Next-hop reachability, then `[[networks]]`, then LLGR (RFC 9494 §5),
    // then validation states when they rank paths. See `selection_rank`.
    let cmp = rank_a.cmp(&rank_b);
    if cmp != Ordering::Equal {
        return cmp;
    }

    // Steps 1-5.6 read the attribute sets' cached selection summaries.
    let (sa, sb) = (a.attributes.summary(), b.attributes.summary());

    // 1. Highest LOCAL_PREF wins → reverse comparison
    let cmp = sb.local_pref.cmp(&sa.local_pref);
    if cmp != Ordering::Equal {
        return cmp;
    }

    // 2. Shortest AS_PATH
    let cmp = sa.as_path_len.cmp(&sb.as_path_len);
    if cmp != Ordering::Equal {
        return cmp;
    }

    // 3. Lowest ORIGIN (IGP=0 < EGP=1 < Incomplete=2)
    let cmp = sa.origin.cmp(&sb.origin);
    if cmp != Ordering::Equal {
        return cmp;
    }

    // 4. Lowest MED (always-compare)
    let cmp = sa.med.cmp(&sb.med);
    if cmp != Ordering::Equal {
        return cmp;
    }

    // 5. eBGP over iBGP (only RouteOrigin::Ebgp gets preference here;
    //    RouteOrigin::Local sorts equal to iBGP — local routes are
    //    preferred only from step 5.5 on, not by an earlier origin step)
    let cmp = b.is_ebgp().cmp(&a.is_ebgp());
    if cmp != Ordering::Equal {
        return cmp;
    }

    // 5.3. RFC 9107 ORR interior cost to NEXT_HOP — only when the
    //      caller supplies vantage costs (the Loc-RIB never does).
    //      Lower cost wins; Some beats None (unknown metric MUST be
    //      least preferred); equal or both-None falls through.
    if let Some((cost_a, cost_b)) = orr_costs {
        let cmp = match (cost_a, cost_b) {
            (Some(x), Some(y)) => x.cmp(&y),
            (Some(_), None) => Ordering::Less,
            (None, Some(_)) => Ordering::Greater,
            (None, None) => Ordering::Equal,
        };
        if cmp != Ordering::Equal {
            return cmp;
        }
    }

    // 5.5. Lowest effective BGP Identifier (RFC 4271 §9.1.2.2 step (f)):
    //      ORIGINATOR_ID substitutes when present (RFC 4456 §9); a
    //      locally originated route ranks ahead of any identifier.
    if let Some((cmp, _)) = compare_bgp_identifier(
        (a.origin_type, sa.originator_id, a.peer_router_id),
        (b.origin_type, sb.originator_id, b.peer_router_id),
    ) {
        return cmp;
    }

    // 5.6. Shortest CLUSTER_LIST length (RFC 4456 §9)
    let cmp = sa.cluster_list_len.cmp(&sb.cluster_list_len);
    if cmp != Ordering::Equal {
        return cmp;
    }

    // 6. Lowest peer endpoint, then inbound Add-Path identifier, then the
    // immutable peer handle for two live handles of one endpoint.
    route_peer_tiebreak(a, b)
}

/// [`peer_tiebreak`] for two unicast routes, out of line: the endpoint
/// comparison would otherwise grow [`cmp_chain`] past the size at which its
/// callers inline it, slowing every comparison an earlier step decides.
#[inline(never)]
fn route_peer_tiebreak(a: &Route, b: &Route) -> Ordering {
    peer_tiebreak((a.peer, a.path_id), (b.peer, b.path_id)).0
}

/// Whether `other` is co-installable with the best route `best` as an
/// equal-cost (ECMP) sibling.
///
/// Two paths group together iff they tie on every decision step *above* the
/// next-hop-distinguishing tiebreakers — reachability, stale tier, RPKI and ASPA (when they
/// rank paths), `LOCAL_PREF`, `AS_PATH`, `ORIGIN`, `MED` — **and** are the same eBGP/iBGP class (a group is
/// never mixed; forwarding across an eBGP and an iBGP path at once is not a
/// thing operators expect). The tiebreakers `best_path_cmp` applies below this
/// point (BGP Identifier, `CLUSTER_LIST` length, peer address, inbound Add-Path
/// identifier, and the stable handle for two live handles of one endpoint) are
/// deliberately *not* compared: those exist precisely to pick one winner among
/// otherwise co-equal paths, which are exactly the paths we want to bundle.
///
/// `AS_PATH` is compared for **full equality** (not just length) — the
/// conservative `maximum-paths` default (matches FRR without
/// `as-path multipath-relax`). Loosening to length-only is an explicit opt-in
/// knob, not the default behavior.
///
/// iBGP grouping is well-defined here despite the lack of an IGP: `best_path_cmp`
/// has no IGP-metric step (the daemon carries a directly-usable next-hop and does
/// no recursive resolution) — the metric step is absent except under RFC 9107
/// ORR, where `best_path_cmp_orr` compares the configured vantage's SPF cost to
/// `NEXT_HOP` at distribution time (never here or in the Loc-RIB) — so iBGP
/// equal-cost is fully determined by the BGP decision chain above.
///
/// Locally injected (controller) routes never participate in maximum-paths — they
/// install as the single best path — so a `RouteOrigin::Local` on either side
/// disqualifies grouping (see `same_multipath_class`).
#[must_use]
pub fn multipath_equal(
    best: &Route,
    other: &Route,
    relax: bool,
    ranking: ValidationRanking,
) -> bool {
    ranked_multipath_equal(best, other, relax, ranking)
}

pub(crate) fn ranked_multipath_equal(
    best: &Route,
    other: &Route,
    relax: bool,
    ranking: ValidationRanking,
) -> bool {
    if !crate::srv6::unicast_eligible(best) || !crate::srv6::unicast_eligible(other) {
        return false;
    }
    // `relax` is ADR-0066 multipath-relax (FRR's `bgp bestpath as-path
    // multipath-relax`): group by AS_PATH *length* rather than an exact AS_PATH
    // match, so equal-length paths through different ASes co-install as ECMP.
    // Off by default — the strict path compares the full AS_PATH.
    let as_path_equal = if relax {
        best.as_path().map_or(0, AsPath::len) == other.as_path().map_or(0, AsPath::len)
    } else {
        best.as_path() == other.as_path()
    };
    selection_rank(best, ranking) == selection_rank(other, ranking)
        && best.local_pref() == other.local_pref()
        && as_path_equal
        && best.origin() == other.origin()
        && best.med() == other.med()
        && same_multipath_class(best, other)
}

/// ADR-0068 weighted multipath: normalize a multipath group's next-hop weights
/// from their Link Bandwidth Extended Communities.
///
/// Returns one kernel weight (`1..=256`) per input, in order. Weighting applies
/// only when `weighted` is on **and** every next-hop carries a finite, positive
/// bandwidth; otherwise every next-hop gets weight `1` (equal cost — the
/// ADR-0066 default, byte-for-byte). The largest bandwidth maps to 256 and the
/// rest scale in proportion, so the kernel distributes traffic by the bandwidth
/// ratio. The all-or-nothing rule avoids inventing a bandwidth for a path that
/// never advertised one.
#[must_use]
pub(crate) fn link_bandwidth_weights(weighted: bool, bandwidths: &[Option<f32>]) -> Vec<u16> {
    let all_present = !bandwidths.is_empty()
        && bandwidths
            .iter()
            .all(|b| b.is_some_and(|v| v.is_finite() && v > 0.0));
    if !weighted || !all_present {
        return vec![1; bandwidths.len()];
    }
    let max = bandwidths
        .iter()
        .map(|b| b.unwrap_or(0.0))
        .fold(0.0_f32, f32::max);
    bandwidths
        .iter()
        .map(|b| {
            // Clamped to [1, 256]: the cast is exact and non-negative.
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "weights are clamped to the positive u16 ECMP range before casting"
            )]
            let weight = (b.unwrap_or(0.0) / max * 256.0).round().clamp(1.0, 256.0) as u16;
            weight
        })
        .collect()
}

/// eBGP groups only with eBGP and iBGP only with iBGP. `RouteOrigin::Local`
/// (controller-injected) routes are *not* part of maximum-paths, so any Local on
/// either side returns `false` — `best.is_ebgp() == other.is_ebgp()` would wrongly
/// treat Local and iBGP as the same "not-eBGP" class and co-install them.
fn same_multipath_class(a: &Route, b: &Route) -> bool {
    use crate::route::RouteOrigin;
    matches!(
        (&a.origin_type, &b.origin_type),
        (RouteOrigin::Ebgp, RouteOrigin::Ebgp) | (RouteOrigin::Ibgp, RouteOrigin::Ibgp)
    )
}

/// The comparators with [`ValidationRanking::On`], for the tests of the
/// complete ladder. `off_ranks_like_paths_without_a_validation_state` covers
/// the default.
#[cfg(test)]
mod with_validation {
    use super::{BestPathReason, MultipathEligibility, Ordering, Route, ValidationRanking::On};

    pub(super) fn best_path_cmp(a: &Route, b: &Route) -> Ordering {
        super::best_path_cmp(a, b, On)
    }

    pub(super) fn best_path_cmp_with_reason(a: &Route, b: &Route) -> (Ordering, BestPathReason) {
        super::best_path_cmp_with_reason(a, b, On)
    }

    pub(super) fn best_path_cmp_orr(
        a: &Route,
        b: &Route,
        cost_a: Option<u64>,
        cost_b: Option<u64>,
    ) -> Ordering {
        super::best_path_cmp_orr(a, b, cost_a, cost_b, On)
    }

    pub(super) fn best_path_cmp_orr_with_reason(
        a: &Route,
        b: &Route,
        cost_a: Option<u64>,
        cost_b: Option<u64>,
    ) -> (Ordering, BestPathReason) {
        super::best_path_cmp_orr_with_reason(a, b, cost_a, cost_b, On)
    }

    pub(super) fn multipath_equal(best: &Route, other: &Route, relax: bool) -> bool {
        super::multipath_equal(best, other, relax, On)
    }

    pub(super) fn multipath_eligibility(best: &Route, other: &Route) -> MultipathEligibility {
        super::multipath_eligibility(best, other, On)
    }
}

#[cfg(test)]
mod tests {
    use crate::PeerId;
    use std::net::{IpAddr, Ipv4Addr};

    use rustbgpd_wire::{AsPath, AsPathSegment, Ipv4Prefix, Origin, PathAttribute, Prefix};

    use super::with_validation::{
        best_path_cmp, best_path_cmp_orr, best_path_cmp_orr_with_reason, best_path_cmp_with_reason,
        multipath_eligibility, multipath_equal,
    };
    use super::*;
    use crate::attr_set::AttrSet;
    use crate::route::{Route, RouteOrigin};

    fn base_route(peer: Ipv4Addr) -> Route {
        Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
            next_hop: IpAddr::V4(peer),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V4(peer)),
            attributes: AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65001])],
                }),
                PathAttribute::LocalPref(100),
            ]),
            received_at: crate::route::ReceivedAt::now(),
            origin_type: RouteOrigin::Ebgp,
            peer_router_id: crate::test_support::session_router_id(IpAddr::V4(peer)),
            is_stale: false,
            status: crate::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: crate::route::AspaContextId::DEFAULT,
        }
    }

    fn with_local_pref(mut r: Route, lp: u32) -> Route {
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.retain(|a| !matches!(a, PathAttribute::LocalPref(_)));
        });
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.push(PathAttribute::LocalPref(lp));
        });
        r
    }

    fn with_as_path(mut r: Route, asns: Vec<u32>) -> Route {
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.retain(|a| !matches!(a, PathAttribute::AsPath(_)));
        });
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.push(PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(asns)],
            }));
        });
        r
    }

    fn with_origin(mut r: Route, origin: Origin) -> Route {
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.retain(|a| !matches!(a, PathAttribute::Origin(_)));
        });
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.push(PathAttribute::Origin(origin));
        });
        r
    }

    fn with_med(mut r: Route, med: u32) -> Route {
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.retain(|a| !matches!(a, PathAttribute::Med(_)));
        });
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.push(PathAttribute::Med(med));
        });
        r
    }

    const fn with_ibgp(mut r: Route) -> Route {
        r.origin_type = RouteOrigin::Ibgp;
        r
    }

    const fn with_local(mut r: Route) -> Route {
        r.origin_type = RouteOrigin::Local;
        r
    }

    // --- multipath_equal tests ---

    #[test]
    fn multipath_equal_true_for_co_equal_paths_differing_only_on_tiebreakers() {
        // Same LP/AS_PATH/ORIGIN/MED/class; differ only on peer + next-hop
        // (the tiebreakers we deliberately ignore) → co-installable.
        let best = base_route(Ipv4Addr::new(1, 0, 0, 1));
        let other = base_route(Ipv4Addr::new(1, 0, 0, 2));
        assert!(multipath_equal(&best, &other, false));
    }

    #[test]
    fn multipath_equal_false_on_local_pref() {
        let best = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 1)), 200);
        let other = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 2)), 100);
        assert!(!multipath_equal(&best, &other, false));
        // Relax only touches AS_PATH — LOCAL_PREF still disqualifies.
        assert!(!multipath_equal(&best, &other, true));
    }

    #[test]
    fn multipath_equal_false_on_as_path_length() {
        let best = with_as_path(base_route(Ipv4Addr::new(1, 0, 0, 1)), vec![65001]);
        let other = with_as_path(base_route(Ipv4Addr::new(1, 0, 0, 2)), vec![65001, 65002]);
        assert!(!multipath_equal(&best, &other, false));
        // Different *lengths* never group, even with relax.
        assert!(!multipath_equal(&best, &other, true));
    }

    #[test]
    fn multipath_equal_exact_as_path_strict_vs_relax() {
        // Equal length, different ASNs: strict mode refuses (exact AS_PATH);
        // multipath-relax groups them (ADR-0066, FRR's as-path multipath-relax).
        let best = with_as_path(base_route(Ipv4Addr::new(1, 0, 0, 1)), vec![65001, 65010]);
        let other = with_as_path(base_route(Ipv4Addr::new(1, 0, 0, 2)), vec![65001, 65020]);
        assert!(!multipath_equal(&best, &other, false));
        assert!(multipath_equal(&best, &other, true));
    }

    #[test]
    fn multipath_equal_false_on_origin_and_med() {
        let best = base_route(Ipv4Addr::new(1, 0, 0, 1));
        assert!(!multipath_equal(
            &best,
            &with_origin(base_route(Ipv4Addr::new(1, 0, 0, 2)), Origin::Egp),
            false
        ));
        assert!(!multipath_equal(
            &best,
            &with_med(base_route(Ipv4Addr::new(1, 0, 0, 2)), 50),
            false
        ));
    }

    #[test]
    fn multipath_equal_false_mixing_ebgp_and_ibgp() {
        // Groups are homogeneous: never bundle an eBGP path with an iBGP path.
        let ebgp = base_route(Ipv4Addr::new(1, 0, 0, 1));
        let ibgp = with_ibgp(base_route(Ipv4Addr::new(1, 0, 0, 2)));
        assert!(!multipath_equal(&ebgp, &ibgp, false));
        // Relax does not cross the eBGP/iBGP class boundary.
        assert!(!multipath_equal(&ebgp, &ibgp, true));
    }

    #[test]
    fn multipath_equal_false_for_local_routes() {
        // Controller-injected (Local) routes are not part of maximum-paths.
        // The class guard must not treat Local and iBGP as the same "not-eBGP"
        // class (the bug `is_ebgp() == is_ebgp()` had), nor group two Locals.
        let ibgp = with_ibgp(base_route(Ipv4Addr::new(1, 0, 0, 1)));
        let local1 = with_local(base_route(Ipv4Addr::new(1, 0, 0, 2)));
        let local2 = with_local(base_route(Ipv4Addr::new(1, 0, 0, 3)));
        assert!(!multipath_equal(&local1, &ibgp, false));
        assert!(!multipath_equal(&ibgp, &local1, false));
        assert!(!multipath_equal(&local1, &local2, false));
    }

    // --- Decision step tests ---

    #[test]
    fn higher_local_pref_wins() {
        let a = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 1)), 200);
        let b = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 2)), 100);
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
        assert_eq!(best_path_cmp(&b, &a), Ordering::Greater);
    }

    #[test]
    fn shorter_as_path_wins() {
        let a = with_as_path(base_route(Ipv4Addr::new(1, 0, 0, 1)), vec![65001]);
        let b = with_as_path(
            base_route(Ipv4Addr::new(1, 0, 0, 2)),
            vec![65001, 65002, 65003],
        );
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
    }

    #[test]
    fn lower_origin_wins() {
        let a = with_origin(base_route(Ipv4Addr::new(1, 0, 0, 1)), Origin::Igp);
        let b = with_origin(base_route(Ipv4Addr::new(1, 0, 0, 2)), Origin::Egp);
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
    }

    #[test]
    fn lower_med_wins() {
        // MED must beat the router ID even across different neighboring ASes.
        for other_asn in [64496, 64497] {
            let a = with_as_path(base_route(Ipv4Addr::new(192, 0, 2, 2)), vec![64496]);
            let b = with_as_path(base_route(Ipv4Addr::new(192, 0, 2, 1)), vec![other_asn]);
            assert_eq!(best_path_cmp(&a, &b), Ordering::Greater);
            assert_eq!(
                best_path_cmp(&with_med(a, 10), &with_med(b, 20)),
                Ordering::Less
            );
        }
    }

    #[test]
    fn lower_med_wins_across_neighbor_asns_despite_higher_router_id() {
        let a = with_as_path(base_route(Ipv4Addr::new(192, 0, 2, 2)), vec![64496]);
        let b = with_as_path(base_route(Ipv4Addr::new(192, 0, 2, 1)), vec![64497]);
        assert_eq!(best_path_cmp(&a, &b), Ordering::Greater);
        assert_eq!(
            best_path_cmp(&with_med(a, 10), &with_med(b, 20)),
            Ordering::Less
        );
    }

    #[test]
    fn gshut_zero_preference_can_still_win() {
        let mut draining = with_local_pref(base_route(Ipv4Addr::new(192, 0, 2, 2)), 0);
        AttrSet::edit(&mut draining.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![
                rustbgpd_wire::COMMUNITY_GRACEFUL_SHUTDOWN,
            ]));
        });
        let other = with_local_pref(base_route(Ipv4Addr::new(192, 0, 2, 1)), 0);
        let alternate = with_as_path(other, vec![64497, 64498, 64499]);
        assert_eq!(best_path_cmp(&draining, &alternate), Ordering::Less);
        assert_eq!(
            best_path_cmp(&draining, &with_local_pref(alternate, 1)),
            Ordering::Greater
        );
    }

    #[test]
    fn lower_peer_addr_tiebreaks() {
        // Parallel sessions to one neighbor router share its BGP
        // Identifier, so step (f) ties and the peer address decides.
        let shared = Ipv4Addr::new(9, 9, 9, 9);
        let a = with_router_id(base_route(Ipv4Addr::new(1, 0, 0, 1)), shared);
        let b = with_router_id(base_route(Ipv4Addr::new(1, 0, 0, 2)), shared);
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
    }

    #[test]
    fn equal_routes_same_peer() {
        let a = base_route(Ipv4Addr::new(1, 0, 0, 1));
        let b = base_route(Ipv4Addr::new(1, 0, 0, 1));
        assert_eq!(best_path_cmp(&a, &b), Ordering::Equal);
    }

    #[test]
    fn local_pref_beats_shorter_as_path() {
        let a = with_as_path(
            with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 1)), 200),
            vec![65001, 65002, 65003],
        );
        let b = with_as_path(
            with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 2)), 100),
            vec![65001],
        );
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
    }

    #[test]
    fn default_local_pref_when_absent() {
        // Route with no LOCAL_PREF attribute should default to 100
        let mut a = base_route(Ipv4Addr::new(1, 0, 0, 1));
        AttrSet::edit(&mut a.attributes, |attrs| {
            attrs.retain(|a| !matches!(a, PathAttribute::LocalPref(_)));
        });
        let b = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 2)), 100);
        // Same local_pref, same as_path, same origin, no MED → a later
        // tiebreak (the lower BGP Identifier) decides
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
    }

    #[test]
    fn ebgp_beats_ibgp() {
        let mut a = base_route(Ipv4Addr::new(1, 0, 0, 1));
        a.origin_type = RouteOrigin::Ebgp;
        let mut b = base_route(Ipv4Addr::new(1, 0, 0, 2));
        b.origin_type = RouteOrigin::Ibgp;
        // eBGP route wins even though peer address is lower
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
        assert_eq!(best_path_cmp(&b, &a), Ordering::Greater);
    }

    #[test]
    fn ebgp_ibgp_same_both_ebgp_falls_through() {
        let a = base_route(Ipv4Addr::new(1, 0, 0, 1));
        let b = base_route(Ipv4Addr::new(1, 0, 0, 2));
        // Both eBGP — falls through to the later tiebreakers
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
    }

    #[test]
    fn ordinary_gr_keeps_the_identifier_tie_break_and_ecmp() {
        let mut a = base_route(Ipv4Addr::new(1, 0, 0, 2));
        let mut b = base_route(Ipv4Addr::new(1, 0, 0, 1));
        a.peer_router_id = Ipv4Addr::new(192, 0, 2, 1);
        b.peer_router_id = Ipv4Addr::new(192, 0, 2, 2);
        for stale in [false, true] {
            a.is_stale = stale;
            assert_eq!(
                best_path_cmp_with_reason(&a, &b),
                (Ordering::Less, BestPathReason::LowerBgpIdentifier)
            );
            assert!(multipath_equal(&a, &b, false));
        }
        a.is_stale = false;
        a.status.set_llgr_stale(true);
        assert!(!multipath_equal(&a, &b, true));
    }

    #[test]
    fn ordinary_gr_keeps_local_pref() {
        let mut a = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 1)), 200);
        a.is_stale = true;
        let b = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 2)), 100);
        assert_eq!(
            best_path_cmp_with_reason(&a, &b),
            (Ordering::Less, BestPathReason::HigherLocalPref)
        );
    }

    #[test]
    fn igp_beats_incomplete() {
        let a = with_origin(base_route(Ipv4Addr::new(1, 0, 0, 1)), Origin::Igp);
        let b = with_origin(base_route(Ipv4Addr::new(1, 0, 0, 2)), Origin::Incomplete);
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
        assert_eq!(best_path_cmp(&b, &a), Ordering::Greater);
    }

    fn with_cluster_list(mut r: Route, ids: Vec<Ipv4Addr>) -> Route {
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.retain(|a| !matches!(a, PathAttribute::ClusterList(_)));
        });
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.push(PathAttribute::ClusterList(ids));
        });
        r
    }

    fn with_originator_id(mut r: Route, id: Ipv4Addr) -> Route {
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.retain(|a| !matches!(a, PathAttribute::OriginatorId(_)));
        });
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.push(PathAttribute::OriginatorId(id));
        });
        r
    }

    #[test]
    fn shorter_cluster_list_wins() {
        // One route reflected along two paths: the shared ORIGINATOR_ID
        // ties step 5.5, so CLUSTER_LIST is the first step to differ.
        let originator = Ipv4Addr::new(10, 0, 0, 9);
        let a = with_cluster_list(
            with_originator_id(base_route(Ipv4Addr::new(1, 0, 0, 2)), originator),
            vec![Ipv4Addr::new(10, 0, 0, 1)],
        );
        let b = with_cluster_list(
            with_originator_id(base_route(Ipv4Addr::new(1, 0, 0, 1)), originator),
            vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)],
        );
        // a has shorter CLUSTER_LIST, wins despite higher peer address
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
        assert_eq!(best_path_cmp(&b, &a), Ordering::Greater);
    }

    #[test]
    fn lower_originator_id_wins() {
        let a = with_originator_id(
            base_route(Ipv4Addr::new(1, 0, 0, 2)),
            Ipv4Addr::new(10, 0, 0, 1),
        );
        let b = with_originator_id(
            base_route(Ipv4Addr::new(1, 0, 0, 1)),
            Ipv4Addr::new(10, 0, 0, 2),
        );
        // a has lower ORIGINATOR_ID, wins despite higher peer address
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
        assert_eq!(best_path_cmp(&b, &a), Ordering::Greater);
    }

    fn with_router_id(mut r: Route, id: Ipv4Addr) -> Route {
        r.peer_router_id = id;
        r
    }

    /// Two neighbors that share one IPv6 link-local address on different
    /// interfaces, equal on every attribute and without Add-Path, order by
    /// interface name (bytewise) after the equal address, in every
    /// comparator and whichever was allocated first. Before the scoped
    /// tie-break they compared `Equal`, so the candidate order picked the
    /// winner. Two paths from one of them still order by path id.
    #[test]
    fn same_link_local_address_on_two_interfaces_orders_by_interface_name() {
        for names in [["eth1", "eth0"], ["eth0", "eth1"]] {
            let handles = names.map(|name| {
                PeerId::allocate(crate::PeerEndpoint::new(
                    "fe80::1".parse().unwrap(),
                    Some(name),
                    None,
                ))
            });
            let on = |name: &str| {
                let mut route = base_route(Ipv4Addr::new(1, 0, 0, 1));
                route.peer = handles[names.iter().position(|n| *n == name).unwrap()];
                route
            };
            let (eth0, eth1) = (on("eth0"), on("eth1"));
            assert_eq!(best_path_cmp(&eth0, &eth1), Ordering::Less);
            assert_eq!(best_path_cmp(&eth1, &eth0), Ordering::Greater);
            assert_eq!(
                best_path_cmp_orr(&eth0, &eth1, Some(10), Some(10)),
                Ordering::Less
            );
            assert_eq!(
                best_path_cmp_with_reason(&eth0, &eth1),
                (Ordering::Less, BestPathReason::LowerPeerAddress)
            );
            assert_eq!(
                best_path_cmp_orr_with_reason(&eth1, &eth0, Some(10), Some(10)),
                (Ordering::Greater, BestPathReason::LowerPeerAddress)
            );
            let mut eth0_second = eth0.clone();
            eth0_second.path_id = 7;
            assert_eq!(
                best_path_cmp_with_reason(&eth0, &eth0_second),
                (Ordering::Less, BestPathReason::LowerPathId)
            );
            // The interface decides even against a lower path id.
            assert_eq!(best_path_cmp(&eth0_second, &eth1), Ordering::Less);
            for handle in handles {
                assert!(handle.release());
            }
        }
    }

    /// Two live handles on one endpoint compare equal at the endpoint step,
    /// then order by the immutable handle after the path identifier. ECMP
    /// grouping deliberately stays independent of that final tie-break.
    #[test]
    fn two_handles_on_one_endpoint_order_by_handle_and_stay_ecmp() {
        let endpoint = crate::PeerEndpoint::new("192.0.2.7".parse().unwrap(), None, None);
        let old = PeerId::allocate(endpoint.clone());
        let new = PeerId::allocate(endpoint);
        let (lower, higher) = if old < new { (old, new) } else { (new, old) };
        let mut a = base_route(Ipv4Addr::new(1, 0, 0, 1));
        a.peer = lower;
        let mut b = a.clone();
        b.peer = higher;
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
        assert_eq!(
            best_path_cmp_with_reason(&a, &b),
            (Ordering::Less, BestPathReason::LowerPeerAddress)
        );
        assert_eq!(
            best_path_cmp_orr_with_reason(&b, &a, Some(10), Some(10)),
            (Ordering::Greater, BestPathReason::LowerPeerAddress)
        );
        let (lx, ly) = lower.handle_parts();
        let (hx, hy) = higher.handle_parts();
        assert_eq!(
            best_path_reason_detail(BestPathReason::LowerPeerAddress, &a, &b),
            format!("peer 192.0.2.7 handle {lx}.{ly} < {hx}.{hy} (handle tie-break)")
        );
        assert!(multipath_equal(&a, &b, false));
        assert!(multipath_equal(&b, &a, true));

        let mut path_9 = a.clone();
        path_9.path_id = 9;
        let mut path_7 = b.clone();
        path_7.path_id = 7;
        assert_eq!(
            best_path_cmp_with_reason(&path_9, &path_7),
            (Ordering::Greater, BestPathReason::LowerPathId)
        );
        assert!(old.release() && new.release());
    }

    /// RFC 4456 §9 orders the identifier comparison before `CLUSTER_LIST`
    /// length: the lower `ORIGINATOR_ID` wins despite a longer list.
    #[test]
    fn originator_id_beats_shorter_cluster_list() {
        let a = with_originator_id(
            with_cluster_list(
                base_route(Ipv4Addr::new(1, 0, 0, 1)),
                vec![Ipv4Addr::new(10, 0, 0, 1)],
            ),
            Ipv4Addr::new(10, 0, 0, 99),
        );
        let b = with_originator_id(
            with_cluster_list(
                base_route(Ipv4Addr::new(1, 0, 0, 1)),
                vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)],
            ),
            Ipv4Addr::new(10, 0, 0, 1),
        );
        assert_eq!(
            best_path_cmp_with_reason(&a, &b),
            (Ordering::Greater, BestPathReason::LowerOriginatorId)
        );
        assert_eq!(best_path_cmp(&b, &a), Ordering::Less);
    }

    /// RFC 4271 §9.1.2.2 step (f): the lower BGP Identifier of the
    /// advertising peer decides before the peer address does.
    #[test]
    fn lower_bgp_identifier_beats_peer_address() {
        let a = with_router_id(
            base_route(Ipv4Addr::new(10, 0, 0, 2)),
            Ipv4Addr::new(1, 1, 1, 1),
        );
        let b = with_router_id(
            base_route(Ipv4Addr::new(10, 0, 0, 1)),
            Ipv4Addr::new(2, 2, 2, 2),
        );
        assert_eq!(
            best_path_cmp_with_reason(&a, &b),
            (Ordering::Less, BestPathReason::LowerBgpIdentifier)
        );
        assert_eq!(
            best_path_cmp_with_reason(&b, &a),
            (Ordering::Greater, BestPathReason::LowerBgpIdentifier)
        );
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
        assert_eq!(best_path_cmp(&b, &a), Ordering::Greater);
    }

    /// RFC 4456 §9: `ORIGINATOR_ID` substitutes for the BGP Identifier on
    /// the route that carries it; the other side keeps its peer's.
    #[test]
    fn originator_id_compares_against_peer_router_id_when_one_side_absent() {
        let x = with_originator_id(
            with_router_id(
                base_route(Ipv4Addr::new(10, 0, 0, 1)),
                Ipv4Addr::new(5, 5, 5, 5),
            ),
            Ipv4Addr::new(3, 3, 3, 3),
        );
        let y = with_router_id(
            base_route(Ipv4Addr::new(10, 0, 0, 2)),
            Ipv4Addr::new(1, 1, 1, 1),
        );
        // y's peer identifier 1.1.1.1 < x's ORIGINATOR_ID 3.3.3.3, despite
        // x's lower peer address.
        assert_eq!(
            best_path_cmp_with_reason(&x, &y),
            (Ordering::Greater, BestPathReason::LowerBgpIdentifier)
        );
        assert_eq!(
            best_path_cmp_with_reason(&y, &x),
            (Ordering::Less, BestPathReason::LowerBgpIdentifier)
        );
        assert_eq!(best_path_cmp(&x, &y), Ordering::Greater);
    }

    /// Step (f) precedes `CLUSTER_LIST` length: the lower effective
    /// identifier wins even with the longer list.
    #[test]
    fn lower_bgp_identifier_beats_shorter_cluster_list() {
        let a = with_cluster_list(
            with_router_id(
                base_route(Ipv4Addr::new(10, 0, 0, 2)),
                Ipv4Addr::new(1, 1, 1, 1),
            ),
            vec![Ipv4Addr::new(10, 0, 0, 100), Ipv4Addr::new(10, 0, 0, 200)],
        );
        let b = with_cluster_list(
            with_router_id(
                base_route(Ipv4Addr::new(10, 0, 0, 1)),
                Ipv4Addr::new(2, 2, 2, 2),
            ),
            vec![Ipv4Addr::new(10, 0, 0, 100)],
        );
        assert_eq!(
            best_path_cmp_with_reason(&a, &b),
            (Ordering::Less, BestPathReason::LowerBgpIdentifier)
        );
        assert_eq!(best_path_cmp(&b, &a), Ordering::Greater);
    }

    /// Locally originated routes have no advertising speaker and no BGP
    /// Identifier: step (f) ranks them ahead of a session-learned route,
    /// even one carrying `ORIGINATOR_ID`, a shorter `CLUSTER_LIST` and a
    /// lower peer address.
    #[test]
    fn local_route_ranks_first_at_bgp_identifier_step() {
        let local = with_cluster_list(
            with_local(base_route(Ipv4Addr::new(10, 0, 0, 2))),
            vec![Ipv4Addr::new(10, 0, 0, 100)],
        );
        let learned = with_ibgp(with_originator_id(
            with_router_id(
                base_route(Ipv4Addr::new(10, 0, 0, 1)),
                Ipv4Addr::new(1, 1, 1, 1),
            ),
            Ipv4Addr::new(1, 1, 1, 1),
        ));
        assert_eq!(
            effective_bgp_identifier(
                local.origin_type,
                local.originator_id(),
                local.peer_router_id
            ),
            None
        );
        let reason = BestPathReason::LowerBgpIdentifier;
        assert_eq!(
            best_path_cmp_with_reason(&local, &learned),
            (Ordering::Less, reason)
        );
        assert_eq!(
            best_path_cmp_with_reason(&learned, &local),
            (Ordering::Greater, reason)
        );
        assert_eq!(
            best_path_reason_detail(reason, &local, &learned),
            "bgp_identifier local < 1.1.1.1"
        );
        // Two locally originated routes tie at the step.
        let other_local = with_local(base_route(Ipv4Addr::new(10, 0, 0, 3)));
        assert_eq!(
            best_path_cmp_with_reason(&other_local, &local),
            (Ordering::Less, BestPathReason::ShorterClusterList)
        );
    }

    /// Regression: a locally originated route once had no key at step
    /// (f), so it tied two iBGP routes that the step itself ordered and the
    /// comparator was intransitive (`a < b`, `b < c`, `a > c`). A `min_by`
    /// fold over the three then chose a different best path for each
    /// iteration order. Local now ranks ahead of both at that step.
    #[test]
    fn local_route_identifier_step_is_transitive() {
        let ibgp = |peer: u8, id: u8| {
            with_ibgp(with_router_id(
                base_route(Ipv4Addr::new(192, 0, 2, peer)),
                Ipv4Addr::new(10, 0, 0, id),
            ))
        };
        let a = ibgp(1, 3);
        let b = with_local(with_router_id(
            base_route(Ipv4Addr::new(192, 0, 2, 2)),
            Ipv4Addr::new(10, 0, 0, 2),
        ));
        let c = ibgp(3, 1);

        // The winner's peer for each of the six iteration orders.
        let winners: Vec<PeerId> = [
            [&a, &b, &c],
            [&a, &c, &b],
            [&b, &a, &c],
            [&b, &c, &a],
            [&c, &a, &b],
            [&c, &b, &a],
        ]
        .into_iter()
        .map(|order| {
            let best = order.into_iter().min_by(|x, y| best_path_cmp(x, y));
            best.unwrap().peer
        })
        .collect();
        assert_eq!(winners, vec![b.peer; 6]);
        for (x, y) in [(&b, &a), (&b, &c), (&c, &a)] {
            assert_eq!(
                best_path_cmp_with_reason(x, y),
                (Ordering::Less, BestPathReason::LowerBgpIdentifier)
            );
            assert_eq!(best_path_cmp(y, x), Ordering::Greater);
        }
    }

    // Synthetic mixed snapshots: these pairs cannot result from validating
    // one prefix against one VRP table. Preserve the legacy total order.
    #[test]
    fn rpki_valid_beats_not_found() {
        let mut a = base_route(Ipv4Addr::new(1, 0, 0, 1));
        a.validation_state = RpkiValidation::Valid;
        let b = base_route(Ipv4Addr::new(1, 0, 0, 2)); // NotFound (default)
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
    }

    #[test]
    fn rpki_not_found_beats_invalid() {
        let a = base_route(Ipv4Addr::new(1, 0, 0, 1)); // NotFound (default)
        let mut b = base_route(Ipv4Addr::new(1, 0, 0, 2));
        b.validation_state = RpkiValidation::Invalid;
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
    }

    #[test]
    fn rpki_valid_beats_invalid() {
        let mut a = base_route(Ipv4Addr::new(1, 0, 0, 1));
        a.validation_state = RpkiValidation::Valid;
        let mut b = base_route(Ipv4Addr::new(1, 0, 0, 2));
        b.validation_state = RpkiValidation::Invalid;
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
    }

    #[test]
    fn rpki_tie_falls_through_to_local_pref() {
        // Both Valid — should fall through to LOCAL_PREF
        let mut a = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 1)), 200);
        a.validation_state = RpkiValidation::Valid;
        let mut b = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 2)), 100);
        b.validation_state = RpkiValidation::Valid;
        // a has higher LP → a wins
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
    }

    #[test]
    fn rpki_beats_local_pref() {
        let mut a = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 1)), 50);
        a.validation_state = RpkiValidation::Valid;
        let mut b = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 2)), 200);
        b.validation_state = RpkiValidation::Invalid;
        assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
    }

    #[test]
    fn llgr_demotion_precedes_rpki() {
        // LLGR demotion (step 0) takes precedence over RPKI (step 0.5)
        let mut a = base_route(Ipv4Addr::new(1, 0, 0, 1));
        a.validation_state = RpkiValidation::Valid;
        a.status.set_llgr_stale(true);
        let mut b = base_route(Ipv4Addr::new(1, 0, 0, 2));
        b.validation_state = RpkiValidation::Invalid;
        b.is_stale = false;
        // b is non-stale → b wins despite Invalid RPKI
        assert_eq!(best_path_cmp(&a, &b), Ordering::Greater);
    }

    // --- direct ASPA / stale-tier ordering + reason-vs-ordering guards ---

    #[test]
    fn aspa_ordering_valid_unknown_invalid() {
        let unknown = base_route(Ipv4Addr::new(1, 0, 0, 1));
        let mut valid = unknown.clone();
        valid.aspa_state = AspaValidation::Valid;
        assert_eq!(best_path_cmp(&valid, &unknown), Ordering::Equal);
        assert_eq!(
            best_path_cmp_with_reason(&valid, &unknown).0,
            Ordering::Equal
        );

        // Invalid loses at step 0.7 even with a higher LOCAL_PREF.
        let mut invalid = with_local_pref(unknown.clone(), 200);
        invalid.aspa_state = AspaValidation::Invalid;
        for preferred in [&unknown, &valid] {
            assert_eq!(best_path_cmp(preferred, &invalid), Ordering::Less);
            assert_eq!(
                best_path_cmp_with_reason(preferred, &invalid),
                (Ordering::Less, BestPathReason::AspaPreference)
            );
        }
    }

    #[test]
    fn aspa_parity_allows_ecmp_without_admitting_invalid_siblings() {
        let mut best = base_route(Ipv4Addr::new(1, 0, 0, 1));
        best.aspa_state = AspaValidation::Valid;
        let mut sibling = base_route(Ipv4Addr::new(1, 0, 0, 2));
        assert!(multipath_equal(&best, &sibling, false));
        assert_eq!(
            multipath_eligibility(&best, &sibling),
            MultipathEligibility::Eligible
        );
        sibling.aspa_state = AspaValidation::Invalid;
        assert!(!multipath_equal(&best, &sibling, true));
        assert_eq!(
            multipath_eligibility(&best, &sibling),
            MultipathEligibility::None
        );
    }

    #[test]
    fn stale_tier_fresh_gr_llgr() {
        // GR is metadata; LLGR changes preference.
        let fresh = base_route(Ipv4Addr::new(1, 0, 0, 1));
        let mut gr = base_route(Ipv4Addr::new(1, 0, 0, 1));
        gr.is_stale = true;
        let mut llgr = base_route(Ipv4Addr::new(1, 0, 0, 1));
        llgr.status.set_llgr_stale(true);
        assert_eq!(best_path_cmp(&fresh, &gr), Ordering::Equal);
        assert_eq!(best_path_cmp(&gr, &llgr), Ordering::Less);
        assert_eq!(best_path_cmp(&fresh, &llgr), Ordering::Less);
    }

    fn ibgp(mut r: Route) -> Route {
        r.origin_type = RouteOrigin::Ibgp;
        r
    }

    /// ASPA does not apply to iBGP (draft-ietf-sidrops-aspa-verification-34
    /// §6.2), so every iBGP-learned route carries `Unknown` by construction,
    /// not for lack of attestation. That non-verdict must not outrank the
    /// operator's `LOCAL_PREF`: a border router has to follow the iBGP exit the
    /// operator preferred instead of its own ASPA-Valid eBGP path. The same
    /// holds for a locally injected route.
    #[test]
    fn aspa_unknown_from_ibgp_or_local_origin_does_not_override_local_pref() {
        let mut ebgp_valid = base_route(Ipv4Addr::new(1, 0, 0, 1));
        ebgp_valid.aspa_state = AspaValidation::Valid;
        let ibgp_preferred = with_local_pref(ibgp(base_route(Ipv4Addr::new(1, 0, 0, 2))), 200);
        assert_eq!(ibgp_preferred.aspa_state, AspaValidation::Unknown);
        assert_eq!(best_path_cmp(&ibgp_preferred, &ebgp_valid), Ordering::Less);
        let (order, reason) = best_path_cmp_with_reason(&ibgp_preferred, &ebgp_valid);
        assert_eq!(
            best_path_reason_detail(reason, &ibgp_preferred, &ebgp_valid),
            "local_pref 200 > 100"
        );
        assert_eq!(
            (order, reason),
            (Ordering::Less, BestPathReason::HigherLocalPref),
            "an ASPA-Valid eBGP path beat a LOCAL_PREF 200 iBGP path"
        );

        let mut local = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 3)), 200);
        local.origin_type = RouteOrigin::Local;
        assert_eq!(best_path_cmp(&local, &ebgp_valid), Ordering::Less);
        assert_eq!(
            best_path_cmp_with_reason(&local, &ebgp_valid),
            (Ordering::Less, BestPathReason::HigherLocalPref),
            "an ASPA-Valid eBGP path beat a LOCAL_PREF 200 local route"
        );
    }

    /// A route that arrived carrying `LLGR_STALE` (tagged by an upstream
    /// helper), with the local `is_llgr_stale` flag clear.
    fn received_llgr_stale(mut r: Route) -> Route {
        AttrSet::edit(&mut r.attributes, |attrs| {
            attrs.push(PathAttribute::Communities(vec![
                0xFDE9_0064, // 65001:100
                rustbgpd_wire::COMMUNITY_LLGR_STALE,
            ]));
        });
        r
    }

    fn v6(mut r: Route, last: u16) -> Route {
        let peer = std::net::Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, last);
        r.prefix = Prefix::V6(rustbgpd_wire::Ipv6Prefix::new(
            std::net::Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, 0),
            48,
        ));
        r.peer = PeerId::from_addr(IpAddr::V6(peer));
        r.next_hop = IpAddr::V6(peer);
        r
    }

    /// RFC 9494 §4.3/§4.4: a received route carrying `LLGR_STALE` is least
    /// preferred even though it is locally fresh — a fresh untagged
    /// alternative wins despite a lower `LOCAL_PREF`. IPv4 and IPv6.
    #[test]
    fn received_llgr_stale_community_is_least_preferred() {
        let tagged_v4 = received_llgr_stale(ibgp(with_local_pref(
            base_route(Ipv4Addr::new(1, 0, 0, 1)),
            200,
        )));
        let fresh_v4 = ibgp(with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 2)), 100));
        let pairs = [
            (tagged_v4.clone(), fresh_v4.clone()),
            (v6(tagged_v4, 1), v6(fresh_v4, 2)),
        ];
        for (tagged, fresh) in pairs {
            assert!(!tagged.status.is_llgr_stale() && !tagged.is_stale);
            assert_eq!(best_path_cmp(&fresh, &tagged), Ordering::Less);
            assert_eq!(best_path_cmp(&tagged, &fresh), Ordering::Greater);
            assert_eq!(
                best_path_cmp_with_reason(&tagged, &fresh),
                (Ordering::Greater, BestPathReason::LlgrStaleCommunity)
            );
            assert_eq!(
                best_path_cmp_with_reason(&fresh, &tagged),
                (Ordering::Less, BestPathReason::LlgrStaleCommunity)
            );
            assert!(!multipath_equal(&fresh, &tagged, true));
        }
    }

    /// Received `LLGR_STALE` ranks below a locally GR-stale route too:
    /// least preferred is below every route that is not also least
    /// preferred (§4.4).
    #[test]
    fn received_llgr_stale_ranks_below_gr_stale() {
        let tagged = received_llgr_stale(ibgp(with_local_pref(
            base_route(Ipv4Addr::new(1, 0, 0, 1)),
            200,
        )));
        let mut gr = ibgp(with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 2)), 100));
        gr.is_stale = true;
        assert_eq!(best_path_cmp(&gr, &tagged), Ordering::Less);
        assert_eq!(
            best_path_cmp_with_reason(&gr, &tagged),
            (Ordering::Less, BestPathReason::LlgrStaleCommunity)
        );
        assert_eq!(
            best_path_reason_detail(BestPathReason::LlgrStaleCommunity, &gr, &tagged),
            "stale_tier gr_stale vs llgr_stale (received LLGR_STALE community)"
        );

        // A locally LLGR-stale loser keeps the local-state reason.
        let mut local = ibgp(with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 1)), 200));
        local.status.set_llgr_stale(true);
        assert_eq!(
            best_path_cmp_with_reason(&gr, &local),
            (Ordering::Less, BestPathReason::StalePreference)
        );
    }

    /// A loser that is locally GR-stale AND carries a received
    /// `LLGR_STALE` is tier 2 only because of the community, so the
    /// community is the reported cause, not the local GR state.
    #[test]
    fn gr_stale_route_with_received_llgr_stale_reports_the_community() {
        let fresh = ibgp(with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 1)), 100));
        let mut both = received_llgr_stale(ibgp(with_local_pref(
            base_route(Ipv4Addr::new(1, 0, 0, 2)),
            200,
        )));
        both.is_stale = true;
        assert_eq!(
            best_path_cmp_with_reason(&fresh, &both),
            (Ordering::Less, BestPathReason::LlgrStaleCommunity)
        );
        assert_eq!(
            best_path_cmp_with_reason(&both, &fresh),
            (Ordering::Greater, BestPathReason::LlgrStaleCommunity)
        );
        assert_eq!(
            best_path_reason_detail(BestPathReason::LlgrStaleCommunity, &fresh, &both),
            "stale_tier fresh vs llgr_stale (received LLGR_STALE community)"
        );
    }

    /// §4.4 boundary: two least-preferred routes fall back to normal
    /// tie-breaking — both received-tagged, and one received-tagged
    /// against one locally LLGR-stale.
    #[test]
    fn two_least_preferred_routes_tie_break_normally() {
        let p1 = Ipv4Addr::new(1, 0, 0, 1);
        let p2 = Ipv4Addr::new(1, 0, 0, 2);
        let high = received_llgr_stale(ibgp(with_local_pref(base_route(p1), 200)));
        let low = received_llgr_stale(ibgp(with_local_pref(base_route(p2), 100)));
        assert_eq!(
            best_path_cmp_with_reason(&high, &low),
            (Ordering::Less, BestPathReason::HigherLocalPref)
        );

        // Locally LLGR-stale (flag only, isolating the flag from the
        // community it normally carries) versus received-tagged.
        for (local_lp, received_lp, winner_is_local) in [(200, 100, true), (100, 200, false)] {
            let mut local = ibgp(with_local_pref(base_route(p1), local_lp));
            local.status.set_llgr_stale(true);
            let received = received_llgr_stale(ibgp(with_local_pref(base_route(p2), received_lp)));
            let expected = if winner_is_local {
                Ordering::Less
            } else {
                Ordering::Greater
            };
            assert_eq!(
                best_path_cmp_with_reason(&local, &received),
                (expected, BestPathReason::HigherLocalPref)
            );
            assert_eq!(best_path_cmp(&local, &received), expected);
        }
    }

    #[expect(
        clippy::too_many_lines,
        reason = "the table intentionally exercises every decisive reason in one agreement loop"
    )]
    #[test]
    fn with_reason_ordering_matches_plain_cmp_at_every_step() {
        // best_path_cmp_with_reason(..).0 must equal best_path_cmp(..) at
        // every decisive ladder step, and report the right reason. Guards
        // against the two (currently hand-maintained) ladders drifting.
        let p1 = Ipv4Addr::new(1, 0, 0, 1);
        let p2 = Ipv4Addr::new(1, 0, 0, 2);

        let mut stale_a = base_route(p1);
        stale_a.status.set_llgr_stale(true);
        let mut rpki_a = base_route(p1);
        rpki_a.validation_state = RpkiValidation::Invalid;
        let mut aspa_a = base_route(p1);
        aspa_a.aspa_state = AspaValidation::Invalid;
        let mut ebgp_b = base_route(p2);
        ebgp_b.origin_type = RouteOrigin::Ibgp;

        // One decisive pair per ladder step.
        let cases: Vec<(&str, Route, Route, BestPathReason)> = vec![
            (
                "stale",
                stale_a,
                base_route(p2),
                BestPathReason::StalePreference,
            ),
            (
                "llgr_stale_community",
                received_llgr_stale(base_route(p1)),
                base_route(p2),
                BestPathReason::LlgrStaleCommunity,
            ),
            (
                "rpki",
                rpki_a,
                base_route(p2),
                BestPathReason::RpkiPreference,
            ),
            (
                "aspa",
                aspa_a,
                base_route(p2),
                BestPathReason::AspaPreference,
            ),
            (
                "local_pref",
                with_local_pref(base_route(p1), 50),
                with_local_pref(base_route(p2), 200),
                BestPathReason::HigherLocalPref,
            ),
            (
                "as_path",
                with_as_path(base_route(p1), vec![65001, 65002]),
                with_as_path(base_route(p2), vec![65001]),
                BestPathReason::ShorterAsPath,
            ),
            (
                "origin",
                with_origin(base_route(p1), Origin::Egp),
                with_origin(base_route(p2), Origin::Igp),
                BestPathReason::LowerOrigin,
            ),
            (
                "med",
                with_med(base_route(p1), 100),
                with_med(base_route(p2), 50),
                BestPathReason::LowerMed,
            ),
            ("ebgp", base_route(p1), ebgp_b, BestPathReason::EbgpOverIbgp),
            (
                // A shared ORIGINATOR_ID ties step 5.5 so CLUSTER_LIST decides.
                "cluster",
                with_cluster_list(
                    with_originator_id(base_route(p1), Ipv4Addr::new(10, 0, 0, 9)),
                    vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)],
                ),
                with_cluster_list(
                    with_originator_id(base_route(p2), Ipv4Addr::new(10, 0, 0, 9)),
                    vec![Ipv4Addr::new(10, 0, 0, 1)],
                ),
                BestPathReason::ShorterClusterList,
            ),
            (
                "originator",
                with_originator_id(base_route(p1), Ipv4Addr::new(10, 0, 0, 9)),
                with_originator_id(base_route(p2), Ipv4Addr::new(10, 0, 0, 1)),
                BestPathReason::LowerOriginatorId,
            ),
            (
                "bgp_identifier",
                with_router_id(base_route(p1), Ipv4Addr::new(2, 2, 2, 2)),
                with_router_id(base_route(p2), Ipv4Addr::new(1, 1, 1, 1)),
                BestPathReason::LowerBgpIdentifier,
            ),
            (
                // Equal peer BGP Identifiers so step (f) ties and the
                // peer address is the deciding step.
                "peer",
                with_router_id(base_route(p1), Ipv4Addr::new(9, 9, 9, 9)),
                with_router_id(base_route(p2), Ipv4Addr::new(9, 9, 9, 9)),
                BestPathReason::LowerPeerAddress,
            ),
            (
                "path_id",
                {
                    let mut route = base_route(p1);
                    route.path_id = 9;
                    route
                },
                {
                    let mut route = base_route(p1);
                    route.path_id = 7;
                    route
                },
                BestPathReason::LowerPathId,
            ),
        ];

        for (label, a, b, expected) in cases {
            let (ord, reason) = best_path_cmp_with_reason(&a, &b);
            assert_eq!(ord, best_path_cmp(&a, &b), "ordering drift at step {label}");
            assert_eq!(reason, expected, "wrong decisive reason at step {label}");
            let (rev, rev_reason) = best_path_cmp_with_reason(&b, &a);
            assert_eq!(
                rev,
                best_path_cmp(&b, &a),
                "reverse ordering drift at step {label}"
            );
            assert_eq!(rev_reason, expected, "reverse reason drift at step {label}");
        }
    }

    // --- RFC 9107 ORR interior-cost step (best_path_cmp_orr) ---

    #[test]
    fn orr_cost_only_breaks_ties_below_step5() {
        // Steps 0-5 all outrank the ORR interior cost. A higher
        // LOCAL_PREF wins regardless of a worse — or unknown — cost.
        let a = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 1)), 200);
        let b = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 2)), 100);
        assert_eq!(
            best_path_cmp_orr(&a, &b, Some(1000), Some(0)),
            Ordering::Less
        );
        assert_eq!(best_path_cmp_orr(&a, &b, None, Some(0)), Ordering::Less);
        assert_eq!(best_path_cmp_orr(&b, &a, Some(0), None), Ordering::Greater);

        // Step 5 (eBGP over iBGP) also sits above the cost step.
        let ebgp = base_route(Ipv4Addr::new(1, 0, 0, 2));
        let ibgp = with_ibgp(base_route(Ipv4Addr::new(1, 0, 0, 1)));
        assert_eq!(
            best_path_cmp_orr(&ibgp, &ebgp, Some(0), Some(1000)),
            Ordering::Greater
        );
    }

    #[test]
    fn orr_unknown_cost_least_preferred() {
        // RFC 9107 §3.1: an unknown metric-to-next-hop MUST be least
        // preferred — a known cost wins even against a lower peer
        // address (a is the higher-peer route here).
        let a = base_route(Ipv4Addr::new(1, 0, 0, 2));
        let b = base_route(Ipv4Addr::new(1, 0, 0, 1));
        assert_eq!(best_path_cmp_orr(&a, &b, Some(500), None), Ordering::Less);
        assert_eq!(
            best_path_cmp_orr(&b, &a, None, Some(500)),
            Ordering::Greater
        );
        // And among known costs, the lower one wins.
        assert_eq!(best_path_cmp_orr(&a, &b, Some(5), Some(10)), Ordering::Less);
        assert_eq!(
            best_path_cmp_orr(&a, &b, Some(10), Some(5)),
            Ordering::Greater
        );
    }

    #[test]
    fn orr_cost_precedes_same_peer_path_id_identity_tie() {
        let mut lower_path_id = base_route(Ipv4Addr::new(1, 0, 0, 1));
        lower_path_id.path_id = 7;
        let mut higher_path_id = lower_path_id.clone();
        higher_path_id.path_id = 9;

        assert_eq!(
            best_path_cmp_orr(&lower_path_id, &higher_path_id, Some(20), Some(10)),
            Ordering::Greater,
            "ORR interior cost remains a real decision criterion above route identity"
        );
        assert_eq!(
            best_path_cmp_orr_with_reason(&lower_path_id, &higher_path_id, Some(20), Some(10)),
            (Ordering::Greater, BestPathReason::OrrInteriorCost),
            "the explain ladder must put ORR cost above route identity too"
        );
        assert_eq!(
            best_path_cmp_orr(&lower_path_id, &higher_path_id, Some(10), Some(10)),
            Ordering::Less,
            "equal ORR costs fall through to deterministic route identity"
        );
        assert_eq!(
            best_path_cmp_orr_with_reason(&lower_path_id, &higher_path_id, Some(10), Some(10)),
            (Ordering::Less, BestPathReason::LowerPathId)
        );
    }

    #[test]
    fn orr_equal_costs_fall_through_to_cluster_list() {
        // Equal known costs — and both-unknown — fall through to the
        // CLUSTER_LIST step: the shorter list wins despite a's higher
        // peer address.
        // One route reflected along two paths: the shared ORIGINATOR_ID
        // ties step 5.5, so CLUSTER_LIST is the first step to differ.
        let originator = Ipv4Addr::new(10, 0, 0, 9);
        let a = with_cluster_list(
            with_originator_id(base_route(Ipv4Addr::new(1, 0, 0, 2)), originator),
            vec![Ipv4Addr::new(10, 0, 0, 1)],
        );
        let b = with_cluster_list(
            with_originator_id(base_route(Ipv4Addr::new(1, 0, 0, 1)), originator),
            vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)],
        );
        assert_eq!(best_path_cmp_orr(&a, &b, Some(7), Some(7)), Ordering::Less);
        assert_eq!(best_path_cmp_orr(&a, &b, None, None), Ordering::Less);
        // The fall-through outcome matches the plain comparator.
        assert_eq!(best_path_cmp_orr(&a, &b, None, None), best_path_cmp(&a, &b));
    }

    // --- RFC 9107 ORR reason ladder (best_path_cmp_orr_with_reason) ---

    #[test]
    fn orr_with_reason_winner_by_cost_yields_orr_interior_cost() {
        // Attributes tie down to the cost step; the lower cost wins and
        // the decisive reason is OrrInteriorCost with the right detail.
        let a = base_route(Ipv4Addr::new(1, 0, 0, 2));
        let b = base_route(Ipv4Addr::new(1, 0, 0, 1));
        let (ord, reason) = best_path_cmp_orr_with_reason(&a, &b, Some(12), Some(40));
        assert_eq!(ord, Ordering::Less);
        assert_eq!(reason, BestPathReason::OrrInteriorCost);
        assert_eq!(
            orr_interior_cost_detail(Some(12), Some(40)),
            "orr_cost 12 < 40"
        );

        // Known beats unknown (RFC 9107 §3.1).
        let (ord, reason) = best_path_cmp_orr_with_reason(&a, &b, Some(12), None);
        assert_eq!(ord, Ordering::Less);
        assert_eq!(reason, BestPathReason::OrrInteriorCost);
        assert_eq!(
            orr_interior_cost_detail(Some(12), None),
            "orr_cost 12 < unreachable"
        );
        let (ord, reason) = best_path_cmp_orr_with_reason(&a, &b, None, Some(12));
        assert_eq!(ord, Ordering::Greater);
        assert_eq!(reason, BestPathReason::OrrInteriorCost);
        assert_eq!(
            orr_interior_cost_detail(None, Some(12)),
            "orr_cost unreachable > 12"
        );
    }

    #[test]
    fn orr_with_reason_cost_tie_falls_through_to_next_step() {
        // Equal (and both-unknown) costs fall through to CLUSTER_LIST —
        // the same next step the plain ladder would use.
        // One route reflected along two paths: the shared ORIGINATOR_ID
        // ties step 5.5, so CLUSTER_LIST is the first step to differ.
        let originator = Ipv4Addr::new(10, 0, 0, 9);
        let a = with_cluster_list(
            with_originator_id(base_route(Ipv4Addr::new(1, 0, 0, 2)), originator),
            vec![Ipv4Addr::new(10, 0, 0, 1)],
        );
        let b = with_cluster_list(
            with_originator_id(base_route(Ipv4Addr::new(1, 0, 0, 1)), originator),
            vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)],
        );
        let (ord, reason) = best_path_cmp_orr_with_reason(&a, &b, Some(7), Some(7));
        assert_eq!(ord, Ordering::Less);
        assert_eq!(reason, BestPathReason::ShorterClusterList);
        let (ord, reason) = best_path_cmp_orr_with_reason(&a, &b, None, None);
        assert_eq!(ord, Ordering::Less);
        assert_eq!(reason, BestPathReason::ShorterClusterList);
    }

    #[test]
    fn orr_with_reason_steps_above_cost_still_decide() {
        // A step above 5.3 (LOCAL_PREF) outranks even a wildly better
        // cost, and the reason names that step.
        let a = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 1)), 200);
        let b = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 2)), 100);
        let (ord, reason) = best_path_cmp_orr_with_reason(&a, &b, Some(1000), Some(0));
        assert_eq!(ord, Ordering::Less);
        assert_eq!(reason, BestPathReason::HigherLocalPref);
    }

    #[test]
    fn orr_with_reason_ordering_matches_cmp_orr() {
        // Drift guard: the composed reason ladder must agree with the
        // hot-path ORR comparator at every cost combination over pairs
        // that tie above, at, and below the cost step.
        let pairs = [
            (
                base_route(Ipv4Addr::new(1, 0, 0, 1)),
                base_route(Ipv4Addr::new(1, 0, 0, 2)),
            ),
            (
                with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 1)), 200),
                with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 2)), 100),
            ),
            // A shared ORIGINATOR_ID keeps step 5.5 tied so CLUSTER_LIST decides.
            (
                with_cluster_list(
                    with_originator_id(
                        base_route(Ipv4Addr::new(1, 0, 0, 2)),
                        Ipv4Addr::new(10, 0, 0, 9),
                    ),
                    vec![Ipv4Addr::new(10, 0, 0, 1)],
                ),
                with_cluster_list(
                    with_originator_id(
                        base_route(Ipv4Addr::new(1, 0, 0, 1)),
                        Ipv4Addr::new(10, 0, 0, 9),
                    ),
                    vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)],
                ),
            ),
        ];
        let costs = [None, Some(0_u64), Some(7), Some(1000)];
        for (a, b) in &pairs {
            for &ca in &costs {
                for &cb in &costs {
                    let (ord, _) = best_path_cmp_orr_with_reason(a, b, ca, cb);
                    assert_eq!(ord, best_path_cmp_orr(a, b, ca, cb));
                    let (rev, _) = best_path_cmp_orr_with_reason(b, a, cb, ca);
                    assert_eq!(rev, best_path_cmp_orr(b, a, cb, ca));
                }
            }
        }
    }

    // --- best_path_reason_detail (explain-only compared-values render) ---

    #[test]
    fn reason_detail_renders_compared_values_per_step() {
        let p1 = Ipv4Addr::new(1, 0, 0, 1);
        let p2 = Ipv4Addr::new(1, 0, 0, 2);

        let mut stale = base_route(p1);
        stale.status.set_llgr_stale(true);
        assert_eq!(
            best_path_reason_detail(BestPathReason::StalePreference, &stale, &base_route(p2)),
            "stale_tier llgr_stale vs fresh"
        );

        let mut rpki = base_route(p1);
        rpki.validation_state = RpkiValidation::Invalid;
        assert_eq!(
            best_path_reason_detail(BestPathReason::RpkiPreference, &rpki, &base_route(p2)),
            "rpki invalid vs not_found"
        );

        let mut aspa = base_route(p1);
        aspa.aspa_state = AspaValidation::Invalid;
        assert_eq!(
            best_path_reason_detail(BestPathReason::AspaPreference, &aspa, &base_route(p2)),
            "aspa invalid vs unknown"
        );

        assert_eq!(
            best_path_reason_detail(
                BestPathReason::HigherLocalPref,
                &with_local_pref(base_route(p1), 100),
                &with_local_pref(base_route(p2), 200),
            ),
            "local_pref 100 < 200"
        );

        assert_eq!(
            best_path_reason_detail(
                BestPathReason::ShorterAsPath,
                &with_as_path(base_route(p1), vec![65001, 65002, 65003]),
                &with_as_path(base_route(p2), vec![65001]),
            ),
            "as_path_len 3 > 1"
        );

        assert_eq!(
            best_path_reason_detail(
                BestPathReason::LowerOrigin,
                &with_origin(base_route(p1), Origin::Incomplete),
                &with_origin(base_route(p2), Origin::Igp),
            ),
            "origin incomplete vs igp"
        );

        assert_eq!(
            best_path_reason_detail(
                BestPathReason::LowerMed,
                &with_med(base_route(p1), 100),
                &with_med(base_route(p2), 50),
            ),
            "med 100 > 50"
        );

        assert_eq!(
            best_path_reason_detail(
                BestPathReason::EbgpOverIbgp,
                &with_ibgp(base_route(p1)),
                &base_route(p2),
            ),
            "ibgp vs ebgp"
        );

        assert_eq!(
            best_path_reason_detail(
                BestPathReason::ShorterClusterList,
                &with_cluster_list(
                    base_route(p1),
                    vec![Ipv4Addr::new(10, 0, 0, 1), Ipv4Addr::new(10, 0, 0, 2)],
                ),
                &with_cluster_list(base_route(p2), vec![Ipv4Addr::new(10, 0, 0, 1)]),
            ),
            "cluster_list_len 2 > 1"
        );

        assert_eq!(
            best_path_reason_detail(
                BestPathReason::LowerOriginatorId,
                &with_originator_id(base_route(p1), Ipv4Addr::new(10, 0, 0, 9)),
                &with_originator_id(base_route(p2), Ipv4Addr::new(10, 0, 0, 1)),
            ),
            "originator_id 10.0.0.9 > 10.0.0.1"
        );

        assert_eq!(
            best_path_reason_detail(
                BestPathReason::LowerPeerAddress,
                &base_route(p2),
                &base_route(p1)
            ),
            "peer 1.0.0.2 > 1.0.0.1"
        );

        let mut path_9 = base_route(p1);
        path_9.path_id = 9;
        let mut path_7 = path_9.clone();
        path_7.path_id = 7;
        assert_eq!(
            best_path_reason_detail(BestPathReason::LowerPathId, &path_9, &path_7),
            "path_id 9 > 7"
        );
    }

    /// Step (f) detail renders the effective identifiers: the peer's BGP
    /// Identifier, or `ORIGINATOR_ID` where RFC 4456 §9 substitutes it.
    #[test]
    fn reason_detail_distinguishes_local_from_ibgp() {
        let external = base_route(Ipv4Addr::new(192, 0, 2, 1));
        let mut local = with_local(base_route(Ipv4Addr::new(192, 0, 2, 2)));
        local.peer = PeerId::LOCAL;
        local.peer_router_id = Ipv4Addr::UNSPECIFIED;
        let (order, reason) = best_path_cmp_with_reason(&external, &local);
        assert_eq!(order, Ordering::Less);
        assert_eq!(reason, BestPathReason::EbgpOverIbgp);
        assert_eq!(
            best_path_reason_detail(reason, &external, &local),
            "ebgp vs local"
        );
        assert_eq!(
            best_path_reason_detail(reason, &local, &external),
            "local vs ebgp"
        );
    }

    #[test]
    fn reason_detail_renders_effective_bgp_identifiers() {
        let p1 = Ipv4Addr::new(1, 0, 0, 1);
        let p2 = Ipv4Addr::new(1, 0, 0, 2);
        assert_eq!(
            best_path_reason_detail(
                BestPathReason::LowerBgpIdentifier,
                &with_router_id(base_route(p1), Ipv4Addr::new(2, 2, 2, 2)),
                &with_router_id(base_route(p2), Ipv4Addr::new(1, 1, 1, 1)),
            ),
            "bgp_identifier 2.2.2.2 > 1.1.1.1"
        );
        assert_eq!(
            best_path_reason_detail(
                BestPathReason::LowerBgpIdentifier,
                &with_originator_id(base_route(p1), Ipv4Addr::new(3, 3, 3, 3)),
                &with_router_id(base_route(p2), Ipv4Addr::new(1, 1, 1, 1)),
            ),
            "bgp_identifier 3.3.3.3 > 1.1.1.1"
        );
    }

    #[test]
    fn reason_detail_missing_med_renders_as_zero() {
        // Always-compare MED treats an absent MED as 0
        // (matching `Route::med()`); the detail must show that, so an
        // operator sees why a MED-less path beat a MED-carrying one.
        let no_med = base_route(Ipv4Addr::new(1, 0, 0, 1));
        let med50 = with_med(base_route(Ipv4Addr::new(1, 0, 0, 2)), 50);
        // The MED-less route wins (0 < 50) under always-compare.
        assert_eq!(best_path_cmp(&no_med, &med50), Ordering::Less);
        let (_, reason) = best_path_cmp_with_reason(&no_med, &med50);
        assert_eq!(reason, BestPathReason::LowerMed);
        assert_eq!(
            best_path_reason_detail(reason, &no_med, &med50),
            "med 0 < 50"
        );
    }

    // --- multipath_eligibility (explain-only ECMP-cut classification) ---

    #[test]
    fn multipath_eligibility_strict_relax_and_none() {
        // Co-equal paths differing only on peer/next-hop: strict-eligible.
        let best = base_route(Ipv4Addr::new(1, 0, 0, 1));
        let sibling = base_route(Ipv4Addr::new(1, 0, 0, 2));
        assert_eq!(
            multipath_eligibility(&best, &sibling),
            MultipathEligibility::Eligible
        );

        // Equal AS_PATH length, different ASNs: groups only with relax.
        let best = with_as_path(base_route(Ipv4Addr::new(1, 0, 0, 1)), vec![65001, 65010]);
        let relax_only = with_as_path(base_route(Ipv4Addr::new(1, 0, 0, 2)), vec![65001, 65020]);
        assert_eq!(
            multipath_eligibility(&best, &relax_only),
            MultipathEligibility::RelaxOnly
        );

        // LOCAL_PREF difference disqualifies under both modes.
        let best = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 1)), 200);
        let worse = with_local_pref(base_route(Ipv4Addr::new(1, 0, 0, 2)), 100);
        assert_eq!(
            multipath_eligibility(&best, &worse),
            MultipathEligibility::None
        );

        // eBGP/iBGP class mixing never groups.
        let ebgp = base_route(Ipv4Addr::new(1, 0, 0, 1));
        let ibgp = with_ibgp(base_route(Ipv4Addr::new(1, 0, 0, 2)));
        assert_eq!(
            multipath_eligibility(&ebgp, &ibgp),
            MultipathEligibility::None
        );
    }

    #[test]
    fn multipath_eligibility_display_labels() {
        assert_eq!(MultipathEligibility::None.to_string(), "none");
        assert_eq!(MultipathEligibility::Eligible.to_string(), "eligible");
        assert_eq!(MultipathEligibility::RelaxOnly.to_string(), "relax_only");
    }

    // --- ADR-0068 link_bandwidth_weights ---

    #[test]
    fn link_bw_weights_disabled_is_all_equal() {
        let bws = [Some(40e9), Some(10e9)];
        assert_eq!(link_bandwidth_weights(false, &bws), vec![1, 1]);
    }

    #[test]
    fn link_bw_weights_proportional_when_all_present() {
        // 40G / 20G / 10G → max 40G maps to 256, the rest scale by ratio.
        let bws = [Some(40e9), Some(20e9), Some(10e9)];
        assert_eq!(link_bandwidth_weights(true, &bws), vec![256, 128, 64]);
    }

    #[test]
    fn link_bw_weights_all_or_nothing_on_missing() {
        // One path without a Link Bandwidth community ⇒ whole group equal-cost.
        let bws = [Some(40e9), None, Some(10e9)];
        assert_eq!(link_bandwidth_weights(true, &bws), vec![1, 1, 1]);
    }

    #[test]
    fn link_bw_weights_reject_non_finite_and_non_positive() {
        assert_eq!(
            link_bandwidth_weights(true, &[Some(10e9), Some(f32::NAN)]),
            vec![1, 1]
        );
        assert_eq!(
            link_bandwidth_weights(true, &[Some(10e9), Some(f32::INFINITY)]),
            vec![1, 1]
        );
        assert_eq!(
            link_bandwidth_weights(true, &[Some(10e9), Some(0.0)]),
            vec![1, 1]
        );
        assert_eq!(
            link_bandwidth_weights(true, &[Some(10e9), Some(-5.0)]),
            vec![1, 1]
        );
    }

    #[test]
    fn link_bw_weights_equal_bandwidth_is_uniform() {
        // Equal bandwidth ⇒ equal (max) weight; ratio 1:1 distributes evenly.
        assert_eq!(
            link_bandwidth_weights(true, &[Some(10e9), Some(10e9)]),
            vec![256, 256]
        );
    }

    #[test]
    fn link_bw_weights_clamps_extreme_ratio_to_one() {
        // A bandwidth ratio beyond 256:1 saturates the low end at weight 1.
        assert_eq!(
            link_bandwidth_weights(true, &[Some(1e12), Some(1.0)]),
            vec![256, 1]
        );
    }

    #[test]
    fn link_bw_weights_empty_input() {
        assert_eq!(link_bandwidth_weights(true, &[]), Vec::<u16>::new());
    }
}

#[cfg(test)]
mod proptests {
    use crate::PeerId;
    use std::net::{IpAddr, Ipv4Addr};

    use proptest::prelude::*;
    use rustbgpd_wire::{AsPath, AsPathSegment, Ipv4Prefix, Origin, PathAttribute, Prefix};

    use super::with_validation::{best_path_cmp, best_path_cmp_orr, best_path_cmp_with_reason};
    use super::*;
    use crate::attr_set::AttrSet;
    use crate::route::{Route, RouteOrigin};

    fn arb_origin() -> impl Strategy<Value = Origin> {
        prop_oneof![
            Just(Origin::Igp),
            Just(Origin::Egp),
            Just(Origin::Incomplete),
        ]
    }

    fn arb_route_origin() -> impl Strategy<Value = RouteOrigin> {
        prop_oneof![
            Just(RouteOrigin::Ebgp),
            Just(RouteOrigin::Ibgp),
            Just(RouteOrigin::Local),
        ]
    }

    /// The `peer_router_id` a route of this origin can actually carry: the
    /// BGP Identifier of the advertising peer for a session-learned route,
    /// the `0.0.0.0` injection sentinel for a locally originated one.
    /// Pairing a session origin with the sentinel manufactures a route the
    /// daemon never builds, and with it best-path outcomes that cannot occur.
    fn peer_router_id_for(origin_type: RouteOrigin, octet: u8) -> Ipv4Addr {
        match origin_type {
            RouteOrigin::Local => Ipv4Addr::UNSPECIFIED,
            RouteOrigin::Ebgp | RouteOrigin::Ibgp => Ipv4Addr::new(192, 0, 2, octet),
        }
    }

    fn arb_stale_tier() -> impl Strategy<Value = (bool, bool)> {
        // (is_stale, is_llgr_stale): fresh, GR-stale, LLGR-stale.
        prop_oneof![
            Just((false, false)),
            Just((true, false)),
            Just((false, true)),
        ]
    }

    fn arb_rpki() -> impl Strategy<Value = rustbgpd_wire::RpkiValidation> {
        use rustbgpd_wire::RpkiValidation as V;
        prop_oneof![Just(V::Valid), Just(V::NotFound), Just(V::Invalid)]
    }

    fn arb_aspa() -> impl Strategy<Value = rustbgpd_wire::AspaValidation> {
        use rustbgpd_wire::AspaValidation as V;
        prop_oneof![Just(V::Valid), Just(V::Unknown), Just(V::Invalid)]
    }

    fn arb_route() -> impl Strategy<Value = Route> {
        (
            1u8..=4,                                   // peer last octet
            0u32..=500,                                // local_pref
            prop::collection::vec(1u32..=65535, 0..5), // as_path ASNs
            arb_origin(),
            0u32..=1000,                   // MED
            (arb_route_origin(), 1u8..=4), // origin_type + peer BGP Identifier octet
            proptest::option::of(1u8..=4), // originator_id last octet
            0u8..=3,                       // cluster_list length
            arb_stale_tier(),
            arb_rpki(),
            arb_aspa(),
        )
            .prop_map(
                |(
                    peer_oct,
                    lp,
                    asns,
                    origin,
                    med,
                    (origin_type, rid_oct),
                    oid_oct,
                    cl_len,
                    (is_stale, is_llgr_stale),
                    validation_state,
                    aspa_state,
                )| {
                    let peer = Ipv4Addr::new(10, 0, 0, peer_oct);
                    let mut attributes = vec![
                        PathAttribute::LocalPref(lp),
                        PathAttribute::AsPath(AsPath {
                            segments: if asns.is_empty() {
                                vec![]
                            } else {
                                vec![AsPathSegment::AsSequence(asns)]
                            },
                        }),
                        PathAttribute::Origin(origin),
                        PathAttribute::Med(med),
                    ];
                    if let Some(oct) = oid_oct {
                        attributes.push(PathAttribute::OriginatorId(Ipv4Addr::new(10, 0, 0, oct)));
                    }
                    if cl_len > 0 {
                        let ids: Vec<Ipv4Addr> =
                            (1..=cl_len).map(|i| Ipv4Addr::new(10, 0, i, 1)).collect();
                        attributes.push(PathAttribute::ClusterList(ids));
                    }
                    Route {
                        prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24)),
                        next_hop: IpAddr::V4(peer),
                        link_local_next_hop: None,
                        next_hop_scope: None,
                        peer: PeerId::from_addr(IpAddr::V4(peer)),
                        attributes: AttrSet::new(attributes),
                        received_at: crate::route::ReceivedAt::now(),
                        origin_type,
                        peer_router_id: peer_router_id_for(origin_type, rid_oct),
                        is_stale,
                        status: (is_llgr_stale).into(),
                        path_id: 0,
                        validation_state,
                        aspa_state,
                        received_as_path: None,
                        aspa_context: crate::route::AspaContextId::DEFAULT,
                    }
                },
            )
    }

    /// Rebuild `b` so it ties `a` on every criterion *above* step 5.5, so
    /// the tail of the decision chain — effective BGP Identifier,
    /// `CLUSTER_LIST` length, peer address, inbound Add-Path identifier —
    /// is actually reached.
    ///
    /// Two independent [`arb_route`] draws essentially never agree on
    /// `LOCAL_PREF` *and* MED *and* the four categorical states, so under
    /// `arb_route()` alone a property over the tail decides nothing: every
    /// pair is settled by step 4 or earlier. Here `b` inherits `a`'s stale
    /// tier, RPKI and ASPA states, `LOCAL_PREF`, `AS_PATH`, `ORIGIN` and
    /// MED, takes `origin_type` (which must be in `a`'s step 5 class), and
    /// keeps its own independently drawn `ORIGINATOR_ID`, `CLUSTER_LIST`,
    /// peer address, peer BGP Identifier and path ID.
    fn tie_above_identifier(
        a: &Route,
        mut b: Route,
        origin_type: RouteOrigin,
        rid_oct: u8,
        path_id: u32,
    ) -> Route {
        debug_assert_eq!(
            origin_type == RouteOrigin::Ebgp,
            a.origin_type == RouteOrigin::Ebgp
        );
        let is_tail = |attr: &PathAttribute| {
            matches!(
                attr,
                PathAttribute::OriginatorId(_) | PathAttribute::ClusterList(_)
            )
        };
        let mut attributes: Vec<PathAttribute> = a
            .attributes
            .iter()
            .filter(|at| !is_tail(at))
            .cloned()
            .collect();
        attributes.extend(b.attributes.iter().filter(|at| is_tail(at)).cloned());
        b.attributes = AttrSet::new(attributes);
        b.is_stale = a.is_stale;
        b.status.set_llgr_stale(a.status.is_llgr_stale());
        b.validation_state = a.validation_state;
        b.aspa_state = a.aspa_state;
        b.origin_type = origin_type;
        b.peer_router_id = peer_router_id_for(origin_type, rid_oct);
        b.path_id = path_id;
        b
    }

    /// The shape every locally originated route has in the daemon: the
    /// `0.0.0.0` local peer and injection sentinel, and neither
    /// `ORIGINATOR_ID` nor `CLUSTER_LIST` (injection and the local
    /// originators never set them, and reflection adds them only on
    /// export).
    fn production_local(mut route: Route) -> Route {
        route.origin_type = RouteOrigin::Local;
        route.peer = PeerId::LOCAL;
        route.peer_router_id = Ipv4Addr::UNSPECIFIED;
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.retain(|attr| {
                !matches!(
                    attr,
                    PathAttribute::OriginatorId(_) | PathAttribute::ClusterList(_)
                )
            });
        });
        route
    }

    /// A route pair tied above step 5.5, both of `a`'s origin class.
    fn arb_tie_biased_pair() -> impl Strategy<Value = (Route, Route)> {
        (arb_route(), arb_route(), 1u8..=4, 0u32..=2).prop_map(|(a, b, rid_oct, path_id)| {
            let b = tie_above_identifier(&a, b, a.origin_type, rid_oct, path_id);
            (a, b)
        })
    }

    /// A route drawn for [`arb_tie_biased_triple`]: an origin that ties
    /// with anything but eBGP at step 5 (iBGP or Local), its peer BGP
    /// Identifier octet and path ID, and whether a Local draw takes the
    /// daemon's [`production_local`] shape instead of an arbitrary peer
    /// and tail.
    fn arb_tail_member() -> impl Strategy<Value = (Route, RouteOrigin, u8, u32, bool)> {
        (
            arb_route(),
            prop_oneof![Just(RouteOrigin::Ibgp), Just(RouteOrigin::Local)],
            1u8..=4,
            0u32..=2,
            any::<bool>(),
        )
    }

    /// Three routes tied above step 5.5: all eBGP when `a` is, otherwise
    /// any mix of iBGP and locally originated routes (both non-eBGP, so
    /// step 5 ties them), with Local routes in both the production and
    /// arbitrary shapes.
    fn arb_tie_biased_triple() -> impl Strategy<Value = (Route, Route, Route)> {
        (
            arb_route(),
            arb_tail_member(),
            arb_tail_member(),
            any::<bool>(),
        )
            .prop_map(|(a, b, c, a_production)| {
                let a = if a.origin_type == RouteOrigin::Local && a_production {
                    production_local(a)
                } else {
                    a
                };
                let member = |(route, origin, rid_oct, path_id, production)| {
                    let origin = if a.origin_type == RouteOrigin::Ebgp {
                        RouteOrigin::Ebgp
                    } else {
                        origin
                    };
                    let route = tie_above_identifier(&a, route, origin, rid_oct, path_id);
                    if origin == RouteOrigin::Local && production {
                        production_local(route)
                    } else {
                        route
                    }
                };
                let (b, c) = (member(b), member(c));
                (a, b, c)
            })
    }

    /// Verbatim fixture copy of `best_path_cmp` as it stood BEFORE the
    /// `cmp_chain` refactor (the ORR arc) — the oracle for
    /// `best_path_cmp_matches_legacy_without_identifier_or_path_id_ties`.
    /// Do not "fix" or refactor
    /// this copy; its value is that it never changes.
    /// Frozen copy of the stale rank the oracle was written against: local
    /// GR/LLGR flags only. The live [`stale_rank`] also ranks a received
    /// `LLGR_STALE` community (RFC 9494 §4.3/§4.4); the oracle must not
    /// absorb that rule, so the differential proptests exclude such routes.
    fn legacy_stale_rank(route: &Route) -> u8 {
        if route.status.is_llgr_stale() {
            2
        } else {
            u8::from(route.is_stale)
        }
    }

    /// The legacy oracle's domain excludes a received `LLGR_STALE`; the
    /// dedicated `received_llgr_stale_*` tests cover that tier.
    fn carries_llgr_stale(route: &Route) -> bool {
        route.communities().contains(&COMMUNITY_LLGR_STALE)
    }

    /// Part of the frozen oracle.
    fn rpki_preference(v: RpkiValidation) -> u8 {
        match v {
            RpkiValidation::Valid => 2,
            RpkiValidation::NotFound => 1,
            RpkiValidation::Invalid => 0,
        }
    }

    /// Part of the frozen oracle.
    fn aspa_preference(v: AspaValidation) -> bool {
        v != AspaValidation::Invalid
    }

    fn legacy_best_path_cmp(a: &Route, b: &Route) -> Ordering {
        let cmp = legacy_stale_rank(a).cmp(&legacy_stale_rank(b));
        if cmp != Ordering::Equal {
            return cmp;
        }
        let cmp = rpki_preference(b.validation_state).cmp(&rpki_preference(a.validation_state));
        if cmp != Ordering::Equal {
            return cmp;
        }
        let cmp = aspa_preference(b.aspa_state).cmp(&aspa_preference(a.aspa_state));
        if cmp != Ordering::Equal {
            return cmp;
        }
        let cmp = b.local_pref().cmp(&a.local_pref());
        if cmp != Ordering::Equal {
            return cmp;
        }
        let a_len = a.as_path().map_or(0, AsPath::len);
        let b_len = b.as_path().map_or(0, AsPath::len);
        let cmp = a_len.cmp(&b_len);
        if cmp != Ordering::Equal {
            return cmp;
        }
        let cmp = a.origin().cmp(&b.origin());
        if cmp != Ordering::Equal {
            return cmp;
        }
        let cmp = a.med().cmp(&b.med());
        if cmp != Ordering::Equal {
            return cmp;
        }
        let cmp = b.is_ebgp().cmp(&a.is_ebgp());
        if cmp != Ordering::Equal {
            return cmp;
        }
        let cmp = a.cluster_list().len().cmp(&b.cluster_list().len());
        if cmp != Ordering::Equal {
            return cmp;
        }
        if let (Some(a_oid), Some(b_oid)) = (a.originator_id(), b.originator_id()) {
            let cmp = a_oid.cmp(&b_oid);
            if cmp != Ordering::Equal {
                return cmp;
            }
        }
        a.peer.cmp(&b.peer)
    }

    #[test]
    fn tied_criteria_use_current_identifier_order_not_legacy_cluster_order() {
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24);
        // Exercise both substituted identifiers, a mixed pair, and two
        // advertising-peer identifiers with every earlier criterion tied.
        for (originator_a, originator_b) in [(true, true), (true, false), (false, false)] {
            let mut a =
                crate::test_support::make_route_with_lp(prefix, Ipv4Addr::new(192, 0, 2, 2), 100);
            let mut b =
                crate::test_support::make_route_with_lp(prefix, Ipv4Addr::new(192, 0, 2, 1), 100);
            a.peer_router_id = Ipv4Addr::new(10, 0, 0, 1);
            b.peer_router_id = Ipv4Addr::new(10, 0, 0, 2);
            for (route, substitute, cluster_len) in
                [(&mut a, originator_a, 2), (&mut b, originator_b, 1)]
            {
                if substitute {
                    AttrSet::edit(&mut route.attributes, |attrs| {
                        attrs.push(PathAttribute::OriginatorId(route.peer_router_id));
                    });
                }
                AttrSet::edit(&mut route.attributes, |attrs| {
                    attrs.push(PathAttribute::ClusterList(vec![
                        Ipv4Addr::new(10, 0, 0, 9);
                        cluster_len
                    ]));
                });
            }
            assert_eq!(legacy_best_path_cmp(&a, &b), Ordering::Greater);
            assert_eq!(best_path_cmp(&a, &b), Ordering::Less);
            assert_eq!(best_path_cmp(&b, &a), Ordering::Greater);
            let reason = if originator_a && originator_b {
                BestPathReason::LowerOriginatorId
            } else {
                BestPathReason::LowerBgpIdentifier
            };
            assert_eq!(best_path_cmp_with_reason(&a, &b), (Ordering::Less, reason));
            assert_eq!(
                best_path_cmp_with_reason(&b, &a),
                (Ordering::Greater, reason)
            );
        }
    }

    proptest! {
            /// The historical oracle predates effective BGP Identifier ordering
            /// and the Add-Path identity tie. Compare only their common domain:
            /// no `ORIGINATOR_ID`, equal peer identifiers, and equal path IDs.
            /// Other attributes (including `CLUSTER_LIST`) remain randomized.
            #[test]
            fn best_path_cmp_matches_legacy_without_identifier_or_path_id_ties(
                mut a in arb_route(), mut b in arb_route()
            ) {
                for route in [&mut a, &mut b] {
                    AttrSet::edit(&mut route.attributes, |attrs| {
     attrs.retain(|attr| !matches!(attr, PathAttribute::OriginatorId(_)));
    });
                    route.peer_router_id = Ipv4Addr::new(192, 0, 2, 1);
                    route.path_id = 0;
                }
                prop_assume!(!carries_llgr_stale(&a) && !carries_llgr_stale(&b));
                // The frozen comparator demotes GR; compare its normal-rank
                // equivalents without changing the live inputs.
                let actual = best_path_cmp(&a, &b);
                a.is_stale = false;
                b.is_stale = false;
                prop_assert_eq!(actual, legacy_best_path_cmp(&a, &b));
            }

            /// The same equivalence over pairs that tie down to the tail, so
            /// `CLUSTER_LIST` length and peer address genuinely decide. The
            /// broad draw above never gets that far: independently drawn pairs
            /// are settled by the stale tier, the RPKI or ASPA state, or
            /// `LOCAL_PREF`, and sampling found none reaching past `AS_PATH`.
            #[test]
            fn best_path_cmp_matches_legacy_on_tie_biased_pairs(
                (mut a, mut b) in arb_tie_biased_pair()
            ) {
                for route in [&mut a, &mut b] {
                    AttrSet::edit(&mut route.attributes, |attrs| {
     attrs.retain(|attr| !matches!(attr, PathAttribute::OriginatorId(_)));
    });
                    route.peer_router_id = Ipv4Addr::new(192, 0, 2, 1);
                    route.path_id = 0;
                }
                prop_assume!(!carries_llgr_stale(&a) && !carries_llgr_stale(&b));
                // The frozen comparator demotes GR; compare its normal-rank
                // equivalents without changing the live inputs.
                let actual = best_path_cmp(&a, &b);
                a.is_stale = false;
                b.is_stale = false;
                prop_assert_eq!(actual, legacy_best_path_cmp(&a, &b));
            }

            /// The two hand-maintained ladders must agree on the steps the
            /// legacy oracle cannot police: the effective BGP Identifier
            /// (step 5.5) and the Add-Path identifier tie, neither of which
            /// exists in the frozen fixture. Tie-biased pairs keep their own
            /// identifiers and path IDs, so both steps decide here.
            #[test]
            fn with_reason_agrees_with_plain_cmp_on_tie_biased_pairs(
                (a, b) in arb_tie_biased_pair()
            ) {
                let (ord, _) = best_path_cmp_with_reason(&a, &b);
                prop_assert_eq!(ord, best_path_cmp(&a, &b));
            }

            /// With both costs unknown the ORR comparator degenerates to
            /// the standard chain — the both-None fall-through is total.
            #[test]
            fn orr_both_unknown_matches_plain_cmp(a in arb_route(), b in arb_route()) {
                prop_assert_eq!(best_path_cmp_orr(&a, &b, None, None), best_path_cmp(&a, &b));
            }

            /// The explain-only ladder (`best_path_cmp_with_reason`) must
            /// agree with the hot-path comparator on arbitrary inputs —
            /// the randomized counterpart of the per-step agreement matrix
            /// in `with_reason_ordering_matches_plain_cmp_at_every_step`.
            #[test]
            fn with_reason_agrees_with_plain_cmp(a in arb_route(), b in arb_route()) {
                let (ord, _) = best_path_cmp_with_reason(&a, &b);
                prop_assert_eq!(ord, best_path_cmp(&a, &b));
            }

            #[test]
            fn antisymmetry(a in arb_route(), b in arb_route()) {
                let ab = best_path_cmp(&a, &b);
                let ba = best_path_cmp(&b, &a);
                prop_assert_eq!(ab, ba.reverse());
            }

            #[test]
            fn transitivity(a in arb_route(), b in arb_route(), c in arb_route()) {
                use std::cmp::Ordering::*;
                let ab = best_path_cmp(&a, &b);
                let bc = best_path_cmp(&b, &c);
                let ac = best_path_cmp(&a, &c);
                if ab == Less && bc == Less {
                    prop_assert_eq!(ac, Less);
                }
                if ab == Greater && bc == Greater {
                    prop_assert_eq!(ac, Greater);
                }
            }

            /// `transitivity` over the chain's tail. The broad draw above
            /// never ties three routes down to step 5.5, so it cannot see an
            /// intransitive tiebreaker; these triples always get there, with
            /// locally originated routes mixed among iBGP routes.
            #[test]
            fn transitivity_on_tie_biased_triples((a, b, c) in arb_tie_biased_triple()) {
                use std::cmp::Ordering::*;
                for (x, y, z) in [(&a, &b, &c), (&a, &c, &b), (&b, &a, &c)] {
                    let xy = best_path_cmp(x, y);
                    let yz = best_path_cmp(y, z);
                    let xz = best_path_cmp(x, z);
                    if xy != Greater && yz != Greater {
                        let expected = if xy == Equal && yz == Equal { Equal } else { Less };
                        prop_assert_eq!(xz, expected, "{:?} {:?}", xy, yz);
                    }
                    if xy != Less && yz != Less {
                        let expected = if xy == Equal && yz == Equal { Equal } else { Greater };
                        prop_assert_eq!(xz, expected, "{:?} {:?}", xy, yz);
                    }
                }
            }

            /// For a prefix in `[[networks]]` both local routes, configured and
            /// injected, win over a received one whatever the other attributes
            /// say. Between themselves the other steps decide.
            #[test]
            fn local_routes_of_a_listed_prefix_win(
                (a, b, mut received) in prop_oneof![
                    (arb_route(), arb_route(), arb_route()),
                    arb_tie_biased_triple(),
                ],
                down: bool,
                costs in any::<[Option<u64>; 2]>(),
            ) {
                let unlisted = [(a, crate::route::CONFIGURED_PATH_ID), (b, 0)].map(|(route, id)| {
                    let mut route = production_local(route);
                    route.path_id = id;
                    route
                });
                let listed = unlisted.clone().map(|mut route| {
                    route.status.set_listed(true);
                    route
                });
                received.status.set_next_hop_down(down);
                let reason = if down {
                    BestPathReason::NextHopUnreachable
                } else {
                    BestPathReason::ConfiguredNetwork
                };
                let [x, y] = costs;
                for ranking in [ValidationRanking::Off, ValidationRanking::On] {
                    prop_assert_eq!(
                        super::best_path_cmp_with_reason(&listed[0], &listed[1], ranking),
                        super::best_path_cmp_with_reason(&unlisted[0], &unlisted[1], ranking)
                    );
                    for local in &listed {
                        prop_assert_eq!(super::best_path_cmp(local, &received, ranking), Ordering::Less);
                        prop_assert_eq!(super::best_path_cmp(&received, local, ranking), Ordering::Greater);
                        prop_assert_eq!(
                            super::best_path_cmp_orr(local, &received, x, y, ranking),
                            Ordering::Less
                        );
                        prop_assert_eq!(
                            super::best_path_cmp_orr_with_reason(local, &received, x, y, ranking),
                            (Ordering::Less, reason)
                        );
                        prop_assert!(!super::multipath_equal(local, &received, true, ranking));
                    }
                }
            }

            /// The default ranks two paths exactly as the full ladder ranks them
            /// when no cache said anything about either: same order, same
            /// reason, same multipath group.
            #[test]
            fn off_ranks_like_paths_without_a_validation_state(
                (a, b) in prop_oneof![(arb_route(), arb_route()), arb_tie_biased_pair()],
                states in any::<[u8; 4]>(),
                costs in any::<[Option<u64>; 2]>(),
                relax: bool,
            ) {
                use ValidationRanking::{Off, On};
                let unvalidated = |route: &Route| Route {
                    validation_state: RpkiValidation::NotFound,
                    aspa_state: AspaValidation::Unknown,
                    ..route.clone()
                };
                let validated = |route: &Route, rpki: u8, aspa: u8| Route {
                    validation_state: [RpkiValidation::Valid, RpkiValidation::NotFound, RpkiValidation::Invalid]
                        [usize::from(rpki % 3)],
                    aspa_state: [AspaValidation::Valid, AspaValidation::Unknown, AspaValidation::Invalid]
                        [usize::from(aspa % 3)],
                    ..route.clone()
                };
                let (ua, ub) = (unvalidated(&a), unvalidated(&b));
                let a = validated(&a, states[0], states[1]);
                let b = validated(&b, states[2], states[3]);
                prop_assert_eq!(super::best_path_cmp(&a, &b, Off), super::best_path_cmp(&ua, &ub, On));
                prop_assert_eq!(
                    super::best_path_cmp_with_reason(&a, &b, Off),
                    super::best_path_cmp_with_reason(&ua, &ub, On)
                );
                prop_assert_eq!(
                    super::best_path_cmp_orr_with_reason(&a, &b, costs[0], costs[1], Off),
                    super::best_path_cmp_orr_with_reason(&ua, &ub, costs[0], costs[1], On)
                );
                prop_assert_eq!(
                    super::multipath_eligibility(&a, &b, Off),
                    super::multipath_eligibility(&ua, &ub, On)
                );
                prop_assert_eq!(
                    super::multipath_equal(&a, &b, relax, Off),
                    super::multipath_equal(&ua, &ub, relax, On)
                );
            }

            /// Every locally originated route the daemon builds ranks ahead of
            /// every session-learned route it ties above step 5.5 — with or
            /// without an identifier key for Local, since its empty
            /// `CLUSTER_LIST` and `0.0.0.0` peer already win the later steps.
            #[test]
            fn production_local_route_leads_tied_session_routes(
                (mut session, local) in arb_tie_biased_pair(), rid_oct in 1u8..=4
            ) {
                session.origin_type = RouteOrigin::Ibgp;
                session.peer_router_id = peer_router_id_for(RouteOrigin::Ibgp, rid_oct);
                let local = production_local(local);
                prop_assert_eq!(best_path_cmp(&local, &session), Ordering::Less);
                prop_assert_eq!(best_path_cmp(&session, &local), Ordering::Greater);
            }

            #[test]
            fn totality(a in arb_route(), b in arb_route()) {
                let result = best_path_cmp(&a, &b);
                prop_assert!(matches!(result, std::cmp::Ordering::Less | std::cmp::Ordering::Equal | std::cmp::Ordering::Greater));
            }
        }
}
