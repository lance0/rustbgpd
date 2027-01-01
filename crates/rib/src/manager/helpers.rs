use crate::PeerId;
use std::collections::{BTreeMap, HashMap};
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;

use rustbgpd_policy::RouteFamily;
use rustbgpd_rpki::{AspaInvalidHop, AspaTable, AspaVerificationResult, VrpTable};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_telemetry::metrics::RibPeerSeries;
use rustbgpd_wire::{
    Afi, AspaValidation, LlgrFamily, Prefix, RpkiValidation, Safi, VpnAddressFamily, VpnRouteKey,
};

use crate::route::{BgpLsFamily, RouteOrigin};

/// Sentinel peer for locally-injected routes.
pub(super) const LOCAL_PEER: crate::PeerId = crate::PeerId::LOCAL;

/// Controller RTBH intent may be selected while received routes are incomplete.
pub(super) fn unicast_deferral_exempt(route: &crate::route::Route) -> bool {
    route.peer == LOCAL_PEER
        && (crate::adj_rib_out::is_unicast_host(&route.prefix)
            || route
                .communities()
                .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE))
}

/// How long to wait before retrying distribution to dirty peers.
pub(super) const DIRTY_RESYNC_INTERVAL: std::time::Duration = std::time::Duration::from_secs(1);

/// Per-peer LLGR parameters of the session whose routes are retained,
/// stored when that session ends.
///
/// The entry lasts as long as the retention: a returning peer reads
/// `stale_routes_time` from it, and a second GR-deadline expiry promotes by
/// it. Re-establishment with a staged OPEN context re-derives the entry from
/// the new OPEN and the new session's local `llgr_stale_time`, so a late-EoR
/// promotion never uses the dying session's parameters. A session without
/// LLGR stores an entry too, with zero `local_llgr_stale_time` or
/// `peer_llgr_capable` false; neither allows promotion. The entry is removed
/// when retention ends: End-of-RIB completion, GR or LLGR expiry with
/// nothing left, and `abort_retention`.
#[derive(Clone)]
pub(super) struct LlgrPeerConfig {
    pub(super) peer_llgr_capable: bool,
    pub(super) peer_llgr_families: Vec<LlgrFamily>,
    pub(super) local_llgr_stale_time: u32,
    /// Configured stale-routes-time for use if peer re-establishes during LLGR.
    pub(super) stale_routes_time: u64,
}

impl LlgrPeerConfig {
    /// The `families` that enter the LLGR phase: those in the peer's LLGR
    /// capability with a non-zero Long-Lived Stale Time. A zero LLST means
    /// no LLGR period for the family (RFC 9494 §4.2), so its routes end
    /// with the GR phase instead of being promoted and swept at once.
    pub(super) fn promoted_families(&self, families: &[(Afi, Safi)]) -> Vec<(Afi, Safi)> {
        let mut promoted = families.to_vec();
        promoted.retain(|&family| {
            crate::update::peer_stale_time(&self.peer_llgr_families, family) > Some(0)
        });
        promoted
    }

    /// The `families` whose GR-stale routes survive another restart before
    /// End-of-RIB. RFC 4724 §4.2 deletes them, but RFC 9494 §4.2 forbids
    /// that before the family's Long-Lived Stale Time has run out.
    pub(super) fn kept_across_restarts(&self, families: &[(Afi, Safi)]) -> Vec<(Afi, Safi)> {
        if self.peer_llgr_capable && self.local_llgr_stale_time > 0 {
            self.promoted_families(families)
        } else {
            Vec::new()
        }
    }
}

/// Safe cast from usize to i64 for gauge metrics.
#[expect(
    clippy::cast_possible_wrap,
    reason = "Prometheus gauge values are bounded by in-memory route counts in practice"
)]
pub(super) fn gauge_val(n: usize) -> i64 {
    n as i64
}

/// Canonical family pairs, `[IPv4, IPv6]`, for tables that hold both AFIs.
pub(super) const UNICAST_FAMILIES: [&str; 2] = ["ipv4_unicast", "ipv6_unicast"];
pub(super) const FLOWSPEC_FAMILIES: [&str; 2] = ["ipv4_flowspec", "ipv6_flowspec"];
pub(super) const VPN_FLOWSPEC_FAMILIES: [&str; 2] = ["l3vpn_ipv4_flowspec", "l3vpn_ipv6_flowspec"];
pub(super) const L3VPN_FAMILIES: [&str; 2] = ["l3vpn_ipv4_unicast", "l3vpn_ipv6_unicast"];
pub(super) const LABELED_FAMILIES: [&str; 2] = ["ipv4_labeled_unicast", "ipv6_labeled_unicast"];
/// BGP-LS pair, `[linkstate, linkstate_vpn]`.
pub(super) const LINKSTATE_FAMILIES: [&str; 2] = ["linkstate", "linkstate_vpn"];

/// Publish one `bgp_rib_prefixes` family pair for a peer.
pub(super) fn set_rib_prefixes(
    metrics: &BgpMetrics,
    peer: &str,
    families: [&str; 2],
    counts: [usize; 2],
) {
    for (family, count) in families.into_iter().zip(counts) {
        metrics.set_rib_prefixes(peer, family, gauge_val(count));
    }
}

/// Publish local global and VPN `FlowSpec` counts without another table walk.
pub(super) fn set_local_flowspec_prefixes(metrics: &BgpMetrics, rib: &crate::adj_rib_in::AdjRibIn) {
    let [global, vpn] = rib.flowspec_family_lens();
    let peer = LOCAL_PEER.to_string();
    set_rib_prefixes(metrics, &peer, FLOWSPEC_FAMILIES, global);
    set_rib_prefixes(metrics, &peer, VPN_FLOWSPEC_FAMILIES, vpn);
}

/// Publish one `bgp_rib_prefixes` family pair for a peer through its binding.
pub(super) fn set_bound_rib_prefixes(
    series: &RibPeerSeries,
    families: [&'static str; 2],
    counts: [usize; 2],
) {
    for (family, count) in families.into_iter().zip(counts) {
        series.set_rib_prefixes(family, gauge_val(count));
    }
}

/// Publish one `bgp_rib_adj_out_prefixes` family pair for a peer.
pub(super) fn set_adj_rib_out_prefixes(
    series: &RibPeerSeries,
    families: [&'static str; 2],
    counts: [usize; 2],
) {
    for (family, count) in families.into_iter().zip(counts) {
        series.set_adj_rib_out_prefixes(family, gauge_val(count));
    }
}

/// Publish one `bgp_rib_loc_prefixes` family pair.
pub(super) fn set_loc_rib_prefixes(metrics: &BgpMetrics, families: [&str; 2], counts: [usize; 2]) {
    for (family, count) in families.into_iter().zip(counts) {
        metrics.set_loc_rib_prefixes(family, gauge_val(count));
    }
}

/// A shared row still has to supply the announcing ASN for any member's
/// control prepend. Moving the boundary within a run of that ASN is silent.
fn same_prepend_source(a: &crate::route::Route, b: &crate::route::Route) -> bool {
    use super::distribution::rs_control::announcing_asn;

    a.attributes.export_prepend_len() == b.attributes.export_prepend_len()
        || announcing_asn(a.as_path(), a.attributes.export_prepend_len())
            == announcing_asn(b.as_path(), b.attributes.export_prepend_len())
}

pub(super) fn routes_equal(a: &crate::route::Route, b: &crate::route::Route) -> bool {
    exports_equal(a, b) && same_prepend_source(a, b)
}

/// Compare the finished routes after any per-client control rewrite.
fn exports_equal(a: &crate::route::Route, b: &crate::route::Route) -> bool {
    a.next_hop == b.next_hop
        // A change confined to the IPv6 link-local half of the next-hop
        // (RFC 2545 §3 two-address form) must still re-advertise.
        && a.link_local_next_hop == b.link_local_next_hop
        // Interface scope controls whether a link-local hop can be exported.
        && a.next_hop_scope == b.next_hop_scope
        && a.peer == b.peer
        && a.status.is_llgr_stale() == b.status.is_llgr_stale()
        && (Arc::ptr_eq(&a.attributes, &b.attributes) || a.attributes.same_export(&b.attributes))
}

/// With equal path attributes, only reflected iBGP paths can put the source
/// BGP Identifier on the wire (RFC 4456 section 8).
fn same_reflection(
    target_is_ebgp: bool,
    old: (RouteOrigin, Ipv4Addr),
    new: (RouteOrigin, Ipv4Addr),
    attributes: &crate::attr_set::AttrSet,
) -> bool {
    use crate::route::RouteOrigin::Ibgp;
    target_is_ebgp
        || match (old, new) {
            ((Ibgp, old_id), (Ibgp, new_id)) => {
                old_id == new_id || attributes.summary().originator_id.is_some()
            }
            ((Ibgp, _), _) | (_, (Ibgp, _)) => false,
            _ => true,
        }
}

pub(super) fn routes_equal_for_target(
    old: &crate::route::Route,
    new: &crate::route::Route,
    target_is_ebgp: bool,
) -> bool {
    exports_equal_for_target(old, new, target_is_ebgp) && same_prepend_source(old, new)
}

fn exports_equal_for_target(
    old: &crate::route::Route,
    new: &crate::route::Route,
    target_is_ebgp: bool,
) -> bool {
    exports_equal(old, new)
        && same_reflection(
            target_is_ebgp,
            (old.origin_type, old.peer_router_id),
            (new.origin_type, new.peer_router_id),
            &old.attributes,
        )
}

pub(super) fn unicast_routes_equal(
    a: &crate::route::Route,
    old_action: Option<&rustbgpd_policy::NextHopAction>,
    b: &crate::route::Route,
    new_action: Option<&rustbgpd_policy::NextHopAction>,
) -> bool {
    routes_equal(a, b) && old_action == new_action
}

pub(super) fn unicast_exports_equal(
    a: &crate::route::Route,
    old_action: Option<&rustbgpd_policy::NextHopAction>,
    b: &crate::route::Route,
    new_action: Option<&rustbgpd_policy::NextHopAction>,
) -> bool {
    exports_equal(a, b) && old_action == new_action
}

pub(super) fn unicast_routes_equal_for_profile(
    old: &crate::route::Route,
    old_action: Option<&rustbgpd_policy::NextHopAction>,
    new: &crate::route::Route,
    new_action: Option<&rustbgpd_policy::NextHopAction>,
    target_is_ebgp: bool,
    snapshot: Option<&dyn crate::update::ExactExportSnapshot>,
) -> bool {
    exports_equal_for_target(old, new, target_is_ebgp)
        && (old_action == new_action
            || snapshot.is_some_and(|profile| {
                profile.unicast_next_hop_actions_equal(new, old_action, new_action)
            }))
}

/// EVPN counterpart of [`routes_equal`]. Skip the deep attribute compare
/// when the underlying `Arc<AttrSet>` is the same allocation.
pub(super) fn evpn_routes_equal(
    a: &crate::route::EvpnRibRoute,
    b: &crate::route::EvpnRibRoute,
) -> bool {
    a.next_hop == b.next_hop
        && a.peer == b.peer
        && a.route == b.route
        && a.is_llgr_stale == b.is_llgr_stale
        && (Arc::ptr_eq(&a.attributes, &b.attributes) || a.attributes == b.attributes)
}

pub(super) fn evpn_routes_equal_for_target(
    a: &crate::route::EvpnRibRoute,
    b: &crate::route::EvpnRibRoute,
    target_is_ebgp: bool,
) -> bool {
    evpn_routes_equal(a, b)
        && same_reflection(
            target_is_ebgp,
            (a.origin_type, a.peer_router_id),
            (b.origin_type, b.peer_router_id),
            &a.attributes,
        )
}

/// BGP-LS counterpart of [`routes_equal`]. The opaque NLRI key is supplied by
/// the map key; equality here covers the selected-route metadata and attributes
/// that can change while the opaque route identity stays stable.
pub(super) fn bgpls_routes_equal(
    a: &crate::route::BgpLsRibRoute,
    b: &crate::route::BgpLsRibRoute,
    target_is_ebgp: bool,
) -> bool {
    a.family == b.family
        && a.nlri == b.nlri
        && a.next_hop == b.next_hop
        && a.peer == b.peer
        && a.path_id == b.path_id
        && a.is_llgr_stale == b.is_llgr_stale
        && (Arc::ptr_eq(&a.attributes, &b.attributes) || a.attributes == b.attributes)
        && same_reflection(
            target_is_ebgp,
            (a.origin_type, a.peer_router_id),
            (b.origin_type, b.peer_router_id),
            &a.attributes,
        )
}

/// VPNv4/VPNv6 counterpart of [`routes_equal`]. Unlike BGP-LS, the full NLRI
/// must be compared: the MPLS label stack is route data excluded from the map
/// key, so a same-peer relabel changes `nlri` while the key stays stable —
/// and must still be re-advertised.
pub(super) fn vpn_routes_equal(
    a: &crate::route::VpnRibRoute,
    b: &crate::route::VpnRibRoute,
) -> bool {
    a.nlri == b.nlri
        && a.next_hop == b.next_hop
        // A change confined to the IPv6 link-local half of the next-hop
        // (RFC 4659 two-address form) must still re-advertise (LAN-217).
        && a.link_local_next_hop == b.link_local_next_hop
        // Interface scope controls whether the link-local is exported.
        && a.next_hop_scope == b.next_hop_scope
        && a.peer == b.peer
        && a.path_id == b.path_id
        && a.status.is_llgr_stale() == b.status.is_llgr_stale()
        && (Arc::ptr_eq(&a.attributes, &b.attributes) || a.attributes == b.attributes)
}

pub(super) fn vpn_routes_equal_for_target(
    a: &crate::route::VpnRibRoute,
    b: &crate::route::VpnRibRoute,
    target_is_ebgp: bool,
) -> bool {
    vpn_routes_equal(a, b)
        && same_reflection(
            target_is_ebgp,
            (a.origin_type, a.peer_router_id),
            (b.origin_type, b.peer_router_id),
            &a.attributes,
        )
}

/// Labeled-unicast counterpart of [`routes_equal`]. Like VPN, the full NLRI
/// must be compared: the MPLS label stack is route data excluded from the map
/// key, so a same-peer relabel changes `nlri` while the key stays stable —
/// and must still be re-advertised.
pub(super) fn labeled_routes_equal(
    a: &crate::route::LabeledRibRoute,
    b: &crate::route::LabeledRibRoute,
    target_is_ebgp: bool,
) -> bool {
    a.nlri == b.nlri
        && a.next_hop == b.next_hop
        // A change confined to the IPv6 link-local half of the next-hop
        // (RFC 8950 two-address form) must still re-advertise (LAN-190).
        && a.link_local_next_hop == b.link_local_next_hop
        // Interface scope controls whether the link-local is exported.
        && a.next_hop_scope == b.next_hop_scope
        && a.peer == b.peer
        && a.path_id == b.path_id
        && a.is_llgr_stale == b.is_llgr_stale
        && (Arc::ptr_eq(&a.attributes, &b.attributes) || a.attributes == b.attributes)
        && same_reflection(
            target_is_ebgp,
            (a.origin_type, a.peer_router_id),
            (b.origin_type, b.peer_router_id),
            &a.attributes,
        )
}

/// RT-Constrain counterpart of [`routes_equal`]. Like VPN, the full NLRI is
/// compared even though it is also the map key — cheap (12 bytes) and robust
/// against a future key/data split.
pub(super) fn rtc_routes_equal(
    a: &crate::route::RtcRibRoute,
    b: &crate::route::RtcRibRoute,
    target_is_ebgp: bool,
) -> bool {
    a.nlri == b.nlri
        && a.next_hop == b.next_hop
        && a.peer == b.peer
        && a.path_id == b.path_id
        && a.is_llgr_stale == b.is_llgr_stale
        && (Arc::ptr_eq(&a.attributes, &b.attributes) || a.attributes == b.attributes)
        && same_reflection(
            target_is_ebgp,
            (a.origin_type, a.peer_router_id),
            (b.origin_type, b.peer_router_id),
            &a.attributes,
        )
}

#[must_use]
pub(super) fn prefix_family(prefix: &Prefix) -> (Afi, Safi) {
    match prefix {
        Prefix::V4(_) => (Afi::Ipv4, Safi::Unicast),
        Prefix::V6(_) => (Afi::Ipv6, Safi::Unicast),
    }
}

// ── Typed policy families (LAN-295) ─────────────────────────────────
// Every mapping below starts from typed route knowledge — a RIB key,
// the stored wire AFI, or the NLRI's own address family — never from a
// fabricated/placeholder prefix (the ADR-0077 honest-context rule).

/// A unicast NLRI *is* its prefix, so the prefix's address family is
/// the route's typed family.
#[must_use]
pub(super) fn unicast_route_family(prefix: &Prefix) -> RouteFamily {
    match prefix {
        Prefix::V4(_) => RouteFamily::Ipv4Unicast,
        Prefix::V6(_) => RouteFamily::Ipv6Unicast,
    }
}

/// A labeled-unicast NLRI is a prefix plus a label stack (RFC 8277);
/// the prefix's address family is the route's typed family.
#[must_use]
pub(super) fn labeled_route_family(prefix: &Prefix) -> RouteFamily {
    match prefix {
        Prefix::V4(_) => RouteFamily::Ipv4LabeledUnicast,
        Prefix::V6(_) => RouteFamily::Ipv6LabeledUnicast,
    }
}

/// `VPNv4` vs `VPNv6` from the VPN RIB key's typed inner address family.
#[must_use]
pub(super) fn vpn_route_family(key: &VpnRouteKey) -> RouteFamily {
    match key.prefix.family() {
        VpnAddressFamily::V4 => RouteFamily::Vpnv4,
        VpnAddressFamily::V6 => RouteFamily::Vpnv6,
    }
}

/// BGP-LS vs BGP-LS VPN from the typed RIB key family.
#[must_use]
pub(super) fn bgpls_route_family(family: BgpLsFamily) -> RouteFamily {
    match family {
        BgpLsFamily::LinkState => RouteFamily::BgpLs,
        BgpLsFamily::LinkStateVpn => RouteFamily::BgpLsVpn,
    }
}

#[must_use]
pub(super) fn afi_safi_label(afi: Afi, safi: Safi) -> &'static str {
    // Canonical configuration labels; multicast and impossible pairs (e.g.
    // RT-Constrain is AFI 1 only, RFC 4684 §7) have no configured family.
    rustbgpd_wire::family_label(afi, safi).unwrap_or("unsupported")
}

/// iBGP split-horizon / RFC 4456 reflection logic, extracted as a free
/// function so it can be called when `self.adj_ribs_out` is mutably borrowed.
///
/// RFC 4456 reflection rules (when `cluster_id` is `Some`, i.e. we are an RR):
/// - eBGP-learned or Local routes: never suppress to anyone
/// - iBGP-learned from an RR client: reflect to all (clients + non-clients)
/// - iBGP-learned from a non-client: reflect to clients only
///
/// Standard iBGP split-horizon (no RR): suppress all iBGP-learned routes to iBGP peers.
pub(super) fn should_suppress_ibgp_inner(
    source: PeerId,
    origin_type: crate::route::RouteOrigin,
    target_is_ebgp: bool,
    target_is_rr_client: bool,
    cluster_id: Option<Ipv4Addr>,
    peer_is_rr_client: &HashMap<PeerId, bool>,
) -> bool {
    // eBGP targets never suppressed
    if target_is_ebgp {
        return false;
    }
    // eBGP-learned and Local routes always pass to iBGP peers
    if origin_type != crate::route::RouteOrigin::Ibgp {
        return false;
    }
    // The route is iBGP-learned and the target is iBGP. Without reflection,
    // split horizon suppresses it. A client gets every route, so only a
    // non-client target needs to know whether the source is a client.
    if cluster_id.is_none() {
        return true;
    }
    if target_is_rr_client {
        return false;
    }
    #[cfg(test)]
    super::slice_timing::record_work("rr_source_lookup", 1);
    !peer_is_rr_client.get(&source).copied().unwrap_or(false)
}

/// The covering prefix of a VRP entry: the routes whose RFC 6811 outcome
/// the entry can influence are exactly those contained within it. Coverage
/// is defined by `prefix_len` alone — `max_len` only gates the Valid
/// decision, never coverage. Malformed lengths (beyond the family width)
/// can cover nothing (`VrpTable::new` skips them), so they yield `None`.
pub(super) fn vrp_covering_prefix(entry: &rustbgpd_rpki::VrpEntry) -> Option<Prefix> {
    match entry.prefix {
        IpAddr::V4(addr) if entry.prefix_len <= 32 => Some(Prefix::V4(
            rustbgpd_wire::Ipv4Prefix::new(addr, entry.prefix_len),
        )),
        IpAddr::V6(addr) if entry.prefix_len <= 128 => Some(Prefix::V6(
            rustbgpd_wire::Ipv6Prefix::new(addr, entry.prefix_len),
        )),
        _ => None,
    }
}

/// Validate a route's origin against the VRP table (RFC 6811 §2).
///
/// Uses [`rustbgpd_rpki::rpki_origin`] on the received `AS_PATH`: an absent or
/// empty path validates against `local_as` for iBGP and locally originated
/// routes only; eBGP empty paths and `AS_SET`-final paths use origin `NONE`
/// (`Invalid` if any covering VRP exists, else `NotFound`).
pub(super) fn validate_route_rpki(
    route: &crate::route::Route,
    table: &VrpTable,
    local_as: Option<u32>,
) -> RpkiValidation {
    let own_as = match route.origin_type {
        crate::route::RouteOrigin::Ebgp => None,
        crate::route::RouteOrigin::Ibgp | crate::route::RouteOrigin::Local => local_as,
    };
    let origin = rustbgpd_rpki::rpki_origin(route.validation_as_path(), own_as);
    table.validate_origin(&route.prefix, origin)
}

/// Validate a route's `AS_PATH` against the ASPA table.
///
/// Runs the same role-aware ASPA verification that was used at import time.
/// Returns `Unknown` for iBGP routes or if no `AS_PATH` is present.
///
/// Per `draft-ietf-sidrops-aspa-verification-34` §6.2, ASPA applies only
/// to IPv4/IPv6 unicast. This helper is invoked from unicast-RIB contexts
/// only (distribution and graceful-restart revalidation of unicast
/// routes), so the §6.2 precondition is satisfied by construction. If
/// non-unicast routes are ever routed through this helper, callers must
/// gate via [`rustbgpd_rpki::ValidationSnapshot::validate_aspa`], which carries the
/// explicit family check.
///
/// `contexts` resolves the route's interned session context. A route whose
/// context did not fit the table keeps its stored verdict.
pub(super) fn validate_route_aspa(
    route: &crate::route::Route,
    table: &AspaTable,
    contexts: &crate::route::AspaContexts,
) -> AspaValidation {
    validate_route_aspa_detailed(route, table, contexts).state
}

pub(super) fn validate_route_aspa_detailed(
    route: &crate::route::Route,
    table: &AspaTable,
    contexts: &crate::route::AspaContexts,
) -> AspaVerificationResult {
    if !route.is_ebgp() {
        return AspaVerificationResult {
            state: AspaValidation::Unknown,
            invalid_hop: None,
        };
    }
    let Some(context) = contexts.get(route.aspa_context) else {
        return AspaVerificationResult {
            state: route.aspa_state,
            invalid_hop: None,
        };
    };
    match route.validation_as_path() {
        Some(path) => rustbgpd_rpki::aspa_verify::verify_detailed(path, table, context),
        None => AspaVerificationResult {
            state: AspaValidation::Unknown,
            invalid_hop: None,
        },
    }
}

const MAX_ASPA_INVALID_HOPS: usize = 8;

#[derive(Default)]
pub(super) struct AspaInvalidHopSummary {
    pairs: BTreeMap<AspaInvalidHop, u64>,
    pub(super) routes: u64,
    pub(super) suppressed_routes: u64,
}

impl AspaInvalidHopSummary {
    pub(super) fn observe(&mut self, hop: AspaInvalidHop) {
        self.routes += 1;
        if let Some(count) = self.pairs.get_mut(&hop) {
            *count += 1;
            return;
        }
        if self.pairs.len() < MAX_ASPA_INVALID_HOPS {
            self.pairs.insert(hop, 1);
            return;
        }
        let Some((&largest, _)) = self.pairs.last_key_value() else {
            return;
        };
        if hop < largest {
            self.suppressed_routes += self.pairs.remove(&largest).unwrap_or(0);
            self.pairs.insert(hop, 1);
        } else {
            self.suppressed_routes += 1;
        }
    }

    pub(super) fn render(&self) -> String {
        let mut rendered = String::new();
        for (index, (hop, count)) in self.pairs.iter().enumerate() {
            if index != 0 {
                rendered.push_str(", ");
            }
            let _ = write!(
                rendered,
                "{}>{}:{count}",
                hop.customer_asn, hop.provider_asn
            );
        }
        debug_assert!(rendered.len() <= 512);
        rendered
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_identifier_only_affects_synthesized_unicast_originators() {
        use crate::route::RouteOrigin::{Ebgp, Ibgp};
        use rustbgpd_wire::{Ipv4Prefix, PathAttribute};

        let mut old = crate::test_support::make_route(
            Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            Ipv4Addr::new(192, 0, 2, 1),
        );
        let mut new = old.clone();
        new.peer_router_id = Ipv4Addr::new(192, 0, 2, 2);
        assert!(routes_equal_for_target(&old, &new, false), "eBGP source");
        old.origin_type = Ibgp;
        new.origin_type = Ibgp;
        assert!(routes_equal_for_target(&old, &new, true), "eBGP target");
        assert!(!routes_equal_for_target(&old, &new, false), "reflected");

        new.origin_type = Ebgp;
        assert!(
            !routes_equal_for_target(&old, &new, false),
            "iBGP source must not match eBGP source"
        );
        assert!(
            !routes_equal_for_target(&new, &old, false),
            "eBGP source must not match iBGP source"
        );
        new.origin_type = Ibgp;

        old.attributes = crate::attr_set::AttrSet::new(vec![PathAttribute::OriginatorId(
            Ipv4Addr::new(192, 0, 2, 3),
        )]);
        new.attributes = Arc::clone(&old.attributes);
        assert!(
            routes_equal_for_target(&old, &new, false),
            "already carries ORIGINATOR_ID"
        );
    }

    #[test]
    fn afi_safi_label_marks_impossible_pairs_as_unsupported() {
        assert_eq!(afi_safi_label(Afi::Ipv4, Safi::Evpn), "unsupported");
        assert_eq!(afi_safi_label(Afi::Ipv6, Safi::Evpn), "unsupported");
        assert_eq!(afi_safi_label(Afi::L2Vpn, Safi::FlowSpec), "unsupported");
        assert_eq!(afi_safi_label(Afi::L2Vpn, Safi::Evpn), "l2vpn_evpn");
    }

    /// A row that is reflected differs from one that is not, even with equal
    /// attributes: only the reflected one carries `ORIGINATOR_ID`.
    #[test]
    fn a_change_between_ibgp_and_ebgp_origin_is_not_an_equal_row() {
        use crate::route::RouteOrigin::{Ebgp, Ibgp};

        let ebgp = crate::test_support::make_route(
            rustbgpd_wire::Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24),
            Ipv4Addr::new(192, 0, 2, 1),
        );
        let [ebgp, ibgp] = [Ebgp, Ibgp].map(|origin_type| crate::route::Route {
            origin_type,
            ..ebgp.clone()
        });
        assert!(!routes_equal_for_target(&ibgp, &ebgp, false));
        assert!(!routes_equal_for_target(&ebgp, &ibgp, false));
        assert!(routes_equal_for_target(&ebgp, &ebgp, false));
    }
}
