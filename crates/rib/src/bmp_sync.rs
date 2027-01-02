//! RFC 9069 Loc-RIB BMP synthesis: rebuild BGP UPDATE PDUs from RIB
//! entries for Route Monitoring of the emulated Loc-RIB instance peer.
//!
//! Loc-RIB routes were stripped of their next-hop / `MP_REACH_NLRI`
//! at decode (per MP-BGP architecture), so announcement PDUs
//! reconstruct the appropriate reachability attribute — the same
//! pattern as the MRT exporter's attribute synthesis, except the NLRI
//! rides *inside* the UPDATE here rather than in a table-dump record
//! header. All PDUs use 4-octet-ASN encoding and no Add-Path, matching
//! the fabricated OPEN advertised in the Loc-RIB Peer Up (§5.2.1).
//!
//! V1 synthesis scope: IPv4/IPv6 unicast and VPNv4/VPNv6 (SAFI 128) —
//! the families declared in `LOC_RIB_FAMILIES`. Other Loc-RIB
//! families (EVPN, BGP-LS, labeled-unicast, FlowSpec, RTC) land
//! additively later; they are deliberately absent from the fabricated
//! OPEN so collectors are not promised streams that never arrive.

use std::net::{IpAddr, Ipv4Addr};

use bytes::{Bytes, BytesMut};
use rustbgpd_bmp::{BmpPathStatus, tlv as bmp_tlv};
use rustbgpd_wire::{
    Afi, Capability, EXTENDED_MAX_MESSAGE_LEN, ExtendedNextHopFamily, Ipv4NlriEntry,
    Ipv4UnicastMode, MpReachNlri, MpUnreachNlri, NlriEntry, OpenMessage, PathAttribute, Prefix,
    Safi, UpdateMessage, VpnNlri, VpnNlriEntry,
};
use tracing::warn;

use crate::best_path::{BestPathReason, stale_rank};
use crate::loc_rib::vpn_stale_rank;
use crate::route::{Route, VpnRibRoute};

/// `AS_TRANS` (RFC 6793): 2-byte OPEN AS field stand-in for ASNs > 65535.
const AS_TRANS: u16 = 23456;

/// The AFI/SAFI pairs streamed on the Loc-RIB view, and therefore the
/// MP capabilities carried in the fabricated OPEN and the families that
/// receive an End-of-RIB after a table dump.
pub const LOC_RIB_FAMILIES: [(Afi, Safi); 4] = [
    (Afi::Ipv4, Safi::Unicast),
    (Afi::Ipv6, Safi::Unicast),
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::Ipv6, Safi::MplsVpn),
];

/// Map a decisive best-path step to the draft's Reason Code
/// (draft-ietf-grow-bmp-path-marking-tlv-05 §3.2, Table 2). Steps with
/// no registered code (stale/RPKI/ASPA preference, cluster-list
/// length, EVPN MAC mobility) map to `None` — the Reason Code is
/// optional and omitting it beats mislabeling the step.
#[must_use]
pub fn path_marking_reason_code(reason: BestPathReason) -> Option<u16> {
    match reason {
        BestPathReason::HigherLocalPref => Some(bmp_tlv::REASON_LOCAL_PREF),
        BestPathReason::ShorterAsPath => Some(bmp_tlv::REASON_AS_PATH_LEN),
        BestPathReason::LowerOrigin => Some(bmp_tlv::REASON_ORIGIN),
        BestPathReason::LowerMed => Some(bmp_tlv::REASON_MED),
        BestPathReason::EbgpOverIbgp => Some(bmp_tlv::REASON_PEER_TYPE),
        BestPathReason::OrrInteriorCost => Some(bmp_tlv::REASON_IGP_COST),
        // Both reasons are RFC 4271 §9.1.2.2 step (f), the step the
        // draft's "router ID" code names: RFC 4456 substitutes
        // ORIGINATOR_ID for the BGP Identifier on reflected routes, and
        // a route without one is compared by its peer's BGP Identifier.
        BestPathReason::LowerOriginatorId | BestPathReason::LowerBgpIdentifier => {
            Some(bmp_tlv::REASON_ROUTER_ID)
        }
        BestPathReason::LowerPeerAddress => Some(bmp_tlv::REASON_PEER_ADDRESS),
        BestPathReason::Srv6SidInvalid
        | BestPathReason::StalePreference
        | BestPathReason::LlgrStaleCommunity
        | BestPathReason::NextHopUnreachable
        | BestPathReason::ConfiguredNetwork
        | BestPathReason::RpkiPreference
        | BestPathReason::AspaPreference
        | BestPathReason::ShorterClusterList
        | BestPathReason::LowerPathId
        | BestPathReason::EvpnMacMobility => None,
    }
}

/// Path Marking payload (path-marking-05 §3.1) for a Loc-RIB best
/// route: always Best (a Loc-RIB route is the decision-process winner
/// by definition), plus Stale when the GR/LLGR machinery says so.
/// `reason` is the decisive step versus the runner-up, when one was
/// compared. Primary/Backup/Non-installed/Filtered/Suppressed bits are
/// FIB, policy-drop, and damping concepts a route reflector without a
/// forwarding plane cannot attest to — deliberately never set.
#[must_use]
pub fn loc_rib_path_status(is_stale: bool, reason: Option<BestPathReason>) -> BmpPathStatus {
    let mut status = bmp_tlv::PATH_STATUS_BEST;
    if is_stale {
        status |= bmp_tlv::PATH_STATUS_STALE;
    }
    BmpPathStatus {
        status,
        reason: reason.and_then(path_marking_reason_code),
    }
}

/// Internal status for a selected unicast route. A received `LLGR_STALE`
/// community is least-preferred in selection even without local stale flags;
/// retain that same classification in the BMP status candidate. This is an
/// internal inference, not a separate LLGR bit defined by Path Marking.
#[must_use]
pub(crate) fn unicast_path_status(route: &Route, reason: Option<BestPathReason>) -> BmpPathStatus {
    loc_rib_path_status(route.is_stale || stale_rank(route) != 0, reason)
}

/// Ordinary GR remains stale for monitoring even though it keeps its rank.
/// Path Marking is still omitted from BMPv3/v4.
#[must_use]
pub(crate) fn vpn_path_status(route: &VpnRibRoute) -> BmpPathStatus {
    loc_rib_path_status(route.is_stale || vpn_stale_rank(route) != 0, None)
}

fn empty_mp_reach(afi: Afi, safi: Safi, next_hop: IpAddr) -> MpReachNlri {
    MpReachNlri {
        afi,
        safi,
        next_hop,
        link_local_next_hop: None,
        announced: vec![],
        flowspec_announced: vec![],
        evpn_announced: vec![],
        bgpls_announced: vec![],
        labeled_announced: vec![],
        vpn_announced: vec![],
        rtc_announced: vec![],
        vpn_flowspec_announced: vec![],
    }
}

fn empty_mp_unreach(afi: Afi, safi: Safi) -> MpUnreachNlri {
    MpUnreachNlri {
        afi,
        safi,
        withdrawn: vec![],
        flowspec_withdrawn: vec![],
        evpn_withdrawn: vec![],
        bgpls_withdrawn: vec![],
        vpn_withdrawn: vec![],
        labeled_withdrawn: vec![],
        rtc_withdrawn: vec![],
        vpn_flowspec_withdrawn: vec![],
    }
}

/// Encode a built `UpdateMessage` into a complete PDU (with header),
/// or `None` with a warning if it cannot be represented on the wire.
fn encode_update(update: &UpdateMessage, what: &str) -> Option<Bytes> {
    let mut buf = BytesMut::with_capacity(update.encoded_len());
    match update.encode_with_limit(&mut buf, EXTENDED_MAX_MESSAGE_LEN) {
        Ok(()) => Some(buf.freeze()),
        Err(e) => {
            warn!(error = %e, what, "failed to synthesize Loc-RIB BMP UPDATE");
            None
        }
    }
}

fn build_update(
    announced: &[Ipv4NlriEntry],
    withdrawn: &[Ipv4NlriEntry],
    attributes: &[PathAttribute],
    what: &str,
) -> Option<Bytes> {
    build_update_opts(announced, withdrawn, attributes, true, false, what)
}

fn build_update_opts(
    announced: &[Ipv4NlriEntry],
    withdrawn: &[Ipv4NlriEntry],
    attributes: &[PathAttribute],
    four_octet_as: bool,
    add_path: bool,
    what: &str,
) -> Option<Bytes> {
    match UpdateMessage::try_build(
        announced,
        withdrawn,
        attributes,
        four_octet_as,
        add_path,
        Ipv4UnicastMode::Body,
    ) {
        Ok(update) => encode_update(&update, what),
        Err(e) => {
            warn!(error = %e, what, "failed to synthesize BMP UPDATE");
            None
        }
    }
}

/// Build an announcement UPDATE from the route's borrowed attributes with
/// one synthesized `extra` attribute spliced in before the attribute at
/// `insert_pos` (appended when `insert_pos` is past the end), without
/// materializing a modified attribute Vec (the hot path: one PDU per
/// Loc-RIB best change, so a full deep clone of the attributes per
/// emission dominated BMP-on allocation). The spliced sequence is encoded
/// in one pass, byte-identical to clone-and-insert followed by
/// [`UpdateMessage::try_build`] (pinned by the `borrowed_encode_*` tests
/// below against the clone-based oracle).
fn build_announce_with_extra<'a>(
    announced: &[Ipv4NlriEntry],
    attrs: impl Iterator<Item = &'a PathAttribute> + Clone,
    insert_pos: usize,
    extra: &'a PathAttribute,
    what: &str,
) -> Option<Bytes> {
    build_announce_with_extra_opts(announced, attrs, insert_pos, extra, None, what)
}

fn build_announce_with_extra_opts<'a>(
    announced: &[Ipv4NlriEntry],
    attrs: impl Iterator<Item = &'a PathAttribute> + Clone,
    insert_pos: usize,
    extra: &'a PathAttribute,
    post_framing: Option<(bool, bool)>,
    what: &str,
) -> Option<Bytes> {
    let insert_pos = insert_pos.min(attrs.clone().count());
    let spliced = attrs
        .clone()
        .take(insert_pos)
        .chain(std::iter::once(extra))
        .chain(attrs.skip(insert_pos));
    let result = match post_framing {
        Some((four_octet_as, add_path)) => UpdateMessage::try_build_monitoring_announcement(
            announced,
            spliced,
            four_octet_as,
            add_path,
        ),
        None => UpdateMessage::try_build_from_attribute_iter(
            announced,
            &[],
            spliced,
            true,
            false,
            Ipv4UnicastMode::Body,
        ),
    };
    match result {
        Ok(update) => encode_update(&update, what),
        Err(e) => {
            warn!(error = %e, what, "failed to synthesize Loc-RIB BMP UPDATE");
            None
        }
    }
}

/// Synthesize an announcement UPDATE for a unicast Loc-RIB best route.
///
/// IPv4 with an IPv4 next-hop uses the classic body NLRI + `NEXT_HOP`
/// attribute; IPv6 (and RFC 8950 IPv4-over-IPv6-next-hop) uses
/// `MP_REACH_NLRI` with the prefix inside the attribute.
#[must_use]
pub fn synthesize_unicast_announce(route: &Route) -> Option<Bytes> {
    // The next hop comes from `route.next_hop` only; a stored NEXT_HOP may be
    // stale and would duplicate the synthesized one.
    let attrs = route.attributes_except_next_hop();
    match (route.prefix, route.next_hop) {
        (Prefix::V4(v4_prefix), IpAddr::V4(nh)) => {
            // Inject NEXT_HOP after ORIGIN and AS_PATH (canonical order).
            let insert_pos = attrs
                .clone()
                .position(|a| !matches!(a, PathAttribute::Origin(_) | PathAttribute::AsPath(_)))
                .unwrap_or(usize::MAX);
            build_announce_with_extra(
                &[Ipv4NlriEntry {
                    path_id: 0,
                    prefix: v4_prefix,
                }],
                attrs,
                insert_pos,
                &PathAttribute::NextHop(nh),
                "unicast v4 announce",
            )
        }
        (prefix, next_hop) => {
            let afi = match prefix {
                Prefix::V4(_) => Afi::Ipv4, // RFC 8950: IPv4 NLRI, IPv6 next-hop
                Prefix::V6(_) => Afi::Ipv6,
            };
            let mut mp_reach = empty_mp_reach(afi, Safi::Unicast, next_hop);
            mp_reach.link_local_next_hop = route.link_local_next_hop;
            mp_reach.announced = vec![NlriEntry { path_id: 0, prefix }];
            let mp_reach = PathAttribute::MpReachNlri(Box::new(mp_reach));
            build_announce_with_extra(&[], attrs, usize::MAX, &mp_reach, "unicast mp announce")
        }
    }
}

/// Synthesize a withdrawal UPDATE for a unicast prefix that lost its
/// Loc-RIB best (v4: body withdrawn field; v6: `MP_UNREACH_NLRI`).
#[must_use]
pub fn synthesize_unicast_withdraw(prefix: Prefix) -> Option<Bytes> {
    match prefix {
        Prefix::V4(v4_prefix) => build_update(
            &[],
            &[Ipv4NlriEntry {
                path_id: 0,
                prefix: v4_prefix,
            }],
            &[],
            "unicast v4 withdraw",
        ),
        Prefix::V6(_) => {
            let mut mp_unreach = empty_mp_unreach(Afi::Ipv6, Safi::Unicast);
            mp_unreach.withdrawn = vec![NlriEntry { path_id: 0, prefix }];
            build_update(
                &[],
                &[],
                &[PathAttribute::MpUnreachNlri(Box::new(mp_unreach))],
                "unicast v6 withdraw",
            )
        }
    }
}

/// The wire AFI for a VPN NLRI (SAFI is always `MplsVpn`).
fn vpn_afi(nlri: &VpnNlri) -> Afi {
    match nlri.prefix.family() {
        rustbgpd_wire::VpnAddressFamily::V4 => Afi::Ipv4,
        rustbgpd_wire::VpnAddressFamily::V6 => Afi::Ipv6,
    }
}

/// Synthesize an announcement UPDATE for a VPNv4/VPNv6 Loc-RIB best
/// route: `MP_REACH_NLRI` carrying the full NLRI (RD + label stack +
/// prefix, preserved verbatim) with the route's VPN next-hop.
#[must_use]
pub fn synthesize_vpn_announce(route: &VpnRibRoute) -> Option<Bytes> {
    let mut mp_reach = empty_mp_reach(vpn_afi(&route.nlri), Safi::MplsVpn, route.next_hop);
    // Carry the RFC 4659 IPv6 link-local next-hop half through the BMP
    // mirror, mirroring synthesize_unicast_announce — otherwise a VPNv6
    // Adj-RIB-Out RouteMonitoring PDU reconstructs a 24-byte single
    // next-hop and the link-local half is silently lost (LAN-217 follow-up).
    mp_reach.link_local_next_hop = route.link_local_next_hop;
    mp_reach.vpn_announced = vec![VpnNlriEntry {
        path_id: 0,
        nlri: route.nlri.clone(),
    }];
    let mp_reach = PathAttribute::MpReachNlri(Box::new(mp_reach));
    build_announce_with_extra(
        &[],
        // Import policy can store a NEXT_HOP; the next hop is in MP_REACH.
        route.attributes.except_next_hop(),
        usize::MAX,
        &mp_reach,
        "vpn announce",
    )
}

/// Synthesize a withdrawal UPDATE for a VPN RD+prefix identity that
/// lost its Loc-RIB best: `MP_UNREACH_NLRI` (the encoder emits the
/// RFC 8277 §2.4 3-octet compatibility field in place of the label
/// stack).
#[must_use]
pub fn synthesize_vpn_withdraw(nlri: &VpnNlri) -> Option<Bytes> {
    let mut mp_unreach = empty_mp_unreach(vpn_afi(nlri), Safi::MplsVpn);
    mp_unreach.vpn_withdrawn = vec![VpnNlriEntry {
        path_id: 0,
        nlri: nlri.clone(),
    }];
    build_update(
        &[],
        &[],
        &[PathAttribute::MpUnreachNlri(Box::new(mp_unreach))],
        "vpn withdraw",
    )
}

/// Synthesize a post-policy Adj-RIB-In unicast announcement using the
/// peer's negotiated 4-octet-ASN and Add-Path framing.
#[must_use]
pub fn synthesize_post_unicast_announce(
    route: &Route,
    four_octet_as: bool,
    add_path: bool,
) -> Option<Bytes> {
    let attrs = route.attributes_except_next_hop();
    match (route.prefix, route.next_hop) {
        (Prefix::V4(v4_prefix), IpAddr::V4(nh)) => {
            let insert_pos = attrs
                .clone()
                .position(|a| !matches!(a, PathAttribute::Origin(_) | PathAttribute::AsPath(_)))
                .unwrap_or(usize::MAX);
            build_announce_with_extra_opts(
                &[Ipv4NlriEntry {
                    path_id: route.path_id,
                    prefix: v4_prefix,
                }],
                attrs,
                insert_pos,
                &PathAttribute::NextHop(nh),
                Some((four_octet_as, add_path)),
                "post unicast v4 announce",
            )
        }
        (prefix, next_hop) => {
            let afi = match prefix {
                Prefix::V4(_) => Afi::Ipv4,
                Prefix::V6(_) => Afi::Ipv6,
            };
            let mut mp_reach = empty_mp_reach(afi, Safi::Unicast, next_hop);
            mp_reach.link_local_next_hop = route.link_local_next_hop;
            mp_reach.announced = vec![NlriEntry {
                path_id: route.path_id,
                prefix,
            }];
            let mp_reach = PathAttribute::MpReachNlri(Box::new(mp_reach));
            build_announce_with_extra_opts(
                &[],
                attrs,
                usize::MAX,
                &mp_reach,
                Some((four_octet_as, add_path)),
                "post unicast mp announce",
            )
        }
    }
}

/// Synthesize a post-policy Adj-RIB-In unicast withdrawal for one
/// (prefix, path-id) key.
#[must_use]
pub fn synthesize_post_unicast_withdraw(
    prefix: Prefix,
    path_id: u32,
    four_octet_as: bool,
    add_path: bool,
) -> Option<Bytes> {
    match prefix {
        Prefix::V4(v4_prefix) => build_update_opts(
            &[],
            &[Ipv4NlriEntry {
                path_id,
                prefix: v4_prefix,
            }],
            &[],
            four_octet_as,
            add_path,
            "post unicast v4 withdraw",
        ),
        Prefix::V6(_) => {
            let mut mp_unreach = empty_mp_unreach(Afi::Ipv6, Safi::Unicast);
            mp_unreach.withdrawn = vec![NlriEntry { path_id, prefix }];
            build_update_opts(
                &[],
                &[],
                &[PathAttribute::MpUnreachNlri(Box::new(mp_unreach))],
                four_octet_as,
                add_path,
                "post unicast v6 withdraw",
            )
        }
    }
}

/// Synthesize a post-policy Adj-RIB-In VPNv4/VPNv6 announcement using
/// the peer's negotiated 4-octet-ASN and Add-Path framing.
#[must_use]
pub fn synthesize_post_vpn_announce(
    route: &VpnRibRoute,
    four_octet_as: bool,
    add_path: bool,
) -> Option<Bytes> {
    let mut mp_reach = empty_mp_reach(vpn_afi(&route.nlri), Safi::MplsVpn, route.next_hop);
    mp_reach.link_local_next_hop = route.link_local_next_hop;
    mp_reach.vpn_announced = vec![VpnNlriEntry {
        path_id: route.path_id,
        nlri: route.nlri.clone(),
    }];
    let mp_reach = PathAttribute::MpReachNlri(Box::new(mp_reach));
    build_announce_with_extra_opts(
        &[],
        route.attributes.except_next_hop(),
        usize::MAX,
        &mp_reach,
        Some((four_octet_as, add_path)),
        "post vpn announce",
    )
}

/// Synthesize a post-policy Adj-RIB-In VPNv4/VPNv6 withdrawal for one
/// (RD+prefix, path-id) key.
#[must_use]
pub fn synthesize_post_vpn_withdraw(
    nlri: &VpnNlri,
    path_id: u32,
    four_octet_as: bool,
    add_path: bool,
) -> Option<Bytes> {
    let mut mp_unreach = empty_mp_unreach(vpn_afi(nlri), Safi::MplsVpn);
    mp_unreach.vpn_withdrawn = vec![VpnNlriEntry {
        path_id,
        nlri: nlri.clone(),
    }];
    build_update_opts(
        &[],
        &[],
        &[PathAttribute::MpUnreachNlri(Box::new(mp_unreach))],
        four_octet_as,
        add_path,
        "post vpn withdraw",
    )
}

/// Live and dump consumers must discard any previous winner when the new
/// one cannot be represented. The encoder has already logged the failure.
pub(crate) fn unicast_best(
    route: &Route,
    reason: Option<BestPathReason>,
    metrics: &rustbgpd_telemetry::BgpMetrics,
) -> (Option<Bytes>, Option<BmpPathStatus>) {
    if let Some(pdu) = synthesize_unicast_announce(route) {
        return (Some(pdu), Some(unicast_path_status(route, reason)));
    }
    metrics.record_bmp_loc_rib_source_drop("route_monitoring", "encode_error");
    (synthesize_unicast_withdraw(route.prefix), None)
}

/// As for unicast, withdraw the RD+prefix without marking it as a best path.
pub(crate) fn vpn_best(
    route: &VpnRibRoute,
    metrics: &rustbgpd_telemetry::BgpMetrics,
) -> (Option<Bytes>, Option<BmpPathStatus>) {
    if let Some(pdu) = synthesize_vpn_announce(route) {
        return (Some(pdu), Some(vpn_path_status(route)));
    }
    metrics.record_bmp_loc_rib_source_drop("route_monitoring", "encode_error");
    (synthesize_vpn_withdraw(&route.nlri), None)
}

/// Synthesize the RFC 4724 End-of-RIB marker for a family: the empty
/// UPDATE for IPv4 unicast, an empty `MP_UNREACH_NLRI` otherwise.
#[must_use]
pub fn synthesize_end_of_rib(afi: Afi, safi: Safi) -> Option<Bytes> {
    if (afi, safi) == (Afi::Ipv4, Safi::Unicast) {
        build_update(&[], &[], &[], "eor v4 unicast")
    } else {
        build_update(
            &[],
            &[],
            &[PathAttribute::MpUnreachNlri(Box::new(empty_mp_unreach(
                afi, safi,
            )))],
            "eor mp",
        )
    }
}

/// Fabricate the RFC 9069 §5.2 OPEN PDU for the emulated Loc-RIB
/// instance peer. Both OPENs advertise the streamed MP families, AS4,
/// extended messages and IPv6 next hops for IPv4 unicast and `VPNv4`.
///
/// # Panics
///
/// Panics if the fabricated OPEN cannot be encoded — impossible by
/// construction: the capability set is fixed at compile time, and
/// the `fabricated_open_optional_params_bounded` test pins the encoded
/// optional-parameters size well under the RFC 4271 one-octet limit,
/// so capability growth breaks CI, never a running daemon.
#[must_use]
pub fn loc_rib_open_pdu(local_asn: u32, router_id: Ipv4Addr) -> Bytes {
    let mut capabilities = Vec::with_capacity(LOC_RIB_FAMILIES.len() + 3);
    capabilities
        .extend(LOC_RIB_FAMILIES.map(|(afi, safi)| Capability::MultiProtocol { afi, safi }));
    capabilities.push(Capability::FourOctetAs { asn: local_asn });
    capabilities.push(Capability::ExtendedMessage);
    capabilities.push(Capability::ExtendedNextHop(
        [Safi::Unicast, Safi::MplsVpn]
            .into_iter()
            .map(|nlri_safi| ExtendedNextHopFamily {
                nlri_afi: Afi::Ipv4,
                nlri_safi,
                next_hop_afi: Afi::Ipv6,
            })
            .collect(),
    ));
    let open = OpenMessage {
        version: 4,
        my_as: u16::try_from(local_asn).unwrap_or(AS_TRANS),
        hold_time: 0,
        bgp_identifier: router_id,
        capabilities,
    };
    let mut buf = BytesMut::with_capacity(open.encoded_len());
    open.encode(&mut buf)
        .expect("fabricated Loc-RIB OPEN is bounded and always encodable");
    buf.freeze()
}

#[cfg(test)]
mod tests {
    use crate::PeerId;
    use std::net::Ipv6Addr;
    use std::time::Instant;

    use rustbgpd_wire::{
        Aggregator, AsPath, AsPathSegment, BgpHeader, Ipv4Prefix, Ipv6Prefix, MplsLabelEntry,
        Origin, RouteDistinguisher, VpnPrefix,
    };

    use super::*;
    use crate::attr_set::AttrSet;
    use crate::route::RouteOrigin;

    fn base_attrs() -> Vec<PathAttribute> {
        vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65001, 4_200_000_001])],
            }),
        ]
    }

    fn unicast_route(prefix: Prefix, next_hop: IpAddr) -> Route {
        Route {
            prefix,
            next_hop,
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(next_hop),
            attributes: AttrSet::new(base_attrs()),
            received_at: crate::route::ReceivedAt::now(),
            origin_type: RouteOrigin::Ebgp,
            peer_router_id: crate::test_support::session_router_id(next_hop),
            is_stale: false,
            status: crate::route::PathStatus::default(),
            path_id: 0,
            validation_state: rustbgpd_wire::RpkiValidation::NotFound,
            aspa_state: rustbgpd_wire::AspaValidation::Unknown,
            received_as_path: None,
            aspa_context: crate::route::AspaContextId::DEFAULT,
        }
    }

    fn vpn_nlri() -> VpnNlri {
        VpnNlri {
            labels: vec![MplsLabelEntry {
                label: 1042,
                traffic_class: 0,
                bottom_of_stack: true,
            }],
            route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 7]),
            prefix: VpnPrefix::V4 {
                addr: Ipv4Addr::new(10, 40, 0, 0),
                len: 24,
            },
        }
    }

    fn vpn_route() -> VpnRibRoute {
        VpnRibRoute {
            nlri: vpn_nlri(),
            next_hop: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 9)),
            link_local_next_hop: None,
            next_hop_scope: None,
            peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2))),
            attributes: AttrSet::new(base_attrs()),
            received_at: Instant::now(),
            origin_type: RouteOrigin::Ibgp,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            is_stale: false,
            status: crate::route::PathStatus::default(),
            path_id: 0,
        }
    }

    /// Decode a synthesized PDU back into a parsed UPDATE (4-octet ASN,
    /// no Add-Path — the fabricated OPEN's session parameters).
    fn decode_pdu(pdu: &Bytes) -> rustbgpd_wire::ParsedUpdate {
        let mut buf = pdu.clone();
        let header = BgpHeader::decode(&mut buf, EXTENDED_MAX_MESSAGE_LEN).unwrap();
        let body_len = usize::from(header.length) - 19;
        let update = UpdateMessage::decode(&mut buf, body_len).unwrap();
        update.parse(true, false, &[]).unwrap()
    }

    #[test]
    fn unicast_v4_announce_round_trips() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 16));
        let route = unicast_route(prefix, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        let pdu = synthesize_unicast_announce(&route).unwrap();
        let parsed = decode_pdu(&pdu);
        assert_eq!(parsed.announced.len(), 1);
        assert_eq!(Prefix::V4(parsed.announced[0].prefix), prefix);
        assert_eq!(parsed.withdrawn.len(), 0);
        assert!(parsed.attributes.iter().any(
            |a| matches!(a, PathAttribute::NextHop(nh) if *nh == Ipv4Addr::new(192, 0, 2, 1))
        ));
        // 4-octet ASN encoding: the >65535 ASN survives the round-trip.
        assert!(parsed.attributes.iter().any(|a| matches!(
            a,
            PathAttribute::AsPath(p) if matches!(
                &p.segments[0],
                AsPathSegment::AsSequence(asns) if asns.contains(&4_200_000_001)
            )
        )));
    }

    /// Load-bearing Loc-RIB mirror proof: deleting AGGREGATOR encoding or
    /// clearing its Partial bit removes or changes the exact typed value after
    /// the synthesized BMP UPDATE is decoded.
    #[test]
    fn unicast_v4_announce_preserves_typed_aggregator() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 16));
        let mut route = unicast_route(prefix, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        let aggregator = Aggregator {
            asn: 4_200_000_001,
            router_id: Ipv4Addr::new(192, 0, 2, 9),
            partial: true,
        };
        let mut attrs = base_attrs();
        attrs.push(PathAttribute::Aggregator(aggregator));
        route.attributes = AttrSet::new(attrs);

        let parsed = decode_pdu(&synthesize_unicast_announce(&route).unwrap());
        assert!(
            parsed
                .attributes
                .contains(&PathAttribute::Aggregator(aggregator)),
            "Loc-RIB BMP must preserve canonical ASN, router ID, and Partial"
        );
    }

    #[test]
    fn unicast_v6_announce_round_trips_via_mp_reach() {
        let prefix = Prefix::V6(Ipv6Prefix::new(
            "2001:db8:40::".parse::<Ipv6Addr>().unwrap(),
            48,
        ));
        let nh = IpAddr::V6("2001:db8::1".parse().unwrap());
        let route = unicast_route(prefix, nh);
        let pdu = synthesize_unicast_announce(&route).unwrap();
        let parsed = decode_pdu(&pdu);
        assert!(
            parsed.announced.is_empty(),
            "v6 NLRI must not be in the body"
        );
        let mp = parsed
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::MpReachNlri(mp) => Some(mp),
                _ => None,
            })
            .expect("MP_REACH present");
        assert_eq!((mp.afi, mp.safi), (Afi::Ipv6, Safi::Unicast));
        assert_eq!(mp.next_hop, nh);
        assert_eq!(mp.announced, vec![NlriEntry { path_id: 0, prefix }]);
    }

    #[test]
    fn unicast_withdraws_round_trip() {
        let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 2, 0, 0), 16));
        let parsed = decode_pdu(&synthesize_unicast_withdraw(v4).unwrap());
        assert_eq!(parsed.withdrawn.len(), 1);
        assert_eq!(Prefix::V4(parsed.withdrawn[0].prefix), v4);

        let v6 = Prefix::V6(Ipv6Prefix::new(
            "2001:db8:41::".parse::<Ipv6Addr>().unwrap(),
            48,
        ));
        let parsed = decode_pdu(&synthesize_unicast_withdraw(v6).unwrap());
        let mp = parsed
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::MpUnreachNlri(mp) => Some(mp),
                _ => None,
            })
            .expect("MP_UNREACH present");
        assert_eq!(
            mp.withdrawn,
            vec![NlriEntry {
                path_id: 0,
                prefix: v6
            }]
        );
    }

    #[test]
    fn vpn_announce_and_withdraw_round_trip() {
        let route = vpn_route();
        let parsed = decode_pdu(&synthesize_vpn_announce(&route).unwrap());
        let mp = parsed
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::MpReachNlri(mp) => Some(mp),
                _ => None,
            })
            .expect("MP_REACH present");
        assert_eq!((mp.afi, mp.safi), (Afi::Ipv4, Safi::MplsVpn));
        assert_eq!(mp.next_hop, route.next_hop);
        assert_eq!(mp.vpn_announced.len(), 1);
        assert_eq!(mp.vpn_announced[0].nlri, route.nlri);

        // Withdraw: RD + prefix identity survives; the label field is
        // the RFC 8277 §2.4 compatibility value, not the stack.
        let parsed = decode_pdu(&synthesize_vpn_withdraw(&route.nlri).unwrap());
        let mp = parsed
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::MpUnreachNlri(mp) => Some(mp),
                _ => None,
            })
            .expect("MP_UNREACH present");
        assert_eq!(mp.vpn_withdrawn.len(), 1);
        assert_eq!(mp.vpn_withdrawn[0].nlri.key(), route.nlri.key());
    }

    /// Rich attribute set exercising multi-segment `AS_PATH`, MED,
    /// `LOCAL_PREF`, communities of every flavor, RR attributes, and an
    /// extended-length (>255 B value) attribute.
    fn rich_attrs() -> Vec<PathAttribute> {
        use rustbgpd_wire::{ExtendedCommunity, LargeCommunity};
        vec![
            PathAttribute::Origin(Origin::Egp),
            PathAttribute::AsPath(AsPath {
                segments: vec![
                    AsPathSegment::AsSequence(vec![65001, 4_200_000_001]),
                    // Keep multi-segment coverage without RFC 9774-prohibited
                    // AS_SET; `legacy_encoder_rejects_as_set_before_as4_path_generation`
                    // owns the load-bearing wire rejection proof.
                    AsPathSegment::AsSequence(vec![65010, 65011]),
                ],
            }),
            PathAttribute::Med(50),
            PathAttribute::LocalPref(200),
            // 128 communities = 512-byte value → extended-length flag.
            PathAttribute::Communities((0..128).map(|i| 0x0001_0000 + i).collect()),
            PathAttribute::ExtendedCommunities(vec![ExtendedCommunity::new(0x0002_FDE8_0000_0007)]),
            PathAttribute::LargeCommunities(vec![LargeCommunity {
                global_admin: 65001,
                local_data1: 7,
                local_data2: 9,
            }]),
            PathAttribute::OriginatorId(Ipv4Addr::new(10, 0, 0, 9)),
            PathAttribute::ClusterList(vec![Ipv4Addr::new(10, 0, 0, 1)]),
        ]
    }

    /// The pre-borrowed-encode construction: clone the attribute Vec,
    /// insert the extra attribute, `try_build` + encode. The M81
    /// receipt pinned these bytes; the piecewise borrowed encode must
    /// reproduce them exactly.
    fn clone_based_oracle(
        announced: &[Ipv4NlriEntry],
        attrs: &[PathAttribute],
        insert_pos: usize,
        extra: PathAttribute,
    ) -> Bytes {
        let mut cloned = attrs.to_vec();
        cloned.insert(insert_pos, extra);
        let update =
            UpdateMessage::try_build(announced, &[], &cloned, true, false, Ipv4UnicastMode::Body)
                .unwrap();
        let mut buf = BytesMut::with_capacity(update.encoded_len());
        update
            .encode_with_limit(&mut buf, EXTENDED_MAX_MESSAGE_LEN)
            .unwrap();
        buf.freeze()
    }

    #[test]
    fn borrowed_encode_unicast_v4_matches_clone_based_oracle() {
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 16);
        let nh = Ipv4Addr::new(192, 0, 2, 1);
        let mut route = unicast_route(Prefix::V4(prefix), IpAddr::V4(nh));
        route.attributes = AttrSet::new(rich_attrs());
        let insert_pos = 2; // after ORIGIN + AS_PATH
        let expected = clone_based_oracle(
            &[Ipv4NlriEntry { path_id: 0, prefix }],
            &rich_attrs(),
            insert_pos,
            PathAttribute::NextHop(nh),
        );
        assert_eq!(synthesize_unicast_announce(&route).unwrap(), expected);
    }

    #[test]
    fn borrowed_encode_unicast_mp_matches_clone_based_oracle() {
        // IPv6 unicast with a link-local next hop, and the RFC 8950
        // IPv4-prefix-over-IPv6-next-hop shape.
        for prefix in [
            Prefix::V6(Ipv6Prefix::new(
                "2001:db8:40::".parse::<Ipv6Addr>().unwrap(),
                48,
            )),
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 3, 0, 0), 16)),
        ] {
            let nh: IpAddr = "2001:db8::1".parse().unwrap();
            let mut route = unicast_route(prefix, nh);
            route.attributes = AttrSet::new(rich_attrs());
            route.link_local_next_hop = Some("fe80::1".parse().unwrap());
            let afi = match prefix {
                Prefix::V4(_) => Afi::Ipv4,
                Prefix::V6(_) => Afi::Ipv6,
            };
            let mut mp_reach = empty_mp_reach(afi, Safi::Unicast, nh);
            mp_reach.link_local_next_hop = route.link_local_next_hop;
            mp_reach.announced = vec![NlriEntry { path_id: 0, prefix }];
            let expected = clone_based_oracle(
                &[],
                &rich_attrs(),
                rich_attrs().len(),
                PathAttribute::MpReachNlri(Box::new(mp_reach)),
            );
            assert_eq!(synthesize_unicast_announce(&route).unwrap(), expected);
        }
    }

    #[test]
    fn borrowed_encode_vpn_matches_clone_based_oracle() {
        let mut route = vpn_route();
        route.attributes = AttrSet::new(rich_attrs());
        let mut mp_reach = empty_mp_reach(Afi::Ipv4, Safi::MplsVpn, route.next_hop);
        mp_reach.vpn_announced = vec![VpnNlriEntry {
            path_id: 0,
            nlri: route.nlri.clone(),
        }];
        let expected = clone_based_oracle(
            &[],
            &rich_attrs(),
            rich_attrs().len(),
            PathAttribute::MpReachNlri(Box::new(mp_reach)),
        );
        assert_eq!(synthesize_vpn_announce(&route).unwrap(), expected);
    }

    #[test]
    fn borrowed_encode_vpnv6_link_local_matches_clone_based_oracle() {
        // LAN-217 BMP follow-up: a VPNv6 Loc-RIB best with an RFC 4659
        // two-address (global + link-local) next-hop must reconstruct the
        // full 48-byte next-hop on the BMP RouteMonitoring PDU. Before the
        // fix the mirror dropped the link-local half and emitted a 24-byte
        // single next-hop, unlike the live BGP UPDATE to peers.
        let mut route = vpn_route();
        route.nlri = VpnNlri {
            labels: vec![MplsLabelEntry {
                label: 1042,
                traffic_class: 0,
                bottom_of_stack: true,
            }],
            route_distinguisher: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 7]),
            prefix: VpnPrefix::V6 {
                addr: "2001:db8:40::".parse().unwrap(),
                len: 48,
            },
        };
        route.next_hop = "2001:db8::1".parse().unwrap();
        route.link_local_next_hop = Some("fe80::1".parse().unwrap());
        route.attributes = AttrSet::new(rich_attrs());

        let mut mp_reach = empty_mp_reach(Afi::Ipv6, Safi::MplsVpn, route.next_hop);
        mp_reach.link_local_next_hop = route.link_local_next_hop;
        mp_reach.vpn_announced = vec![VpnNlriEntry {
            path_id: 0,
            nlri: route.nlri.clone(),
        }];
        let expected = clone_based_oracle(
            &[],
            &rich_attrs(),
            rich_attrs().len(),
            PathAttribute::MpReachNlri(Box::new(mp_reach)),
        );
        assert_eq!(synthesize_vpn_announce(&route).unwrap(), expected);
    }

    /// Attribute-less edge: a route whose attrs are empty still emits
    /// the injected attribute alone, identically to clone-and-insert.
    #[test]
    fn borrowed_encode_empty_attrs_matches_clone_based_oracle() {
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 9, 0, 0), 16);
        let nh = Ipv4Addr::new(192, 0, 2, 7);
        let mut route = unicast_route(Prefix::V4(prefix), IpAddr::V4(nh));
        route.attributes = AttrSet::new(vec![]);
        let expected = clone_based_oracle(
            &[Ipv4NlriEntry { path_id: 0, prefix }],
            &[],
            0,
            PathAttribute::NextHop(nh),
        );
        assert_eq!(synthesize_unicast_announce(&route).unwrap(), expected);
    }

    #[test]
    fn end_of_rib_markers() {
        // IPv4 unicast EoR is the canonical 23-byte empty UPDATE.
        let eor = synthesize_end_of_rib(Afi::Ipv4, Safi::Unicast).unwrap();
        assert_eq!(eor.len(), 23);
        // MP EoR: only an empty MP_UNREACH for the family.
        let parsed = decode_pdu(&synthesize_end_of_rib(Afi::Ipv6, Safi::MplsVpn).unwrap());
        let mp = parsed
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::MpUnreachNlri(mp) => Some(mp),
                _ => None,
            })
            .expect("MP_UNREACH present");
        assert_eq!((mp.afi, mp.safi), (Afi::Ipv6, Safi::MplsVpn));
        assert!(mp.withdrawn.is_empty() && mp.vpn_withdrawn.is_empty());
    }

    /// path-marking-05 §3.2 mapping: every decisive step with a
    /// registered Reason Code maps to it; steps the draft has no code
    /// for map to `None` (the field is optional — omit, don't lie).
    #[test]
    fn reason_code_mapping_covers_every_variant() {
        use rustbgpd_bmp::tlv;

        use crate::best_path::BestPathReason as R;
        let cases = [
            (R::HigherLocalPref, Some(tlv::REASON_LOCAL_PREF)),
            (R::ShorterAsPath, Some(tlv::REASON_AS_PATH_LEN)),
            (R::LowerOrigin, Some(tlv::REASON_ORIGIN)),
            (R::LowerMed, Some(tlv::REASON_MED)),
            (R::EbgpOverIbgp, Some(tlv::REASON_PEER_TYPE)),
            (R::OrrInteriorCost, Some(tlv::REASON_IGP_COST)),
            (R::LowerOriginatorId, Some(tlv::REASON_ROUTER_ID)),
            (R::LowerBgpIdentifier, Some(tlv::REASON_ROUTER_ID)),
            (R::LowerPeerAddress, Some(tlv::REASON_PEER_ADDRESS)),
            (R::StalePreference, None),
            (R::LlgrStaleCommunity, None),
            (R::RpkiPreference, None),
            (R::AspaPreference, None),
            (R::ShorterClusterList, None),
            (R::LowerPathId, None),
            (R::EvpnMacMobility, None),
        ];
        for (reason, expected) in cases {
            assert_eq!(
                path_marking_reason_code(reason),
                expected,
                "mapping for {reason:?}"
            );
        }
        // Numeric pins straight from Table 2 so a constant edit in the
        // bmp crate cannot silently shift the wire values.
        assert_eq!(path_marking_reason_code(R::HigherLocalPref), Some(0x0003));
        assert_eq!(path_marking_reason_code(R::LowerOriginatorId), Some(0x0009));
        assert_eq!(
            path_marking_reason_code(R::LowerBgpIdentifier),
            Some(0x0009)
        );
        assert_eq!(path_marking_reason_code(R::LowerPeerAddress), Some(0x000A));
        assert_eq!(path_marking_reason_code(R::LowerPathId), None);
    }

    /// path-marking-05 §3.1: Loc-RIB payloads always carry Best
    /// (0x00000002); the GR/LLGR stale flag adds Stale (0x00000400).
    /// Ordinary GR no longer lowers the rank, but monitoring still sees it.
    #[test]
    fn a_gr_stale_route_still_reports_stale() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
        let mut unicast = unicast_route(prefix, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        let mut vpn = vpn_route();
        let fresh = loc_rib_path_status(false, None);
        assert_eq!(unicast_path_status(&unicast, None), fresh);
        assert_eq!(vpn_path_status(&vpn), fresh);
        (unicast.is_stale, vpn.is_stale) = (true, true);
        let stale = loc_rib_path_status(true, None);
        assert_ne!(stale, fresh);
        assert_eq!(unicast_path_status(&unicast, None), stale);
        assert_eq!(vpn_path_status(&vpn), stale);
    }

    #[test]
    fn loc_rib_path_status_bits() {
        let fresh = loc_rib_path_status(false, None);
        assert_eq!(fresh.status, 0x0000_0002);
        assert_eq!(fresh.reason, None);

        let stale = loc_rib_path_status(true, Some(BestPathReason::HigherLocalPref));
        assert_eq!(stale.status, 0x0000_0402);
        assert_eq!(stale.reason, Some(0x0003));

        // A decisive step without a registered code yields no reason.
        let unmapped = loc_rib_path_status(false, Some(BestPathReason::RpkiPreference));
        assert_eq!(unmapped.reason, None);
    }

    /// LAN-193: the bounded-size proof behind `loc_rib_open_pdu`'s
    /// infallible `expect`. Its encoded optional-parameters block must stay
    /// comfortably under the RFC 4271 §4.2 one-octet length limit
    /// (255) even with maximal field values. Family growth that
    /// approaches the limit fails HERE, in CI — never as a runtime
    /// panic in a running daemon.
    #[test]
    fn fabricated_open_optional_params_bounded() {
        let pdu = loc_rib_open_pdu(u32::MAX, Ipv4Addr::BROADCAST);
        // OPEN body after the 19-byte BGP header: version(1) +
        // my_as(2) + hold_time(2) + bgp_identifier(4), then the
        // optional-parameters length octet.
        let opt_params_len = pdu[19 + 9];
        assert!(
            opt_params_len <= 200,
            "fabricated Loc-RIB OPEN optional parameters ({opt_params_len} B) are \
             approaching the RFC 4271 255 B limit — switch loc_rib_open_pdu to \
             typed error propagation before growing LOC_RIB_FAMILIES further"
        );
        // The PDU is exactly what its header claims (fully encodable).
        assert_eq!(
            usize::from(u16::from_be_bytes([pdu[16], pdu[17]])),
            pdu.len()
        );
    }

    /// The fabricated OPEN (RFC 9069 §5.2) carries the 4-octet-ASN
    /// capability and one MP capability per streamed family, with
    /// `AS_TRANS` in the 2-byte field for a >65535 local ASN.
    #[test]
    fn fabricated_open_carries_required_capabilities() {
        let router_id = Ipv4Addr::new(10, 0, 0, 1);
        let pdu = loc_rib_open_pdu(4_200_000_777, router_id);
        let mut buf = pdu.clone();
        let header = BgpHeader::decode(&mut buf, EXTENDED_MAX_MESSAGE_LEN).unwrap();
        let open = OpenMessage::decode(&mut buf, usize::from(header.length) - 19).unwrap();
        assert_eq!(open.my_as, AS_TRANS);
        assert_eq!(open.bgp_identifier, router_id);
        assert_eq!(open.four_byte_as(), 4_200_000_777);
        for (afi, safi) in LOC_RIB_FAMILIES {
            assert!(
                open.capabilities
                    .iter()
                    .any(|c| *c == Capability::MultiProtocol { afi, safi }),
                "missing MP capability for {afi:?}/{safi:?}"
            );
        }
    }

    fn decode_pdu_flags(
        pdu: &Bytes,
        four_octet_as: bool,
        add_path: bool,
        add_path_families: &[(Afi, Safi)],
    ) -> rustbgpd_wire::ParsedUpdate {
        let mut buf = pdu.clone();
        let header = BgpHeader::decode(&mut buf, EXTENDED_MAX_MESSAGE_LEN).unwrap();
        let body_len = usize::from(header.length) - 19;
        let update = UpdateMessage::decode(&mut buf, body_len).unwrap();
        update
            .parse(four_octet_as, add_path, add_path_families)
            .unwrap()
    }

    #[test]
    fn post_announcement_preserves_unknown_transitive_partial_bit() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24));
        let mut route = unicast_route(prefix, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        for flags in [0xc0, 0xe0] {
            let unknown = PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
                flags,
                type_code: 99,
                data: Bytes::from_static(&[1, 2]),
            });
            let mut attrs = base_attrs();
            attrs.push(unknown.clone());
            route.attributes = AttrSet::new(attrs);
            let pdu = synthesize_post_unicast_announce(&route, true, false).unwrap();
            assert!(decode_pdu(&pdu).attributes.contains(&unknown));
        }
    }

    #[test]
    fn post_unicast_announce_and_withdraw_carry_path_id_and_next_hop() {
        let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 1, 0, 0), 24));
        let mut route = unicast_route(prefix, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)));
        route.path_id = 7;
        let pdu = synthesize_post_unicast_announce(&route, false, true).unwrap();
        let parsed = decode_pdu_flags(&pdu, false, true, &[]);
        assert_eq!(parsed.announced.len(), 1);
        assert_eq!(parsed.announced[0].path_id, 7);
        assert!(parsed.attributes.iter().any(
            |a| matches!(a, PathAttribute::NextHop(nh) if *nh == Ipv4Addr::new(192, 0, 2, 1))
        ));
        let withdraw = synthesize_post_unicast_withdraw(prefix, 7, false, true).unwrap();
        let parsed = decode_pdu_flags(&withdraw, false, true, &[]);
        assert_eq!(parsed.withdrawn.len(), 1);
        assert_eq!(parsed.withdrawn[0].path_id, 7);
        assert_eq!(Prefix::V4(parsed.withdrawn[0].prefix), prefix);
    }

    #[test]
    fn post_unicast_v6_announce_carries_link_local_and_add_path() {
        let prefix = Prefix::V6(Ipv6Prefix::new(
            "2001:db8:1::".parse::<Ipv6Addr>().unwrap(),
            48,
        ));
        let mut route = unicast_route(prefix, IpAddr::V6("2001:db8::1".parse().unwrap()));
        route.link_local_next_hop = Some("fe80::1".parse().unwrap());
        route.path_id = 9;
        let pdu = synthesize_post_unicast_announce(&route, true, true).unwrap();
        let parsed = decode_pdu_flags(&pdu, true, true, &[(Afi::Ipv6, Safi::Unicast)]);
        let reach = parsed
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::MpReachNlri(reach) => Some(reach),
                _ => None,
            })
            .expect("MP_REACH");
        assert_eq!(reach.announced[0].path_id, 9);
        assert_eq!(reach.next_hop, IpAddr::V6("2001:db8::1".parse().unwrap()));
        assert_eq!(reach.link_local_next_hop, Some("fe80::1".parse().unwrap()));
        let withdraw = synthesize_post_unicast_withdraw(prefix, 9, true, true).unwrap();
        let parsed = decode_pdu_flags(&withdraw, true, true, &[(Afi::Ipv6, Safi::Unicast)]);
        let gone = parsed
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::MpUnreachNlri(gone) => Some(gone),
                _ => None,
            })
            .expect("MP_UNREACH");
        assert_eq!(gone.withdrawn[0].path_id, 9);
        assert_eq!(gone.withdrawn[0].prefix, prefix);
    }

    #[test]
    fn post_vpn_announce_and_withdraw_carry_path_id() {
        let mut route = vpn_route();
        route.path_id = 11;
        let pdu = synthesize_post_vpn_announce(&route, false, true).unwrap();
        let parsed = decode_pdu_flags(&pdu, false, true, &[(Afi::Ipv4, Safi::MplsVpn)]);
        let reach = parsed
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::MpReachNlri(reach) => Some(reach),
                _ => None,
            })
            .expect("MP_REACH");
        assert_eq!(reach.vpn_announced[0].path_id, 11);
        assert_eq!(reach.vpn_announced[0].nlri.key(), route.nlri.key());
        let key_nlri = VpnNlri {
            labels: Vec::new(),
            route_distinguisher: route.nlri.route_distinguisher,
            prefix: route.nlri.prefix,
        };
        let withdraw = synthesize_post_vpn_withdraw(&key_nlri, 11, true, true).unwrap();
        let parsed = decode_pdu_flags(&withdraw, false, true, &[(Afi::Ipv4, Safi::MplsVpn)]);
        let gone = parsed
            .attributes
            .iter()
            .find_map(|a| match a {
                PathAttribute::MpUnreachNlri(gone) => Some(gone),
                _ => None,
            })
            .expect("MP_UNREACH");
        assert_eq!(gone.vpn_withdrawn[0].path_id, 11);
        assert_eq!(gone.vpn_withdrawn[0].nlri.key(), route.nlri.key());
    }
}
