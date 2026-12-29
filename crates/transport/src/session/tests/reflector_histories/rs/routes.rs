//! Route-server unicast inputs and documented wire expectations.
//!
//! Versions 1 and 2 are ordinary routes: version 2 changes MED, standard and
//! large communities, next hop, and AS path (one more member-ASN repeat).
//! Versions 3..=14 carry route-server control communities aimed at member 4's
//! ASN (`asn(4)`):
//!
//! | Version | Communities |
//! |---|---|
//! | 3 | standard `0:PEER` |
//! | 4 | large `RS:0:PEER` |
//! | 5 | standard `0:RS` |
//! | 6 | large `RS:0:0` |
//! | 7 | standard `0:RS` and `RS:PEER` |
//! | 8 | large `RS:0:0` and `RS:1:PEER` |
//! | 9..=11 | large `RS:101|102|103:PEER` |
//! | 12..=14 | large `RS:101|102|103:0` |
//!
//! Version 15 carries BLACKHOLE. Versions 16..=18 carry RFC 8097 origin
//! validation states `VALID`, `NOT_FOUND`, and `INVALID`. Versions 19 and 20 carry
//! transitive and non-transitive route-target extended communities; extended
//! control forms are deliberately not implemented, so both pass unaltered
//! and do not steer. Version 21 carries origin AS 65096, which no VRP or ASPA
//! record covers, for the ranking histories. Other member route paths are
//! `[asn(source); source] ++ [65099]` (version 2 repeats the member ASN once
//! more), so the origin AS is 65099 and the leftmost AS is `asn(source)`.

use super::super::ledger;
use super::*;
use rustbgpd_wire::{
    Afi, AsPath, AsPathSegment, COMMUNITY_BLACKHOLE, COMMUNITY_GRACEFUL_SHUTDOWN,
    COMMUNITY_LLGR_STALE, ExtendedCommunity, Ipv4NlriEntry, Ipv4UnicastMode, LargeCommunity,
    MpReachNlri, MpUnreachNlri, NlriEntry, Origin, PathAttribute, Prefix, UpdateMessage,
};
use std::net::{IpAddr, Ipv6Addr};

const TARGET_MEMBER: u8 = 4;
const ORIGIN_SUFFIX: u32 = 65099;
const TAG_BASE: u32 = 0xFC00_0000;

fn target_asn() -> u32 {
    asn(TARGET_MEMBER)
}

fn is_v6(slot: u8) -> bool {
    slot >= 10
}

/// The source member's IPv6 next hop (including RFC 8950 IPv4 routes).
fn hop6(source: u8, version: u8) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(
        0x2001,
        0x0db8,
        u16::from(version),
        0,
        0,
        0,
        0,
        u16::from(source),
    ))
}

fn member_repeats(source: u8, version: u8) -> usize {
    usize::from(source) + usize::from(version == 2)
}

fn origin_asn(version: u8) -> u32 {
    if version == 21 {
        UNLISTED_ORIGIN
    } else {
        ORIGIN_SUFFIX
    }
}

fn as_path(source: u8, version: u8) -> AsPath {
    let mut asns = vec![asn(source); member_repeats(source, version)];
    asns.push(origin_asn(version));
    AsPath {
        segments: vec![AsPathSegment::AsSequence(asns)],
    }
}

struct RouteAttrs {
    med: u32,
    communities: Vec<u32>,
    large: Vec<LargeCommunity>,
    extended: Vec<ExtendedCommunity>,
}

fn route_attrs(version: u8) -> RouteAttrs {
    let tag = TAG_BASE + u32::from(version);
    let peer = target_asn();
    let mut communities = vec![tag];
    let mut large = Vec::new();
    let mut extended = Vec::new();
    match version {
        2 => large.push(LargeCommunity::new(RS, 200, 2)),
        3 => communities.push(peer & 0xFFFF),
        4 => large.push(LargeCommunity::new(RS, 0, peer)),
        5 => communities.push(RS & 0xFFFF),
        6 => large.push(LargeCommunity::new(RS, 0, 0)),
        7 => {
            communities.push(RS & 0xFFFF);
            communities.push(((RS & 0xFFFF) << 16) | (peer & 0xFFFF));
        }
        8 => large.extend([
            LargeCommunity::new(RS, 0, 0),
            LargeCommunity::new(RS, 1, peer),
        ]),
        9..=11 => large.push(LargeCommunity::new(RS, 100 + u32::from(version - 8), peer)),
        12..=14 => large.push(LargeCommunity::new(RS, 100 + u32::from(version - 11), 0)),
        15 => communities.push(COMMUNITY_BLACKHOLE),
        16 => extended.push(ExtendedCommunity::ORIGIN_VALIDATION_VALID),
        17 => extended.push(ExtendedCommunity::ORIGIN_VALIDATION_NOT_FOUND),
        18 => extended.push(ExtendedCommunity::ORIGIN_VALIDATION_INVALID),
        // RT:RS:PEER, two-octet-AS-specific transitive, and the same route
        // target with the non-transitive type bit (0x40).
        19 | 20 => {
            let type_byte = if version == 19 {
                0x0002_u64
            } else {
                0x4002_u64
            };
            extended.push(ExtendedCommunity::new(
                (type_byte << 48) | (u64::from(RS & 0xFFFF) << 32) | u64::from(peer & 0xFFFF),
            ));
        }
        _ => {}
    }
    RouteAttrs {
        med: if version == 2 { 50 } else { 100 },
        communities,
        large,
        extended,
    }
}

fn control_standard(community: u32) -> bool {
    let admin = community >> 16;
    admin != 0xFFFF && (admin == 0 || admin == RS)
}

fn control_large(community: &LargeCommunity) -> bool {
    community.global_admin == RS && matches!(community.local_data1, 0 | 1 | 101 | 102 | 103)
}

fn prepend_count(version: u8, id: u8) -> usize {
    let targeted = asn(id) == target_asn();
    match version {
        9 if targeted => 1,
        10 if targeted => 2,
        11 if targeted => 3,
        12 => 1,
        13 => 2,
        14 => 3,
        _ => 0,
    }
}

fn expected_as_path(source: u8, version: u8, id: u8) -> AsPath {
    let mut asns = vec![asn(source); prepend_count(version, id) + member_repeats(source, version)];
    asns.push(origin_asn(version));
    AsPath {
        segments: vec![AsPathSegment::AsSequence(asns)],
    }
}

/// Whether route-server control communities permit this version toward `id`.
pub(super) fn allowed(version: u8, id: u8) -> bool {
    let targeted = asn(id) == target_asn();
    match version {
        3 | 4 => !targeted,
        5 | 6 => false,
        7 | 8 => targeted,
        _ => true,
    }
}

/// Build the member's UPDATE: version 0 withdraws; other versions announce.
pub(super) fn update(source: u8, slot: u8, version: u8) -> UpdateMessage {
    let prefix = prefix(slot);
    let v6 = is_v6(slot);
    let rfc8950 = source == 7 && !v6;
    let four_octet_as = source != 6;
    let entry = NlriEntry { path_id: 0, prefix };
    if version == 0 {
        if v6 {
            let unreach = MpUnreachNlri::unicast(Afi::Ipv6, vec![entry]);
            return UpdateMessage::build(
                &[],
                &[],
                &[PathAttribute::MpUnreachNlri(Box::new(unreach))],
                four_octet_as,
                false,
                Ipv4UnicastMode::Body,
            );
        }
        let Prefix::V4(v4) = prefix else {
            unreachable!("v4 fixture prefix");
        };
        let withdrawn = [Ipv4NlriEntry {
            path_id: 0,
            prefix: v4,
        }];
        return UpdateMessage::build(
            &[],
            &withdrawn,
            &[],
            four_octet_as,
            false,
            Ipv4UnicastMode::Body,
        );
    }
    let raw = route_attrs(version);
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(as_path(source, version)),
        PathAttribute::Med(raw.med),
    ];
    attrs.push(PathAttribute::Communities(raw.communities));
    if !raw.extended.is_empty() {
        attrs.push(PathAttribute::ExtendedCommunities(raw.extended));
    }
    if !raw.large.is_empty() {
        attrs.push(PathAttribute::LargeCommunities(raw.large));
    }
    if v6 || rfc8950 {
        let afi = if v6 { Afi::Ipv6 } else { Afi::Ipv4 };
        let reach = MpReachNlri::unicast(afi, hop6(source, version), vec![entry]);
        attrs.push(PathAttribute::MpReachNlri(Box::new(reach)));
        UpdateMessage::build(
            &[],
            &[],
            &attrs,
            four_octet_as,
            false,
            Ipv4UnicastMode::Body,
        )
    } else {
        let Prefix::V4(v4) = prefix else {
            unreachable!("v4 fixture prefix");
        };
        let IpAddr::V4(next_hop) = hop(source, version) else {
            panic!("hop() must return an IPv4 address for IPv4 routes");
        };
        attrs.push(PathAttribute::NextHop(next_hop));
        let announced = [Ipv4NlriEntry {
            path_id: 0,
            prefix: v4,
        }];
        UpdateMessage::build(
            &announced,
            &[],
            &attrs,
            four_octet_as,
            false,
            Ipv4UnicastMode::Body,
        )
    }
}

/// Documented attributes one selected path carries toward member `id`.
pub(super) fn expected(
    input: &Model,
    source: u8,
    slot: u8,
    version: u8,
    id: u8,
) -> (MpReachNlri, Vec<PathAttribute>) {
    let prefix = prefix(slot);
    let v6 = is_v6(slot);
    let next_hop = if v6 || source == 7 {
        hop6(source, version)
    } else {
        hop(source, version)
    };
    let afi = if v6 { Afi::Ipv6 } else { Afi::Ipv4 };
    let mp = MpReachNlri::unicast(afi, next_hop, vec![NlriEntry { path_id: 0, prefix }]);
    let raw = route_attrs(version);
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(expected_as_path(source, version, id)),
        PathAttribute::Med(raw.med),
    ];
    let mut communities = raw.communities;
    communities.retain(|community| !control_standard(*community));
    if input.long_stale && source == 1 {
        communities.push(COMMUNITY_LLGR_STALE);
    }
    if input.draining && id == 6 {
        communities.push(COMMUNITY_GRACEFUL_SHUTDOWN);
    }
    if !communities.is_empty() {
        attrs.push(PathAttribute::Communities(communities));
    }
    let mut large = raw.large;
    large.retain(|community| !control_large(community));
    if !large.is_empty() {
        attrs.push(PathAttribute::LargeCommunities(large));
    }
    if !raw.extended.is_empty() {
        attrs.push(PathAttribute::ExtendedCommunities(raw.extended));
    }
    if id != 6 {
        attrs.push(PathAttribute::OnlyToCustomer(RS));
    }
    (mp, ledger::canonical(attrs))
}
