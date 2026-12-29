//! Valid MP NLRI fixtures for the reflector histories.
//!
//! Kinds 0..=10: `VPNv4`, `VPNv6`, labeled-unicast v4, labeled-unicast v6,
//! EVPN types 1..=5, BGP-LS, BGP-LS VPN. `rd` scopes RD-bearing routes;
//! `source` only changes the next hop; `version` only changes labels.
//! Kind 11 is IPv4 unicast for the validation-rank histories; its `rd` is
//! the prefix slot and its attributes come from `validation.rs`.

use bytes::Bytes;
use rustbgpd_wire::{
    Afi, AsPath, BgpLsNlri, BgpLsNlriType, EthernetSegmentIdentifier, EthernetTagId, EvpnEadPerEvi,
    EvpnEs, EvpnImet, EvpnIpPrefixRoute, EvpnIpPrefixValue, EvpnMacIp, EvpnRoute,
    ExtendedCommunity, Ipv4Prefix, Ipv4UnicastMode, Ipv6Prefix, LabeledNlri, LabeledNlriEntry,
    MacAddress, MpReachNlri, MpUnreachNlri, MplsLabel, MplsLabelEntry, NlriEntry, Origin,
    PathAttribute, Prefix, RouteDistinguisher, RtcNlri, Safi, UpdateMessage, VpnNlri, VpnNlriEntry,
    VpnPrefix,
};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

const ESI: [u8; 10] = [1, 0, 0, 0, 0, 0, 0, 0, 0, 1];
const LS_PAYLOAD: &[u8] = &[
    3, 0, 0, 0, 0, 0, 0, 0, 1, // OSPFv2, instance 1
    1, 0, 0, 8, // Local Node Descriptors (256)
    2, 3, 0, 4, 192, 0, 2, 9, // IGP Router-ID (515)
];

fn rd_bytes(byte: u8) -> [u8; 8] {
    [0, 0, 0xfd, 0xe8, 0, 0, 0, byte]
}

fn make_rd(byte: u8) -> RouteDistinguisher {
    RouteDistinguisher(rd_bytes(byte))
}

fn label_value(version: u8) -> u32 {
    16_000 + u32::from(version)
}

fn label_stack(version: u8) -> Vec<MplsLabelEntry> {
    vec![MplsLabelEntry::try_new(label_value(version), 0, true).expect("valid fixture label")]
}

fn evpn_label(version: u8) -> MplsLabel {
    MplsLabel::new((label_value(version) << 4) | 1)
}

fn v4_hop(source: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, source))
}

fn v6_hop(source: u8) -> IpAddr {
    IpAddr::V6(Ipv6Addr::new(
        0x2001,
        0x0db8,
        0,
        0,
        0,
        0,
        0,
        u16::from(source),
    ))
}

use super::empty_nonunicast_reach as empty_reach;

/// Build one valid announcement NLRI for the selected family.
///
/// `rd` is ignored by labeled-unicast and BGP-LS (non-VPN); `source` changes
/// only the next hop; `version` changes only the MPLS label (where the route
/// type carries one), never the route key.
pub(super) fn reach(kind: u8, rd: u8, source: u8, version: u8) -> MpReachNlri {
    match kind {
        0 => {
            let mut mp = empty_reach(Afi::Ipv4, Safi::MplsVpn, v4_hop(source));
            mp.vpn_announced.push(VpnNlriEntry {
                path_id: 0,
                nlri: VpnNlri {
                    labels: label_stack(version),
                    route_distinguisher: make_rd(rd),
                    prefix: VpnPrefix::v4(Ipv4Addr::new(198, 51, 100, 0), 24)
                        .expect("valid VPNv4 prefix"),
                },
            });
            mp
        }
        1 => {
            let mut mp = empty_reach(Afi::Ipv6, Safi::MplsVpn, v6_hop(source));
            mp.vpn_announced.push(VpnNlriEntry {
                path_id: 0,
                nlri: VpnNlri {
                    labels: label_stack(version),
                    route_distinguisher: make_rd(rd),
                    prefix: VpnPrefix::v6(Ipv6Addr::new(0x2001, 0x0db8, 0x0100, 0, 0, 0, 0, 0), 64)
                        .expect("valid VPNv6 prefix"),
                },
            });
            mp
        }
        2 => {
            let mut mp = empty_reach(Afi::Ipv4, Safi::LabeledUnicast, v4_hop(source));
            mp.labeled_announced.push(LabeledNlriEntry {
                path_id: 0,
                nlri: LabeledNlri {
                    labels: label_stack(version),
                    prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
                },
            });
            mp
        }
        3 => {
            let mut mp = empty_reach(Afi::Ipv6, Safi::LabeledUnicast, v6_hop(source));
            mp.labeled_announced.push(LabeledNlriEntry {
                path_id: 0,
                nlri: LabeledNlri {
                    labels: label_stack(version),
                    prefix: Prefix::V6(Ipv6Prefix::new(
                        Ipv6Addr::new(0x2001, 0x0db8, 0x0100, 0, 0, 0, 0, 0),
                        64,
                    )),
                },
            });
            mp
        }
        _ => evpn_or_link_state(kind, rd, source, version),
    }
}

fn evpn_or_link_state(kind: u8, rd: u8, source: u8, version: u8) -> MpReachNlri {
    match kind {
        4 => {
            let mut mp = empty_reach(Afi::L2Vpn, Safi::Evpn, v4_hop(source));
            mp.evpn_announced.push(EvpnRoute::EadPerEvi(EvpnEadPerEvi {
                rd: make_rd(rd),
                esi: EthernetSegmentIdentifier::new(ESI),
                ethernet_tag: EthernetTagId(100),
                label: evpn_label(version),
            }));
            mp
        }
        5 => {
            let mut mp = empty_reach(Afi::L2Vpn, Safi::Evpn, v4_hop(source));
            mp.evpn_announced.push(EvpnRoute::MacIp(EvpnMacIp {
                rd: make_rd(rd),
                esi: EthernetSegmentIdentifier::new(ESI),
                ethernet_tag: EthernetTagId(100),
                mac: MacAddress([0x02, 0, 0, 0, 0, 1]),
                ip: Some(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10))),
                label1: evpn_label(version),
                label2: None,
            }));
            mp
        }
        6 => {
            let mut mp = empty_reach(Afi::L2Vpn, Safi::Evpn, v4_hop(source));
            mp.evpn_announced.push(EvpnRoute::Imet(EvpnImet {
                rd: make_rd(rd),
                ethernet_tag: EthernetTagId(100),
                originator_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            }));
            mp
        }
        7 => {
            let mut mp = empty_reach(Afi::L2Vpn, Safi::Evpn, v4_hop(source));
            mp.evpn_announced.push(EvpnRoute::Es(EvpnEs {
                rd: make_rd(rd),
                esi: EthernetSegmentIdentifier::new(ESI),
                originator_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
            }));
            mp
        }
        8 => {
            let mut mp = empty_reach(Afi::L2Vpn, Safi::Evpn, v4_hop(source));
            mp.evpn_announced
                .push(EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
                    rd: make_rd(rd),
                    esi: EthernetSegmentIdentifier::ZERO,
                    ethernet_tag: EthernetTagId(100),
                    prefix: EvpnIpPrefixValue::V4(Ipv4Prefix::new(
                        Ipv4Addr::new(198, 51, 100, 0),
                        24,
                    )),
                    gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                    label: evpn_label(version),
                }));
            mp
        }
        9 => {
            let mut mp = empty_reach(Afi::BgpLs, Safi::BgpLs, v4_hop(source));
            mp.bgpls_announced.push(
                BgpLsNlri::try_new(BgpLsNlriType::Node, None, Bytes::from_static(LS_PAYLOAD))
                    .expect("valid BGP-LS NLRI"),
            );
            mp
        }
        10 => {
            let mut mp = empty_reach(Afi::BgpLs, Safi::BgpLsVpn, v4_hop(source));
            mp.bgpls_announced.push(
                BgpLsNlri::try_new(
                    BgpLsNlriType::Node,
                    Some(rd_bytes(rd)),
                    Bytes::from_static(LS_PAYLOAD),
                )
                .expect("valid BGP-LS VPN NLRI"),
            );
            mp
        }
        11 => {
            let mut mp = empty_reach(Afi::Ipv4, Safi::Unicast, v4_hop(source));
            mp.announced.push(NlriEntry {
                path_id: 0,
                prefix: super::validation::prefix(rd),
            });
            mp
        }
        _ => panic!("unknown fixture kind {kind}"),
    }
}

/// Withdraw every NLRI carried by `mp` with `MP_UNREACH_NLRI`.
pub(super) fn withdraw(mp: &MpReachNlri) -> UpdateMessage {
    let unreach = MpUnreachNlri {
        afi: mp.afi,
        safi: mp.safi,
        withdrawn: mp.announced.clone(),
        flowspec_withdrawn: mp.flowspec_announced.clone(),
        evpn_withdrawn: mp.evpn_announced.clone(),
        bgpls_withdrawn: mp.bgpls_announced.clone(),
        vpn_withdrawn: mp
            .vpn_announced
            .iter()
            .cloned()
            .map(|mut entry| {
                entry.nlri.labels.clear();
                entry
            })
            .collect(),
        labeled_withdrawn: mp
            .labeled_announced
            .iter()
            .cloned()
            .map(|mut entry| {
                entry.nlri.labels.clear();
                entry
            })
            .collect(),
        rtc_withdrawn: mp.rtc_announced.clone(),
        vpn_flowspec_withdrawn: mp.vpn_flowspec_announced.clone(),
    };
    UpdateMessage::build(
        &[],
        &[],
        &[PathAttribute::MpUnreachNlri(Box::new(unreach))],
        true,
        false,
        Ipv4UnicastMode::Body,
    )
}

fn base_attrs(mp: &MpReachNlri) -> Vec<PathAttribute> {
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(100),
    ];
    if matches!(mp.safi, Safi::Evpn | Safi::MplsVpn) {
        attrs.push(PathAttribute::ExtendedCommunities(vec![
            ExtendedCommunity::new(0x0002_fde8_0000_0001),
        ]));
    }
    attrs
}

/// RFC 7606 treat-as-withdraw input: the valid `MP_REACH` from `mp` with a
/// malformed ORIGIN (length 2, RFC 7606 §7.1) so the UPDATE withdraws its
/// routes without resetting the session.
pub(super) fn taw(mp: &MpReachNlri) -> UpdateMessage {
    let mut attrs = base_attrs(mp);
    attrs.retain(|attr| !matches!(attr, PathAttribute::Origin(_)));
    attrs.push(PathAttribute::MpReachNlri(Box::new(mp.clone())));
    let valid = UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body);
    let mut raw = Vec::with_capacity(valid.path_attributes.len() + 5);
    // ORIGIN, well-known transitive, length 2 (one extra octet).
    raw.extend_from_slice(&[0x40, 0x01, 0x02, 0x00, 0x00]);
    raw.extend_from_slice(&valid.path_attributes);
    UpdateMessage {
        path_attributes: Bytes::from(raw),
        ..valid
    }
}

/// RT-Constrain membership: target 0 is the default wildcard membership;
/// any other target is 65000:target with origin AS 65000.
pub(super) fn membership(target: u8) -> MpReachNlri {
    let mut mp = empty_reach(
        Afi::Ipv4,
        Safi::RtConstrain,
        IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    );
    let nlri = if target == 0 {
        RtcNlri::DEFAULT
    } else {
        RtcNlri::new(65_000, 0x0002_fde8_0000_0000 | u64::from(target), 96)
            .expect("valid RTC membership")
    };
    mp.rtc_announced.push(nlri);
    mp
}
