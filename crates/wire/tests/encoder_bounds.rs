//! Public encoder bounds tests for embedder-constructed wire types.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::Bytes;
use rustbgpd_wire::attribute::encode_path_attributes;
use rustbgpd_wire::constants::attr_flags;
use rustbgpd_wire::flowspec::{
    Ipv6PrefixOffset, try_encode_flowspec_nlri, try_encode_vpn_flowspec_nlri_for_afi,
};
use rustbgpd_wire::orf::encode_route_refresh_orf;
use rustbgpd_wire::{
    AddressPrefixOrf, Afi, EncodeError, EthernetSegmentIdentifier, EthernetTagId,
    EvpnIpPrefixRoute, EvpnIpPrefixValue, EvpnRoute, FlowSpecComponent, FlowSpecPrefix,
    FlowSpecRule, Ipv4NlriEntry, Ipv4Prefix, Ipv4UnicastMode, Ipv6Prefix, LabeledAddressFamily,
    LabeledNlri, LabeledNlriEntry, MpReachNlri, MpUnreachNlri, MplsLabel, MplsLabelEntry,
    NlriEntry, OrfAction, OrfEntries, OrfEntryGroup, OrfMatch, OrfPayload, OrfType, PathAttribute,
    Prefix, RawAttribute, RouteDistinguisher, Safi, UpdateMessage, VpnAddressFamily,
    VpnFlowSpecRule, VpnNlri, VpnNlriEntry, VpnPrefix, WhenToRefresh, encode_evpn_nlri,
    encode_labeled_nlri, encode_labeled_nlri_addpath, encode_labeled_withdraw_nlri,
    encode_labeled_withdraw_nlri_addpath, encode_vpn_nlri_addpath, encode_vpn_withdraw_nlri,
    encode_vpn_withdraw_nlri_addpath, encode_vpnv4_nlri, encode_vpnv6_nlri,
};

fn bad_v4() -> Ipv4Prefix {
    Ipv4Prefix {
        addr: Ipv4Addr::new(192, 0, 2, 0),
        len: 33,
    }
}

fn bad_v6() -> Ipv6Prefix {
    Ipv6Prefix {
        addr: "2001:db8::".parse().unwrap(),
        len: 129,
    }
}

fn empty_mp_reach(afi: Afi, safi: Safi, next_hop: IpAddr) -> MpReachNlri {
    MpReachNlri {
        afi,
        safi,
        next_hop,
        link_local_next_hop: None,
        announced: Vec::new(),
        flowspec_announced: Vec::new(),
        vpn_flowspec_announced: Vec::new(),
        evpn_announced: Vec::new(),
        bgpls_announced: Vec::new(),
        vpn_announced: Vec::new(),
        labeled_announced: Vec::new(),
        rtc_announced: Vec::new(),
    }
}

fn empty_mp_unreach(afi: Afi, safi: Safi) -> MpUnreachNlri {
    MpUnreachNlri {
        afi,
        safi,
        withdrawn: Vec::new(),
        flowspec_withdrawn: Vec::new(),
        vpn_flowspec_withdrawn: Vec::new(),
        evpn_withdrawn: Vec::new(),
        bgpls_withdrawn: Vec::new(),
        vpn_withdrawn: Vec::new(),
        labeled_withdrawn: Vec::new(),
        rtc_withdrawn: Vec::new(),
    }
}

#[test]
fn update_try_build_rejects_oversized_ipv4_prefix_len() {
    let entry = Ipv4NlriEntry {
        path_id: 7,
        prefix: bad_v4(),
    };
    for add_path in [false, true] {
        let err = UpdateMessage::try_build(
            std::slice::from_ref(&entry),
            &[],
            &[],
            true,
            add_path,
            Ipv4UnicastMode::Body,
        )
        .expect_err("announced IPv4 len 33 must return Err");
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { .. }),
            "{err:?}"
        );

        let err = UpdateMessage::try_build(
            &[],
            std::slice::from_ref(&entry),
            &[],
            true,
            add_path,
            Ipv4UnicastMode::Body,
        )
        .expect_err("withdrawn IPv4 len 33 must return Err");
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { .. }),
            "{err:?}"
        );

        let err = UpdateMessage::try_build_from_attribute_iter(
            std::slice::from_ref(&entry),
            &[],
            std::iter::empty(),
            true,
            add_path,
            Ipv4UnicastMode::Body,
        )
        .expect_err("try_build_from_attribute_iter IPv4 len 33 must return Err");
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { .. }),
            "{err:?}"
        );
    }
}

#[test]
fn mp_unicast_encoders_reject_oversized_prefix_len() {
    let cases = [
        (
            Afi::Ipv4,
            IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
            Prefix::V4(bad_v4()),
        ),
        (
            Afi::Ipv6,
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            Prefix::V6(bad_v6()),
        ),
    ];
    for (afi, next_hop, prefix) in cases {
        let entry = NlriEntry { path_id: 1, prefix };
        let mut reach = empty_mp_reach(afi, Safi::Unicast, next_hop);
        reach.announced.push(entry);
        let mut unreach = empty_mp_unreach(afi, Safi::Unicast);
        unreach.withdrawn.push(entry);

        for add_path in [false, true] {
            let mut buf = Vec::new();
            let err = encode_path_attributes(
                &[PathAttribute::MpReachNlri(Box::new(reach.clone()))],
                &mut buf,
                true,
                add_path,
            )
            .expect_err("MP_REACH oversized unicast prefix must return Err");
            assert!(
                matches!(err, EncodeError::ValueOutOfRange { .. }),
                "{err:?}"
            );

            buf.clear();
            let err = encode_path_attributes(
                &[PathAttribute::MpUnreachNlri(Box::new(unreach.clone()))],
                &mut buf,
                true,
                add_path,
            )
            .expect_err("MP_UNREACH oversized unicast prefix must return Err");
            assert!(
                matches!(err, EncodeError::ValueOutOfRange { .. }),
                "{err:?}"
            );

            let err = UpdateMessage::try_build(
                &[],
                &[],
                &[PathAttribute::MpReachNlri(Box::new(reach.clone()))],
                true,
                add_path,
                Ipv4UnicastMode::MpReach,
            )
            .expect_err("UpdateMessage::try_build MP_REACH oversized prefix must return Err");
            assert!(
                matches!(err, EncodeError::ValueOutOfRange { .. }),
                "{err:?}"
            );
        }
    }
}

#[test]
fn labeled_unicast_encoders_reject_oversized_prefix_len() {
    let label = MplsLabelEntry::try_new(100, 0, true).unwrap();
    let cases = [
        (LabeledAddressFamily::V4, Prefix::V4(bad_v4())),
        (LabeledAddressFamily::V6, Prefix::V6(bad_v6())),
    ];
    for (family, prefix) in cases {
        let nlri = LabeledNlri {
            labels: vec![label],
            prefix,
        };
        let ap = LabeledNlriEntry {
            path_id: 3,
            nlri: nlri.clone(),
        };
        let mut buf = vec![0xAA];
        let err = encode_labeled_nlri(std::slice::from_ref(&nlri), family, &mut buf)
            .expect_err("encode_labeled_nlri must reject oversized prefix");
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { .. }),
            "{err:?}"
        );
        assert_eq!(buf, vec![0xAA], "buffer restored on error");

        let err = encode_labeled_nlri_addpath(std::slice::from_ref(&ap), family, &mut buf)
            .expect_err("encode_labeled_nlri_addpath must reject oversized prefix");
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { .. }),
            "{err:?}"
        );
        assert_eq!(buf, vec![0xAA]);

        let err = encode_labeled_withdraw_nlri(std::slice::from_ref(&nlri), family, &mut buf)
            .expect_err("encode_labeled_withdraw_nlri must reject oversized prefix");
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { .. }),
            "{err:?}"
        );
        assert_eq!(buf, vec![0xAA]);

        let err = encode_labeled_withdraw_nlri_addpath(std::slice::from_ref(&ap), family, &mut buf)
            .expect_err("encode_labeled_withdraw_nlri_addpath must reject oversized prefix");
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { .. }),
            "{err:?}"
        );
        assert_eq!(buf, vec![0xAA]);
    }
}

#[test]
fn vpn_encoders_reject_oversized_prefix_len() {
    let label = MplsLabelEntry::try_new(100, 0, true).unwrap();
    let rd = RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]);
    let v4_nlri = VpnNlri {
        labels: vec![label],
        route_distinguisher: rd,
        prefix: VpnPrefix::V4 {
            addr: Ipv4Addr::new(192, 0, 2, 0),
            len: 33,
        },
    };
    let v6_nlri = VpnNlri {
        labels: vec![label],
        route_distinguisher: rd,
        prefix: VpnPrefix::V6 {
            addr: "2001:db8::".parse().unwrap(),
            len: 129,
        },
    };

    let mut buf = vec![0xBB];
    let err = encode_vpnv4_nlri(std::slice::from_ref(&v4_nlri), &mut buf)
        .expect_err("encode_vpnv4_nlri must reject len 33");
    assert!(
        matches!(err, EncodeError::ValueOutOfRange { .. }),
        "{err:?}"
    );
    assert_eq!(buf, vec![0xBB]);

    let err = encode_vpnv6_nlri(std::slice::from_ref(&v6_nlri), &mut buf)
        .expect_err("encode_vpnv6_nlri must reject len 129");
    assert!(
        matches!(err, EncodeError::ValueOutOfRange { .. }),
        "{err:?}"
    );
    assert_eq!(buf, vec![0xBB]);

    for (family, nlri) in [
        (VpnAddressFamily::V4, v4_nlri),
        (VpnAddressFamily::V6, v6_nlri),
    ] {
        let ap = VpnNlriEntry {
            path_id: 5,
            nlri: nlri.clone(),
        };
        let err = encode_vpn_nlri_addpath(std::slice::from_ref(&ap), family, &mut buf)
            .expect_err("encode_vpn_nlri_addpath must reject oversized prefix");
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { .. }),
            "{err:?}"
        );
        assert_eq!(buf, vec![0xBB]);

        let err = encode_vpn_withdraw_nlri(std::slice::from_ref(&nlri), family, &mut buf)
            .expect_err("encode_vpn_withdraw_nlri must reject oversized prefix");
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { .. }),
            "{err:?}"
        );
        assert_eq!(buf, vec![0xBB]);

        let err = encode_vpn_withdraw_nlri_addpath(std::slice::from_ref(&ap), family, &mut buf)
            .expect_err("encode_vpn_withdraw_nlri_addpath must reject oversized prefix");
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { .. }),
            "{err:?}"
        );
        assert_eq!(buf, vec![0xBB]);
    }
}

#[test]
fn orf_and_evpn_and_flowspec_encoders_reject_oversized_prefix_len() {
    for prefix in [Prefix::V4(bad_v4()), Prefix::V6(bad_v6())] {
        let payload = OrfPayload {
            when_to_refresh: WhenToRefresh::Immediate,
            groups: vec![OrfEntryGroup {
                orf_type: OrfType::AddressPrefix,
                entries: OrfEntries::AddressPrefix(vec![AddressPrefixOrf {
                    action: OrfAction::Add,
                    match_: OrfMatch::Permit,
                    sequence: 1,
                    min_len: 0,
                    max_len: 0,
                    prefix: Some(prefix),
                }]),
            }],
        };
        let mut buf = Vec::new();
        let err = encode_route_refresh_orf(&payload, &mut buf)
            .expect_err("ORF encoder must reject oversized prefix");
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { .. }),
            "{err:?}"
        );
    }

    let rd = RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]);
    let evpn_cases = [
        (
            EvpnIpPrefixValue::V4(bad_v4()),
            IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        ),
        (
            EvpnIpPrefixValue::V6(bad_v6()),
            IpAddr::V6(Ipv6Addr::UNSPECIFIED),
        ),
    ];
    for (prefix, gateway) in evpn_cases {
        let route = EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
            rd,
            esi: EthernetSegmentIdentifier([0; 10]),
            ethernet_tag: EthernetTagId(0),
            prefix,
            gateway,
            label: MplsLabel::new(100),
        });
        let mut buf = Vec::new();
        let err = encode_evpn_nlri(&[route], &mut buf)
            .expect_err("EVPN Type 5 encoder must reject oversized prefix");
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { .. }),
            "{err:?}"
        );
    }

    let v4_rule = FlowSpecRule {
        components: vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(
            bad_v4(),
        ))],
    };
    let v6_rule = FlowSpecRule {
        components: vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V6(
            Ipv6PrefixOffset {
                prefix: bad_v6(),
                offset: 0,
            },
        ))],
    };
    let mut buf = Vec::new();
    assert!(matches!(
        try_encode_flowspec_nlri(std::slice::from_ref(&v4_rule), &mut buf, Afi::Ipv4),
        Err(EncodeError::ValueOutOfRange { .. })
    ));
    assert!(matches!(
        try_encode_flowspec_nlri(std::slice::from_ref(&v6_rule), &mut buf, Afi::Ipv6),
        Err(EncodeError::ValueOutOfRange { .. })
    ));
    assert!(matches!(
        try_encode_vpn_flowspec_nlri_for_afi(
            &[VpnFlowSpecRule { rd, rule: v4_rule }],
            &mut buf,
            Afi::Ipv4
        ),
        Err(EncodeError::ValueOutOfRange { .. })
    ));
    assert!(matches!(
        try_encode_vpn_flowspec_nlri_for_afi(
            &[VpnFlowSpecRule { rd, rule: v6_rule }],
            &mut buf,
            Afi::Ipv6
        ),
        Err(EncodeError::ValueOutOfRange { .. })
    ));
}

#[test]
fn encode_path_attributes_rejects_attribute_value_over_u16_max() {
    let attrs = [PathAttribute::Unknown(RawAttribute {
        flags: attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
        type_code: 200,
        data: Bytes::from(vec![0xAA; 70_000]),
    })];
    let mut buf = Vec::new();
    let err = encode_path_attributes(&attrs, &mut buf, true, false)
        .expect_err("70,000-byte attribute value must fail instead of wrapping u16 length");
    assert!(
        matches!(
            err,
            EncodeError::ValueOutOfRange {
                field: "attribute length",
                ..
            }
        ),
        "{err:?}"
    );
    assert!(buf.is_empty(), "buffer must stay clean on error");
}

#[test]
fn encode_path_attributes_rejects_empty_community_and_cluster_lists() {
    let empty_attrs = [
        PathAttribute::Communities(Vec::new()),
        PathAttribute::CommunitiesPartial(Vec::new()),
        PathAttribute::ExtendedCommunities(Vec::new()),
        PathAttribute::ExtendedCommunitiesPartial(Vec::new()),
        PathAttribute::Ipv6ExtendedCommunities(Vec::new()),
        PathAttribute::Ipv6ExtendedCommunitiesPartial(Vec::new()),
        PathAttribute::LargeCommunities(Vec::new()),
        PathAttribute::LargeCommunitiesPartial(Vec::new()),
        PathAttribute::ClusterList(Vec::new()),
    ];
    for attr in empty_attrs {
        let mut buf = Vec::new();
        let Err(err) = encode_path_attributes(std::slice::from_ref(&attr), &mut buf, true, false)
        else {
            panic!("empty {attr:?} must return Err");
        };
        assert!(
            matches!(err, EncodeError::ValueOutOfRange { .. }),
            "{attr:?}: {err:?}"
        );
        assert!(buf.is_empty(), "{attr:?}: buffer must stay clean on error");
    }
}
