//! Public encoder bounds tests for embedder-constructed wire types.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use bytes::Bytes;
use rustbgpd_wire::attribute::encode_path_attributes;
use rustbgpd_wire::bgpls::{BgpLsNlri, BgpLsNlriType};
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
fn unsupported_mp_pairs_do_not_fall_through_to_unicast() {
    for (afi, safi) in [
        (Afi::L2Vpn, Safi::Unicast),
        (Afi::Ipv4, Safi::Evpn),
        (Afi::Ipv6, Safi::RtConstrain),
        (Afi::BgpLs, Safi::MplsVpn),
    ] {
        let reach = empty_mp_reach(afi, safi, IpAddr::V4(Ipv4Addr::LOCALHOST));
        for attr in [
            PathAttribute::MpReachNlri(Box::new(reach)),
            PathAttribute::MpUnreachNlri(Box::new(empty_mp_unreach(afi, safi))),
        ] {
            let mut buf = vec![0xaa];
            let error = EncodeError::ValueOutOfRange {
                field: "MP AFI/SAFI",
                value: format!("{}/{}", afi as u16, safi as u8),
            };
            let attrs = [attr];
            assert_eq!(
                encode_path_attributes(&attrs, &mut buf, true, false),
                Err(error.clone())
            );
            assert_eq!(buf, [0xaa]);
            assert_eq!(
                UpdateMessage::try_build(&[], &[], &attrs, true, false, Ipv4UnicastMode::MpReach)
                    .unwrap_err(),
                error
            );
        }
    }
}

#[test]
fn fallible_encoders_reject_a_non_link_local_second_next_hop() {
    for (afi, safi) in [
        (Afi::Ipv6, Safi::Unicast),
        (Afi::Ipv6, Safi::LabeledUnicast),
        (Afi::Ipv6, Safi::MplsVpn),
        (Afi::BgpLs, Safi::BgpLs),
        (Afi::BgpLs, Safi::BgpLsVpn),
    ] {
        let mut reach = empty_mp_reach(afi, safi, "2001:db8::1".parse().unwrap());
        reach.link_local_next_hop = Some("fec0::1".parse().unwrap());
        let attrs = [PathAttribute::MpReachNlri(Box::new(reach))];
        let mut buf = vec![0xbb];
        let error = encode_path_attributes(&attrs, &mut buf, true, false).unwrap_err();
        assert_eq!(buf, [0xbb]);
        assert_eq!(
            error,
            EncodeError::ValueOutOfRange {
                field: "MP_REACH link-local next hop",
                value: "fec0::1".into(),
            }
        );
        assert_eq!(
            UpdateMessage::try_build(&[], &[], &attrs, true, false, Ipv4UnicastMode::MpReach)
                .unwrap_err(),
            error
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

#[test]
fn attribute_length_boundary_65535_succeeds_and_65536_fails() {
    let ok_attr = [PathAttribute::Unknown(RawAttribute {
        flags: attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
        type_code: 200,
        data: Bytes::from(vec![0x55; 65_535]),
    })];
    let mut ok_buf = Vec::new();
    encode_path_attributes(&ok_attr, &mut ok_buf, true, false)
        .expect("exact 65,535-byte attribute value must succeed");
    assert_eq!(ok_buf.len(), 4 + 65_535);
    assert_eq!(u16::from_be_bytes([ok_buf[2], ok_buf[3]]), 65_535);

    let too_big = [PathAttribute::Unknown(RawAttribute {
        flags: attr_flags::OPTIONAL | attr_flags::TRANSITIVE,
        type_code: 200,
        data: Bytes::from(vec![0x55; 65_536]),
    })];
    let mut bad_buf = vec![0xDE, 0xAD, 0xBE, 0xEF];
    let err = encode_path_attributes(&too_big, &mut bad_buf, true, false)
        .expect_err("65,536-byte attribute value must fail");
    assert!(
        matches!(
            err,
            EncodeError::ValueOutOfRange {
                field: "attribute length",
                ref value,
            } if value == "65536"
        ),
        "{err:?}"
    );
    assert_eq!(bad_buf, vec![0xDE, 0xAD, 0xBE, 0xEF]);
}

#[test]
fn as_path_whose_2byte_form_fits_but_as4_path_exceeds_65535_fails_and_leaves_buf_unchanged() {
    // 16,384 ASNs with one 4-byte ASN (65536) and 16,383 2-byte ASNs:
    // 2-byte AS_PATH is 32,898 bytes (<= 65,535), while AS4_PATH is 65,666 bytes (> 65,535).
    let mut segments = Vec::new();
    let mut remaining = 16_384_usize;
    let mut first = true;
    while remaining > 0 {
        let take = remaining.min(255);
        let mut asns = vec![65_001_u32; take];
        if first {
            asns[0] = 65_536;
            first = false;
        }
        segments.push(rustbgpd_wire::AsPathSegment::AsSequence(asns));
        remaining -= take;
    }
    let attrs = [PathAttribute::AsPath(rustbgpd_wire::AsPath { segments })];
    let mut buf = vec![0x11, 0x22, 0x33];
    let err = encode_path_attributes(&attrs, &mut buf, false, false)
        .expect_err("AS4_PATH exceeding 65,535 bytes must fail");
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
    assert_eq!(
        buf,
        vec![0x11, 0x22, 0x33],
        "AS_PATH written before AS4_PATH failed must be rolled back"
    );
}

#[test]
fn partial_output_is_truncated_on_error_for_attrs_evpn_and_orf() {
    // 1. Path attributes: valid Origin followed by invalid empty Communities.
    let attrs = [
        PathAttribute::Origin(rustbgpd_wire::Origin::Igp),
        PathAttribute::Communities(Vec::new()),
    ];
    let mut buf = vec![0xCA, 0xFE];
    assert!(encode_path_attributes(&attrs, &mut buf, true, false).is_err());
    assert_eq!(buf, vec![0xCA, 0xFE]);

    // 2. EVPN: valid IMET followed by invalid Type 5 prefix length (> 32).
    let valid_imet = EvpnRoute::Imet(rustbgpd_wire::EvpnImet {
        rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]),
        ethernet_tag: EthernetTagId(10),
        originator_ip: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)),
    });
    let invalid_t5 = EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
        rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]),
        esi: EthernetSegmentIdentifier::ZERO,
        ethernet_tag: EthernetTagId(0),
        prefix: EvpnIpPrefixValue::V4(Ipv4Prefix {
            addr: Ipv4Addr::new(10, 0, 0, 0),
            len: 33,
        }),
        gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        label: MplsLabel::new(100),
    });
    let mut evpn_buf = vec![0xBE, 0xEF];
    assert!(encode_evpn_nlri(&[valid_imet, invalid_t5], &mut evpn_buf).is_err());
    assert_eq!(evpn_buf, vec![0xBE, 0xEF]);

    // 3. ORF: valid RemoveAll group followed by invalid IPv4 prefix length (> 32).
    let payload = OrfPayload {
        when_to_refresh: WhenToRefresh::Immediate,
        groups: vec![
            OrfEntryGroup {
                orf_type: OrfType::AddressPrefix,
                entries: OrfEntries::AddressPrefix(vec![AddressPrefixOrf {
                    action: OrfAction::RemoveAll,
                    match_: OrfMatch::Permit,
                    sequence: 0,
                    min_len: 0,
                    max_len: 0,
                    prefix: None,
                }]),
            },
            OrfEntryGroup {
                orf_type: OrfType::AddressPrefix,
                entries: OrfEntries::AddressPrefix(vec![AddressPrefixOrf {
                    action: OrfAction::Add,
                    match_: OrfMatch::Permit,
                    sequence: 10,
                    min_len: 0,
                    max_len: 32,
                    prefix: Some(Prefix::V4(Ipv4Prefix {
                        addr: Ipv4Addr::new(10, 0, 0, 0),
                        len: 33,
                    })),
                }]),
            },
        ],
    };
    let mut orf_buf = vec![0xAB, 0xCD];
    assert!(encode_route_refresh_orf(&payload, &mut orf_buf).is_err());
    assert_eq!(orf_buf, vec![0xAB, 0xCD]);
}

#[test]
fn mp_unicast_encoders_reject_prefix_family_mismatch() {
    let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 8));
    let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));
    let cases = [
        (Afi::Ipv6, IpAddr::V6("2001:db8::1".parse().unwrap()), v4),
        (Afi::Ipv4, IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1)), v6),
    ];
    for (afi, next_hop, prefix) in cases {
        let entry = NlriEntry { path_id: 1, prefix };
        let reach = MpReachNlri::unicast(afi, next_hop, vec![entry]);
        let unreach = MpUnreachNlri::unicast(afi, vec![entry]);
        for attr in [
            PathAttribute::MpReachNlri(Box::new(reach)),
            PathAttribute::MpUnreachNlri(Box::new(unreach)),
        ] {
            let attrs = [attr];
            let mut buf = vec![0x5a];
            let error = encode_path_attributes(&attrs, &mut buf, true, false).unwrap_err();
            assert!(
                matches!(
                    error,
                    EncodeError::ValueOutOfRange {
                        field: "MP NLRI family",
                        ..
                    }
                ),
                "{error:?}"
            );
            assert_eq!(buf, [0x5a]);
        }
    }
}

#[test]
fn mp_reach_two_next_hop_vpnv6_and_bgpls_bytes_are_unchanged() {
    let global: Ipv6Addr = "2001:db8::7".parse().unwrap();
    let local: Ipv6Addr = "fe80::9".parse().unwrap();
    let rd = RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]);
    let vpn = VpnNlri {
        labels: vec![MplsLabelEntry::try_new(100, 0, true).unwrap()],
        route_distinguisher: rd,
        prefix: VpnPrefix::V6 {
            addr: "2001:db8:100::".parse().unwrap(),
            len: 48,
        },
    };
    let mut vpn_reach = empty_mp_reach(Afi::Ipv6, Safi::MplsVpn, IpAddr::V6(global));
    vpn_reach.link_local_next_hop = Some(local);
    vpn_reach.vpn_announced = vec![VpnNlriEntry {
        path_id: 0,
        nlri: vpn,
    }];
    let mut vpn_actual = Vec::new();
    encode_path_attributes(
        &[PathAttribute::MpReachNlri(Box::new(vpn_reach))],
        &mut vpn_actual,
        true,
        false,
    )
    .unwrap();
    let vpn_before: Vec<u8> = vec![
        0x80, 0x0e, 0x47, 0x00, 0x02, 0x80, 0x30, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x07, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x88, 0x00, 0x06, 0x41,
        0x00, 0x00, 0xfd, 0xe8, 0x00, 0x00, 0x00, 0x01, 0x20, 0x01, 0x0d, 0xb8, 0x01, 0x00,
    ];
    assert_eq!(
        vpn_actual, vpn_before,
        "VPNv6 two-next-hop encoding changed"
    );

    let route = BgpLsNlri::try_new(
        BgpLsNlriType::Node,
        None,
        Bytes::from_static(&[
            2, 0, 0, 0, 0, 0, 0, 0, 42, // IS-IS L2, identifier
            0, 1, 0, 1, 0xAA, // one descriptor TLV
        ]),
    )
    .unwrap();
    let mut ls_reach = empty_mp_reach(Afi::BgpLs, Safi::BgpLs, IpAddr::V6(global));
    ls_reach.link_local_next_hop = Some(local);
    ls_reach.bgpls_announced = vec![route];
    let mut ls_actual = Vec::new();
    encode_path_attributes(
        &[PathAttribute::MpReachNlri(Box::new(ls_reach))],
        &mut ls_actual,
        true,
        false,
    )
    .unwrap();
    let ls_before: Vec<u8> = vec![
        0x80, 0x0e, 0x37, 0x40, 0x04, 0x47, 0x20, 0x20, 0x01, 0x0d, 0xb8, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x07, 0xfe, 0x80, 0x00, 0x00, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x09, 0x00, 0x00, 0x01, 0x00, 0x0e, 0x02,
        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x2a, 0x00, 0x01, 0x00, 0x01, 0xaa,
    ];
    assert_eq!(ls_actual, ls_before, "BGP-LS two-next-hop encoding changed");
}

#[test]
fn mp_reach_encoders_reject_unrepresentable_next_hops() {
    let v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 1));
    let v6: IpAddr = "2001:db8::1".parse().unwrap();
    let ll: Ipv6Addr = "fe80::1".parse().unwrap();
    for (afi, safi, next_hop) in [
        (Afi::Ipv6, Safi::Unicast, v4),
        (Afi::Ipv6, Safi::LabeledUnicast, v4),
        (Afi::Ipv6, Safi::MplsVpn, v4),
    ] {
        let reach = empty_mp_reach(afi, safi, next_hop);
        let attrs = [PathAttribute::MpReachNlri(Box::new(reach))];
        let mut buf = vec![0x6b];
        let error = encode_path_attributes(&attrs, &mut buf, true, false).unwrap_err();
        assert!(
            matches!(
                error,
                EncodeError::ValueOutOfRange {
                    field: "MP_REACH next hop",
                    ..
                }
            ),
            "{afi:?}/{safi:?}: {error:?}"
        );
        assert_eq!(buf, [0x6b]);
    }
    for (afi, safi, next_hop) in [
        (Afi::Ipv4, Safi::Unicast, v4),
        (Afi::Ipv4, Safi::MplsVpn, v4),
        (Afi::L2Vpn, Safi::Evpn, v6),
        (Afi::Ipv6, Safi::FlowSpec, v6),
    ] {
        let mut reach = empty_mp_reach(afi, safi, next_hop);
        reach.link_local_next_hop = Some(ll);
        let attrs = [PathAttribute::MpReachNlri(Box::new(reach))];
        let mut buf = vec![0x7c];
        let error = encode_path_attributes(&attrs, &mut buf, true, false).unwrap_err();
        assert!(
            matches!(
                error,
                EncodeError::ValueOutOfRange {
                    field: "MP_REACH link-local next hop",
                    ..
                }
            ),
            "{afi:?}/{safi:?}: {error:?}"
        );
        assert_eq!(buf, [0x7c]);
    }
}
