//! RT 64512:200 routes outside the sliding windows. Policy and RTC gate
//! the whole set at the receiver; only split horizon is applied here.

use super::{
    Afi, AsPath, ENCAP_VXLAN, EthernetSegmentIdentifier, EthernetTagId, EvpnIpPrefixRoute,
    EvpnIpPrefixValue, EvpnMacIp, EvpnRoute, ExtendedCommunity, IpAddr, Ipv4Addr, Ipv4Prefix,
    MacAddress, Message, MpReachNlri, MplsLabel, Origin, PathAttribute, RouteDistinguisher, Safi,
    UpdateMessage, build_update, next_hop,
};
use rustbgpd_evpn_load::synth_esi;
use rustbgpd_wire::{EvpnEadPerEs, EvpnEadPerEvi, EvpnEs, EvpnImet};

#[derive(Clone, Copy, Debug, Default)]
pub(super) enum Stage {
    #[default]
    Empty,
    Home,
    Away,
    Back,
    Sticky,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Row {
    pub(super) route: EvpnRoute,
    pub(super) origin: u32,
    pub(super) mobility: Option<(u32, bool)>,
}

const HOME: u32 = 0;
const AWAY: u32 = 3;
const TAG: EthernetTagId = EthernetTagId(200);
const MOVING_RD: RouteDistinguisher = RouteDistinguisher([0, 0, 0xfc, 0, 0, 0, 0, 200]);
const HOST: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));

// Withdrawals reconstructed from keys can have zeroed labels, ESI or gateway.
// Compare the full Row, not just this key, when checking the installed table.
pub(super) fn key_eq(a: &EvpnRoute, b: &EvpnRoute) -> bool {
    a.key() == b.key()
}

fn mac_ip(origin: u32, rd: RouteDistinguisher) -> EvpnRoute {
    EvpnRoute::MacIp(EvpnMacIp {
        rd,
        esi: EthernetSegmentIdentifier(synth_esi(origin)),
        ethernet_tag: TAG,
        mac: MacAddress([0x02, 0x20, 0, 0, 0, 1]),
        ip: Some(HOST),
        label1: MplsLabel::new(10_200 + origin),
        label2: Some(MplsLabel::new(50_200 + origin)),
    })
}

// Each origin keeps a sibling of the moving MAC with exactly the same tag
// and IP but a distinct RD. Neither sibling takes part in the competition.
fn fixed(origin: u32) -> [EvpnRoute; 4] {
    let esi = EthernetSegmentIdentifier(synth_esi(origin));
    let originator_ip = next_hop(origin);
    let assigned = if origin == HOME { 201 } else { 203 };
    let rd = RouteDistinguisher([0, 0, 0xfc, 0, 0, 0, 0, assigned]);
    let sibling = mac_ip(origin, rd);
    // RFC 9136 §3.2: the gateway and ESI overlay indices must not both
    // be nonzero in one Type 5 announcement.
    if origin == HOME {
        [
            EvpnRoute::EadPerEvi(EvpnEadPerEvi {
                rd,
                esi,
                ethernet_tag: TAG,
                label: MplsLabel::new(10_200),
            }),
            EvpnRoute::Imet(EvpnImet {
                rd,
                ethernet_tag: TAG,
                originator_ip,
            }),
            EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
                rd,
                esi: EthernetSegmentIdentifier::ZERO,
                ethernet_tag: TAG,
                prefix: EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)),
                gateway: HOST,
                label: MplsLabel::new(50_200),
            }),
            sibling,
        ]
    } else {
        [
            EvpnRoute::EadPerEs(EvpnEadPerEs {
                rd,
                esi,
                ethernet_tag: EthernetTagId::MAX_ET,
                label: MplsLabel::new(0),
            }),
            EvpnRoute::Es(EvpnEs {
                rd,
                esi,
                originator_ip,
            }),
            EvpnRoute::IpPrefix(EvpnIpPrefixRoute {
                rd,
                esi,
                ethernet_tag: TAG,
                prefix: EvpnIpPrefixValue::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
                gateway: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                label: MplsLabel::new(50_203),
            }),
            sibling,
        ]
    }
}

// Each change announces a new winner without withdrawing its competitor.
// Sticky must beat Back even with a lower sequence and a higher router ID.
fn winner(stage: Stage) -> Row {
    let (origin, sequence, sticky) = match stage {
        Stage::Home => (HOME, 1, false),
        Stage::Away => (AWAY, 2, false),
        Stage::Back => (HOME, 3, false),
        Stage::Sticky => (AWAY, 0, true),
        Stage::Empty => unreachable!("no mobility winner in an empty table"),
    };
    Row {
        route: mac_ip(origin, MOVING_RD),
        origin,
        mobility: Some((sequence, sticky)),
    }
}

pub(super) fn expected(me: u32, stage: Stage) -> Vec<Row> {
    if matches!(stage, Stage::Empty) {
        return Vec::new();
    }
    let best = winner(stage);
    let fixed_count = if matches!(me, HOME | AWAY) { 4 } else { 8 };
    let mut rows = Vec::with_capacity(fixed_count + usize::from(best.origin != me));
    for origin in [HOME, AWAY] {
        if origin != me {
            rows.extend(fixed(origin).into_iter().map(|route| Row {
                route,
                origin,
                mobility: None,
            }));
        }
    }
    // The RR exports one global best; its own source gets no runner-up.
    if best.origin != me {
        rows.push(best);
    }
    rows
}

fn announce(origin: u32, routes: Vec<EvpnRoute>, mobility: Option<(u32, bool)>) -> (u32, Message) {
    let rt = ExtendedCommunity::new(0x0002_FC00_0000_00C8);
    let vxlan = ExtendedCommunity::new(ENCAP_VXLAN);
    let communities = match mobility {
        Some((sequence, sticky)) => {
            vec![rt, vxlan, ExtendedCommunity::mac_mobility(sticky, sequence)]
        }
        None => vec![rt, vxlan],
    };
    let attrs = [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(100),
        PathAttribute::ExtendedCommunities(communities),
        PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::L2Vpn,
            safi: Safi::Evpn,
            next_hop: next_hop(origin),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: routes,
            bgpls_announced: vec![],
            vpn_announced: vec![],
            labeled_announced: vec![],
            rtc_announced: vec![],
            vpn_flowspec_announced: vec![],
        })),
    ];
    let update = UpdateMessage::build(
        &[],
        &[],
        &attrs,
        true,
        false,
        rustbgpd_wire::Ipv4UnicastMode::Body,
    );
    (origin, Message::Update(update))
}

pub(super) fn transition(from: Stage, to: Stage) -> Vec<(u32, Message)> {
    use Stage::{Away, Back, Empty, Home, Sticky};
    match (from, to) {
        (Empty, Home) | (Home, Away) | (Away, Back) | (Back, Sticky) => {
            let best = winner(to);
            let change = announce(best.origin, vec![best.route], best.mobility);
            if matches!(from, Empty) {
                vec![
                    announce(HOME, fixed(HOME).into(), None),
                    announce(AWAY, fixed(AWAY).into(), None),
                    change,
                ]
            } else {
                vec![change]
            }
        }
        (Sticky, Empty) => [HOME, AWAY]
            .into_iter()
            .map(|origin| {
                let mut routes = Vec::with_capacity(5);
                routes.extend(fixed(origin));
                routes.push(mac_ip(origin, MOVING_RD));
                (origin, build_update(origin, vec![], routes))
            })
            .collect(),
        _ => panic!("invalid fixture transition {from:?} -> {to:?}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn apply(candidates: &mut Vec<Row>, origin: u32, message: Message) {
        let Message::Update(update) = message else {
            panic!("expected UPDATE")
        };
        let parsed = update.parse_revised(true, true, false, &[]).unwrap();
        assert!(parsed.malformed.is_empty(), "{:?}", parsed.malformed);
        let attrs = parsed.update.attributes;
        let communities = attrs.iter().find_map(PathAttribute::extended_communities);
        for attr in &attrs {
            match attr {
                PathAttribute::MpReachNlri(mp) => {
                    assert_eq!(mp.next_hop, next_hop(origin));
                    let ecs = communities.unwrap();
                    assert!(ecs.contains(&ExtendedCommunity::new(0x0002_FC00_0000_00C8)));
                    assert!(ecs.contains(&ExtendedCommunity::new(ENCAP_VXLAN)));
                    let mobility = ecs
                        .iter()
                        .find_map(|ec| ec.as_mac_mobility())
                        .map(|(sticky, seq)| (seq, sticky));
                    for route in &mp.evpn_announced {
                        candidates.retain(|r| r.origin != origin || !key_eq(&r.route, route));
                        candidates.push(Row {
                            origin,
                            route: route.clone(),
                            mobility,
                        });
                    }
                }
                PathAttribute::MpUnreachNlri(mp) => {
                    for route in &mp.evpn_withdrawn {
                        let index = candidates
                            .iter()
                            .position(|r| r.origin == origin && key_eq(&r.route, route))
                            .unwrap();
                        candidates.swap_remove(index);
                    }
                }
                _ => {}
            }
        }
    }

    #[test]
    fn wire_candidates_move_back_lose_to_sticky_and_both_withdraw() {
        use Stage::{Away, Back, Empty, Home, Sticky};
        let mut candidates = Vec::new();
        for (from, to, count, selected) in [
            (Empty, Home, 9, Some((0, 1, false))),
            (Home, Away, 10, Some((3, 2, false))),
            (Away, Back, 10, Some((0, 3, false))),
            (Back, Sticky, 10, Some((3, 0, true))),
            (Sticky, Empty, 0, None),
        ] {
            for (origin, message) in transition(from, to) {
                apply(&mut candidates, origin, message);
            }
            assert_eq!(candidates.len(), count, "{to:?}");
            let best = candidates
                .iter()
                .filter(|r| r.mobility.is_some())
                .max_by_key(|r| {
                    let (seq, sticky) = r.mobility.unwrap();
                    (sticky, seq)
                });
            assert_eq!(
                best.map(|r| {
                    let (seq, sticky) = r.mobility.unwrap();
                    (r.origin, seq, sticky)
                }),
                selected
            );
            for me in [HOME, AWAY, 11] {
                let mut view = expected(me, to);
                for row in &candidates {
                    if row.origin != me && (row.mobility.is_none() || Some(row) == best) {
                        let index = view.iter().position(|r| r == row).unwrap();
                        view.swap_remove(index);
                    }
                }
                assert!(view.is_empty(), "extra routes for {me} at {to:?}: {view:?}");
            }
        }
    }

    #[test]
    fn type5_withdrawal_does_not_need_the_original_overlay_index_or_label() {
        let mut overlays = [0; 2];
        for row in expected(11, Stage::Home) {
            if let EvpnRoute::IpPrefix(mut prefix) = row.route {
                assert_ne!(prefix.esi.is_zero(), prefix.gateway.is_unspecified());
                overlays[usize::from(prefix.esi.is_zero())] += 1;
                assert_ne!(prefix.label.value(), 0);
                let original = EvpnRoute::IpPrefix(prefix);
                prefix.esi = EthernetSegmentIdentifier::ZERO;
                prefix.gateway = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
                prefix.label = MplsLabel::new(0);
                assert!(key_eq(&original, &EvpnRoute::IpPrefix(prefix)));
            }
        }
        assert_eq!(overlays, [1, 1], "one ESI and one gateway overlay index");
    }

    #[test]
    fn only_the_rd_separates_the_three_mac_keys() {
        let home = winner(Stage::Home);
        let away = winner(Stage::Away);
        assert_ne!(home.route, away.route);
        assert!(key_eq(&home.route, &away.route));
        let mut keys = std::collections::BTreeSet::new();
        for row in expected(11, Stage::Back) {
            if let EvpnRoute::MacIp(mut mac) = row.route {
                assert!(keys.insert(mac.rd));
                mac.rd = MOVING_RD;
                assert!(key_eq(&home.route, &EvpnRoute::MacIp(mac)));
            }
        }
        assert_eq!(keys.len(), 3);
    }
}
