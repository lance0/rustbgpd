use super::*;
use rustbgpd_wire::{
    EvpnRoute, FlowSpecComponent, FlowSpecPrefix, FlowSpecRule, MplsLabelEntry, RouteDistinguisher,
    VpnNlri, VpnNlriEntry, VpnPrefix,
};

const VPN_RD: RouteDistinguisher = RouteDistinguisher::new([0, 0, 0xfd, 0xe8, 0, 0, 0, 1]);

fn v6_key(p: Ipv6Prefix) -> u32 {
    u32::try_from(base_prefix6_index(p, V6).expect("IPv6 route outside history keys")).unwrap()
}

fn vpn_key(n: &VpnNlri) -> u32 {
    assert_eq!(n.route_distinguisher, VPN_RD, "unexpected VPN RD");
    assert_eq!(n.labels.len(), 1, "unexpected VPN label stack");
    let VpnPrefix::V4 { addr, len } = n.prefix else {
        panic!("unexpected VPNv6 route");
    };
    let idx =
        base_prefix_index(Ipv4Prefix::new(addr, len), VPN).expect("VPN route outside history keys");
    assert_eq!(
        n.labels[0],
        MplsLabelEntry {
            label: 16 + u32::try_from(idx).unwrap(),
            traffic_class: 0,
            bottom_of_stack: true,
        },
        "unexpected VPN label"
    );
    u32::try_from(idx).unwrap()
}

fn evpn_key(r: &EvpnRoute) -> u32 {
    let EvpnRoute::Imet(m) = r else {
        panic!("unexpected EVPN route {r:?}");
    };
    assert_eq!(m.rd, VPN_RD, "unexpected EVPN RD");
    let idx = m.ethernet_tag.0.checked_sub(1).expect("EVPN tag 0");
    assert!(idx < EVPN, "EVPN index out of range");
    let IpAddr::V4(originator) = m.originator_ip else {
        panic!("unexpected EVPN IPv6 originator");
    };
    let [10, 9, 0, source] = originator.octets() else {
        panic!("unexpected EVPN originator {originator}");
    };
    assert_eq!(source, 3, "unexpected EVPN originator {originator}");
    idx
}

fn flow_key(rule: &FlowSpecRule) -> u32 {
    match rule.components.as_slice() {
        [FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(p))] => {
            let idx = base_prefix_index(*p, FLOW).expect("FlowSpec route outside history keys");
            u32::try_from(idx).unwrap()
        }
        _ => panic!("unexpected FlowSpec rule {rule:?}"),
    }
}

fn v6_entries(view: &mut View, list: &[NlriEntry], med: Option<u32>) {
    for e in list {
        assert_eq!(e.path_id, 0, "unexpected MP Add-Path id");
        let Prefix::V6(p) = e.prefix else {
            panic!("unexpected IPv4 prefix in IPv6 NLRI");
        };
        view.row(1, v6_key(p), 0, med);
    }
}

fn vpn_entries(view: &mut View, list: &[VpnNlriEntry], med: Option<u32>) {
    for e in list {
        assert_eq!(e.path_id, 0, "unexpected MP Add-Path id");
        view.row(2, vpn_key(&e.nlri), 0, med);
    }
}

fn evpn_entries(view: &mut View, list: &[EvpnRoute], med: Option<u32>) {
    for r in list {
        view.row(3, evpn_key(r), 0, med);
    }
}

fn flow_entries(view: &mut View, list: &[FlowSpecRule], med: Option<u32>) {
    for r in list {
        view.row(4, flow_key(r), 0, med);
    }
}

fn reach(view: &mut View, mp: &MpReachNlri, med: Option<u32>) {
    match (mp.afi, mp.safi) {
        (Afi::Ipv6, Safi::Unicast) => v6_entries(view, &mp.announced, med),
        (Afi::Ipv4, Safi::MplsVpn) => vpn_entries(view, &mp.vpn_announced, med),
        (Afi::L2Vpn, Safi::Evpn) => evpn_entries(view, &mp.evpn_announced, med),
        (Afi::Ipv4, Safi::FlowSpec) => flow_entries(view, &mp.flowspec_announced, med),
        (Afi::Ipv4, Safi::RtConstrain) => {
            assert_eq!(mp.rtc_announced, [rustbgpd_wire::RtcNlri::DEFAULT]);
            view.row(5, 0, 0, Some(1));
        }
        other => panic!("unexpected MP_REACH family {other:?}"),
    }
}

fn unreach(view: &mut View, mp: &MpUnreachNlri) {
    match (mp.afi, mp.safi) {
        (Afi::Ipv6, Safi::Unicast) if mp.withdrawn.is_empty() => view.eor(1),
        (Afi::Ipv6, Safi::Unicast) => v6_entries(view, &mp.withdrawn, None),
        (Afi::Ipv4, Safi::MplsVpn) if mp.vpn_withdrawn.is_empty() => view.eor(2),
        (Afi::Ipv4, Safi::MplsVpn) => vpn_entries(view, &mp.vpn_withdrawn, None),
        (Afi::L2Vpn, Safi::Evpn) if mp.evpn_withdrawn.is_empty() => view.eor(3),
        (Afi::L2Vpn, Safi::Evpn) => evpn_entries(view, &mp.evpn_withdrawn, None),
        (Afi::Ipv4, Safi::FlowSpec) if mp.flowspec_withdrawn.is_empty() => view.eor(4),
        (Afi::Ipv4, Safi::FlowSpec) => flow_entries(view, &mp.flowspec_withdrawn, None),
        (Afi::Ipv4, Safi::RtConstrain) if mp.rtc_withdrawn.is_empty() => view.eor(5),
        (Afi::Ipv4, Safi::RtConstrain) => panic!("unexpected RTC route"),
        other => panic!("unexpected MP_UNREACH family {other:?}"),
    }
}

pub(super) fn update(view: &mut View, u: &UpdateMessage, add: bool) {
    if u.withdrawn_routes.is_empty() && u.path_attributes.is_empty() && u.nlri.is_empty() {
        view.eor(0);
        return;
    }
    let parsed = u.parse(true, add, &[]).expect("strict UPDATE decode");
    let med = parsed
        .attributes
        .iter()
        .find_map(|attribute| match attribute {
            PathAttribute::Med(med) => Some(*med),
            _ => None,
        });
    view.tagged = observed_communities(&parsed.attributes).contains(&0xFFFF_0000);
    for e in &parsed.withdrawn {
        let idx =
            base_prefix_index(e.prefix, N + 1).expect("withdrawn IPv4 route outside history keys");
        view.row(
            0,
            u32::try_from(idx).unwrap(),
            if add { e.path_id } else { 0 },
            None,
        );
    }
    for e in &parsed.announced {
        let idx =
            base_prefix_index(e.prefix, N + 1).expect("announced IPv4 route outside history keys");
        view.row(
            0,
            u32::try_from(idx).unwrap(),
            e.path_id,
            Some(med.expect("missing IPv4 MED")),
        );
    }
    for attribute in &parsed.attributes {
        match attribute {
            PathAttribute::MpReachNlri(mp) => {
                assert!(
                    mp.safi == Safi::RtConstrain || med.is_some(),
                    "missing MP MED"
                );
                reach(view, mp, med);
            }
            PathAttribute::MpUnreachNlri(mp) => unreach(view, mp),
            _ => {}
        }
    }
}
