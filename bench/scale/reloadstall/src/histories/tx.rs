use super::*;
use rustbgpd_wire::evpn::{EthernetTagId, EvpnImet, EvpnRoute, RouteDistinguisher};
use rustbgpd_wire::flowspec::{FlowSpecComponent, FlowSpecPrefix, FlowSpecRule};
use rustbgpd_wire::update::Ipv4UnicastMode::Body;
use rustbgpd_wire::vpn::{MplsLabelEntry, VpnNlri, VpnNlriEntry, VpnPrefix};
use rustbgpd_wire::ExtendedCommunity;

const RD: RouteDistinguisher = RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 1]);
fn mp_reach(afi: Afi, safi: Safi, next_hop: IpAddr) -> MpReachNlri {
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
fn mp_unreach(afi: Afi, safi: Safi) -> PathAttribute {
    PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
        afi,
        safi,
        withdrawn: vec![],
        flowspec_withdrawn: vec![],
        evpn_withdrawn: vec![],
        bgpls_withdrawn: vec![],
        labeled_withdrawn: vec![],
        vpn_withdrawn: vec![],
        rtc_withdrawn: vec![],
        vpn_flowspec_withdrawn: vec![],
    }))
}
fn nh(id: u32) -> Ipv4Addr {
    Ipv4Addr::new(10, 9, 0, u8::try_from(id).unwrap())
}
fn attrs(med: u32) -> Vec<PathAttribute> {
    vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(100),
        PathAttribute::Med(med),
    ]
}
fn v4_attrs(id: u32, med: u32) -> Vec<PathAttribute> {
    let mut a = attrs(med);
    a.insert(2, PathAttribute::NextHop(nh(id)));
    a
}
type Entries<'a> = &'a [Ipv4NlriEntry];
type Attrs<'a> = &'a [PathAttribute];
fn v4_update(a: Entries<'_>, w: Entries<'_>, attrs: Attrs<'_>) -> Message {
    Message::Update(UpdateMessage::build(a, w, attrs, true, false, Body))
}
fn send_mp(
    s: &mut Stream,
    afi: Afi,
    safi: Safi,
    nh: IpAddr,
    rt: bool,
    fill: impl FnOnce(&mut MpReachNlri),
) {
    let mut mp = mp_reach(afi, safi, nh);
    fill(&mut mp);
    let mut attrs = attrs(1);
    if rt {
        let ec = ExtendedCommunity::new(0x0002_FDE8_0000_0064);
        attrs.push(PathAttribute::ExtendedCommunities(vec![ec]));
    }
    attrs.push(PathAttribute::MpReachNlri(Box::new(mp)));
    super::wire::send(s, v4_update(&[], &[], &attrs));
}
pub(super) fn send_v4(s: &mut Stream, id: u32, lo: u32, hi: u32) {
    for start in (lo..hi).step_by(NLRI_PER_MSG) {
        let end = (start + NLRI_PER_MSG as u32).min(hi);
        let entries: Vec<_> = (start..end)
            .map(|i| Ipv4NlriEntry {
                path_id: 0,
                prefix: base_prefix(i),
            })
            .collect();
        let attrs = v4_attrs(id, 1);
        super::wire::send(s, v4_update(&entries, &[], &attrs));
    }
}
fn send_v6(s: &mut Stream, id: u32) {
    let next_hop = IpAddr::V6(stub_next_hop6(id));
    for start in (0..V6).step_by(NLRI6_PER_MSG) {
        let end = (start + NLRI6_PER_MSG as u32).min(V6);
        let entries: Vec<_> = (start..end)
            .map(|i| NlriEntry {
                path_id: 0,
                prefix: Prefix::V6(base_prefix6(i)),
            })
            .collect();
        send_mp(s, Afi::Ipv6, Safi::Unicast, next_hop, false, |mp| {
            mp.announced = entries;
        });
    }
}
fn send_vpn(s: &mut Stream, id: u32) {
    let next_hop = IpAddr::V4(nh(id));
    for start in (0..VPN).step_by(200) {
        let end = (start + 200).min(VPN);
        let entries: Vec<_> = (start..end)
            .map(|i| VpnNlriEntry {
                path_id: 0,
                nlri: VpnNlri {
                    labels: vec![MplsLabelEntry::try_new(16 + i, 0, true).unwrap()],
                    route_distinguisher: RD,
                    prefix: VpnPrefix::v4(base_prefix(i).addr, 24).unwrap(),
                },
            })
            .collect();
        send_mp(s, Afi::Ipv4, Safi::MplsVpn, next_hop, true, |mp| {
            mp.vpn_announced = entries;
        });
    }
}
fn send_evpn(s: &mut Stream, id: u32) {
    let next_hop = IpAddr::V4(nh(id));
    for start in (0..EVPN).step_by(180) {
        let end = (start + 180).min(EVPN);
        let routes: Vec<_> = (start..end)
            .map(|i| {
                EvpnRoute::Imet(EvpnImet {
                    rd: RD,
                    ethernet_tag: EthernetTagId(1 + i),
                    originator_ip: next_hop,
                })
            })
            .collect();
        send_mp(s, Afi::L2Vpn, Safi::Evpn, next_hop, true, |mp| {
            mp.evpn_announced = routes;
        });
    }
}
fn send_flow(s: &mut Stream) {
    let rules: Vec<_> = (0..FLOW)
        .map(|i| FlowSpecRule {
            components: vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(
                base_prefix(i),
            ))],
        })
        .collect();
    let next_hop = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
    send_mp(s, Afi::Ipv4, Safi::FlowSpec, next_hop, false, |mp| {
        mp.flowspec_announced = rules;
    });
}

pub(super) fn table(s: &mut Stream, id: u32) {
    match id {
        1 => send_v4(s, id, 0, 25_000),
        2 => send_v4(s, id, 25_000, N),
        3 => {
            send_v6(s, id);
            send_vpn(s, id);
            send_evpn(s, id);
            send_flow(s);
        }
        _ => unreachable!("source id {id}"),
    }
}
fn mp_eors(s: &mut Stream, rtc: bool) {
    for (afi, safi) in [
        (Afi::Ipv6, Safi::Unicast),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::L2Vpn, Safi::Evpn),
        (Afi::Ipv4, Safi::FlowSpec),
    ] {
        let attr = mp_unreach(afi, safi);
        super::wire::send(s, v4_update(&[], &[], &[attr]));
    }
    if rtc {
        let attr = mp_unreach(Afi::Ipv4, Safi::RtConstrain);
        super::wire::send(s, v4_update(&[], &[], &[attr]));
    }
}
pub(super) fn eors(s: &mut Stream, id: u32) {
    super::wire::send(s, v4_update(&[], &[], &[]));
    match id {
        1 | 2 => {}
        3 => mp_eors(s, false),
        4 => mp_eors(s, true),
        _ => unreachable!("eor mask {id}"),
    }
}
pub(super) fn probe(s: &mut Stream, med: Option<u32>) {
    let entry = Ipv4NlriEntry {
        path_id: 0,
        prefix: base_prefix(N),
    };
    let msg = if let Some(med) = med {
        let attrs = v4_attrs(3, med);
        v4_update(&[entry], &[], &attrs)
    } else {
        v4_update(&[], &[entry], &[])
    };
    super::wire::send(s, msg);
}
pub(super) fn refresh(s: &mut Stream) {
    let msg = Message::RouteRefresh(RouteRefreshMessage::new(Afi::Ipv4, Safi::Unicast));
    super::wire::send(s, msg);
}
