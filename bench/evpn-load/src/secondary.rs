//! The mixed-family clients: only 6 advertises RT membership, and only 7
//! originates a `VPNv4` route. Neither should receive its own routes back.

use super::{
    Afi, AsPath, ExtendedCommunity, IpAddr, Ipv4Addr, Message, MpReachNlri, MpUnreachNlri, Origin,
    PathAttribute, Safi, UpdateMessage, next_hop, rd, router_id,
};
use rustbgpd_wire::{MplsLabelEntry, RtcNlri, VpnNlri, VpnNlriEntry, VpnPrefix, VpnRouteKey};

const RTC_CLIENT: u32 = 6;
const VPN_SOURCE: u32 = 7;
const RR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const LABEL: MplsLabelEntry = MplsLabelEntry {
    label: 16_200,
    traffic_class: 0,
    bottom_of_stack: true,
};

fn rt(target: u32) -> u64 {
    0x0002_FC00_0000_0000 | u64::from(target)
}

fn vpn_key() -> VpnRouteKey {
    VpnRouteKey {
        route_distinguisher: rd(VPN_SOURCE),
        prefix: VpnPrefix::V4 {
            addr: Ipv4Addr::new(192, 0, 2, 0),
            len: 24,
        },
    }
}

pub(super) fn interest(add: bool, target: u32) -> Message {
    let membership = RtcNlri {
        origin_as: 64_512,
        route_target_bits: rt(target),
        prefix_len: 96,
    };
    update(add, RTC_CLIENT, Safi::RtConstrain, vec![membership], vec![])
}

pub(super) fn vpn(add: bool) -> Message {
    let key = vpn_key();
    let route = VpnNlriEntry {
        path_id: 0,
        nlri: VpnNlri {
            labels: if add { vec![LABEL] } else { vec![] },
            route_distinguisher: key.route_distinguisher,
            prefix: key.prefix,
        },
    };
    update(add, VPN_SOURCE, Safi::MplsVpn, vec![], vec![route])
}

fn update(
    add: bool,
    origin: u32,
    safi: Safi,
    rtc: Vec<RtcNlri>,
    vpn: Vec<VpnNlriEntry>,
) -> Message {
    let mut attrs = Vec::with_capacity(if add { 5 } else { 1 });
    if add {
        attrs.push(PathAttribute::MpReachNlri(Box::new(MpReachNlri {
            afi: Afi::Ipv4,
            safi,
            next_hop: next_hop(origin),
            link_local_next_hop: None,
            announced: vec![],
            flowspec_announced: vec![],
            evpn_announced: vec![],
            bgpls_announced: vec![],
            vpn_announced: vpn,
            labeled_announced: vec![],
            rtc_announced: rtc,
            vpn_flowspec_announced: vec![],
        })));
        attrs.push(PathAttribute::Origin(Origin::Igp));
        attrs.push(PathAttribute::AsPath(AsPath { segments: vec![] }));
        attrs.push(PathAttribute::LocalPref(100));
        if safi == Safi::MplsVpn {
            attrs.push(PathAttribute::ExtendedCommunities(vec![
                ExtendedCommunity::new(rt(200)),
            ]));
        }
    } else {
        attrs.push(PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
            afi: Afi::Ipv4,
            safi,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![],
            vpn_withdrawn: vpn,
            labeled_withdrawn: vec![],
            rtc_withdrawn: rtc,
            vpn_flowspec_withdrawn: vec![],
        })));
    }
    Message::Update(UpdateMessage::build(
        &[],
        &[],
        &attrs,
        true,
        false,
        rustbgpd_wire::Ipv4UnicastMode::Body,
    ))
}

#[derive(Default, Debug, PartialEq, Eq)]
enum RtcDump {
    #[default]
    AwaitDefault,
    AwaitEor,
    Complete,
}

#[derive(Default, Debug)]
pub(super) struct Secondary {
    rtc: RtcDump,
    vpn_eor: bool,
    vpn_live: bool,
    /// The current step leaves the `VPNv4` route in place.
    pub(super) keep: bool,
}

pub(super) fn expected(me: u32, interest: bool, vpn: bool) -> bool {
    me == RTC_CLIENT && interest && vpn
}

// Both announcements carry MP_REACH, ORIGIN, AS_PATH and LOCAL_PREF. Only
// the reflected VPN route has an RT, ORIGINATOR_ID and CLUSTER_LIST.
fn attributes_match(attrs: &[PathAttribute], reflected: bool) -> bool {
    attrs.contains(&PathAttribute::Origin(Origin::Igp))
        && attrs.contains(&PathAttribute::AsPath(AsPath { segments: vec![] }))
        && attrs.contains(&PathAttribute::LocalPref(100))
        && if reflected {
            attrs.len() == 7
                && attrs.contains(&PathAttribute::OriginatorId(router_id(VPN_SOURCE)))
                && attrs.iter().any(|attr| matches!(attr, PathAttribute::ClusterList(ids) if ids.as_slice() == [RR]))
                && attrs.iter().any(|attr| matches!(attr, PathAttribute::ExtendedCommunities(rts) if rts.as_slice() == [ExtendedCommunity::new(rt(200))]))
        } else {
            attrs.len() == 4
        }
}

impl Secondary {
    pub(super) fn apply(&mut self, me: u32, attrs: &[PathAttribute]) -> anyhow::Result<()> {
        for attr in attrs {
            match attr {
                PathAttribute::MpReachNlri(mp) => match (me, mp.afi, mp.safi) {
                    (_, Afi::L2Vpn, Safi::Evpn) => (),
                    (RTC_CLIENT, Afi::Ipv4, Safi::RtConstrain) => {
                        // The RR originates a wildcard. On a loopback session
                        // its local RTC next hop is its router ID.
                        anyhow::ensure!(
                            mp.rtc_announced == [RtcNlri::DEFAULT]
                                && mp.next_hop == IpAddr::V4(RR)
                                && mp.link_local_next_hop.is_none()
                                && attributes_match(attrs, false),
                            "client {me}: unexpected RTC announcement: {attrs:?}"
                        );
                        if self.rtc == RtcDump::AwaitDefault {
                            self.rtc = RtcDump::AwaitEor;
                        }
                    }
                    (RTC_CLIENT, Afi::Ipv4, Safi::MplsVpn) => {
                        anyhow::ensure!(
                            matches!(mp.vpn_announced.as_slice(), [entry]
                                if entry.path_id == 0 && entry.nlri.key() == vpn_key()
                                    && entry.nlri.labels == [LABEL])
                                && mp.next_hop == next_hop(VPN_SOURCE)
                                && mp.link_local_next_hop.is_none()
                                && attributes_match(attrs, true),
                            "client {me}: unexpected VPNv4 announcement: {attrs:?}"
                        );
                        self.vpn_live = true;
                    }
                    _ => anyhow::bail!("client {me}: unexpected MP_REACH: {mp:?}"),
                },
                PathAttribute::MpUnreachNlri(mp) => match (me, mp.afi, mp.safi) {
                    (_, Afi::L2Vpn, Safi::Evpn) => (),
                    (RTC_CLIENT, Afi::Ipv4, Safi::RtConstrain) => {
                        anyhow::ensure!(
                            attrs.len() == 1 && mp.rtc_withdrawn.is_empty(),
                            "client {me}: unexpected RTC withdrawal: {attrs:?}"
                        );
                        anyhow::ensure!(
                            self.rtc != RtcDump::AwaitDefault,
                            "client {me}: RTC EOR before default membership"
                        );
                        self.rtc = RtcDump::Complete;
                    }
                    (RTC_CLIENT | VPN_SOURCE, Afi::Ipv4, Safi::MplsVpn) => {
                        anyhow::ensure!(
                            attrs.len() == 1,
                            "client {me}: unexpected VPNv4 MP_UNREACH attributes: {attrs:?}"
                        );
                        if mp.vpn_withdrawn.is_empty() {
                            // No first table contains the route: it does not
                            // exist yet, or the client returns without RT 200.
                            anyhow::ensure!(!self.vpn_live, "VPNv4 route in the first table");
                            self.vpn_eor = true;
                        } else {
                            // RFC 8277 withdrawals identify RD + prefix, not a label.
                            anyhow::ensure!(
                                me == RTC_CLIENT
                                    && matches!(mp.vpn_withdrawn.as_slice(), [entry]
                                    if entry.path_id == 0 && entry.nlri.key() == vpn_key()),
                                "client {me}: unexpected VPNv4 withdrawal: {mp:?}"
                            );
                            anyhow::ensure!(
                                !self.keep,
                                "withdrawal of a VPNv4 route that must stay"
                            );
                            self.vpn_live = false;
                        }
                    }
                    _ => anyhow::bail!("client {me}: unexpected MP_UNREACH: {mp:?}"),
                },
                _ => (),
            }
        }
        Ok(())
    }

    pub(super) fn exact(&self, me: u32, interest: bool, vpn: bool) -> bool {
        (me != RTC_CLIENT || self.rtc == RtcDump::Complete)
            && self.vpn_eor == matches!(me, RTC_CLIENT | VPN_SOURCE)
            && self.vpn_live == expected(me, interest, vpn)
    }
}
