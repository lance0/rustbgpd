//! Receiver state, not an Adj-RIB-Out query. A replacement overwrites the
//! previous payload at the same key; a withdrawal must find a live key.
use super::*;
use rustbgpd_wire::{BgpLsNlriKey, EvpnRouteKey, NlriEntry, VpnRouteKey};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) enum Key {
    Vpn(VpnRouteKey),
    Lu(Prefix),
    Unicast(Prefix, u32),
    Evpn(EvpnRouteKey),
    Ls(BgpLsNlriKey),
    Rtc(RtcNlri),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Row {
    pub mp: MpReachNlri,
    pub attrs: Vec<PathAttribute>,
}

pub(super) type Table = HashMap<Key, Row>;

/// One emitted message component, in wire order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Event {
    Refresh { afi: u16, safi: u8, subtype: u8 },
    Announce(Family),
    Withdraw(Family),
    Marker(Family),
}

#[derive(Default)]
pub(super) struct Ledger {
    pub rows: Table,
    pub markers: Vec<Family>,
    pub refresh: Vec<(u16, u8, u8)>,
    pub sent: Vec<Family>,
    /// Ordered emissions across `record` calls; `refresh` and `sent` keep
    /// their per-call contents. Callers clear this at stage boundaries.
    pub trace: Vec<Event>,
}

pub(super) fn canonical(mut attrs: Vec<PathAttribute>) -> Vec<PathAttribute> {
    for a in &mut attrs {
        if let PathAttribute::Communities(tags) = a {
            tags.sort_unstable();
        }
    }
    attrs.sort_by_key(PathAttribute::type_code);
    attrs
}

/// The next hop a body IPv4 announcement carries in its `NEXT_HOP` attribute.
pub(super) fn body_next_hop(attrs: &[PathAttribute]) -> IpAddr {
    attrs
        .iter()
        .find_map(|attr| match attr {
            PathAttribute::NextHop(addr) => Some(IpAddr::V4(*addr)),
            _ => None,
        })
        .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED))
}

/// Insert one unicast row in the same shape as an `MP_REACH_NLRI` row, so a
/// body announcement and an MP announcement compare equal at the same key.
pub(super) fn insert_unicast(
    rows: &mut Table,
    afi: Afi,
    next_hop: IpAddr,
    link_local_next_hop: Option<Ipv6Addr>,
    entry: NlriEntry,
    attrs: &[PathAttribute],
) {
    let mut mp = empty_nonunicast_reach(afi, Safi::Unicast, next_hop);
    mp.link_local_next_hop = link_local_next_hop;
    mp.announced.push(entry);
    rows.insert(
        Key::Unicast(entry.prefix, entry.path_id),
        Row {
            mp,
            attrs: attrs.to_vec(),
        },
    );
}

pub(super) fn insert(rows: &mut Table, mut mp: MpReachNlri, attrs: &[PathAttribute]) {
    assert!(mp.flowspec_announced.is_empty() && mp.vpn_flowspec_announced.is_empty());
    let mut count = 0;
    let afi = mp.afi;
    let next_hop = mp.next_hop;
    let link_local_next_hop = mp.link_local_next_hop;
    for entry in mp.announced.drain(..) {
        insert_unicast(rows, afi, next_hop, link_local_next_hop, entry, attrs);
        count += 1;
    }
    macro_rules! split {
        ($field:ident,$key:expr) => {
            for entry in mp.$field.drain(..) {
                let key = $key(&entry);
                let mut one = empty_nonunicast_reach(mp.afi, mp.safi, mp.next_hop);
                one.link_local_next_hop = mp.link_local_next_hop;
                one.$field.push(entry);
                rows.insert(
                    key,
                    Row {
                        mp: one,
                        attrs: attrs.to_vec(),
                    },
                );
                count += 1;
            }
        };
    }
    split!(vpn_announced, |e: &rustbgpd_wire::VpnNlriEntry| Key::Vpn(
        e.nlri.key()
    ));
    split!(labeled_announced, |e: &rustbgpd_wire::LabeledNlriEntry| {
        Key::Lu(e.nlri.prefix)
    });
    split!(evpn_announced, |e: &EvpnRoute| Key::Evpn(e.key()));
    split!(bgpls_announced, |e: &BgpLsNlri| Key::Ls(e.key()));
    split!(rtc_announced, |e: &RtcNlri| Key::Rtc(*e));
    assert!(count > 0);
}

impl Ledger {
    pub fn clear_trace(&mut self) {
        self.trace.clear();
    }

    fn erase_key(&mut self, key: &Key, family: Family, id: u8) {
        let old = self
            .rows
            .remove(key)
            .unwrap_or_else(|| panic!("peer {id}: duplicate or unsolicited withdrawal {key:?}"));
        assert_eq!((old.mp.afi, old.mp.safi), family);
    }

    fn remove(&mut self, mp: &MpUnreachNlri, id: u8) -> bool {
        let family = (mp.afi, mp.safi);
        let mut count = 0;
        for e in &mp.withdrawn {
            self.erase_key(&Key::Unicast(e.prefix, e.path_id), family, id);
            count += 1;
        }
        for e in &mp.vpn_withdrawn {
            assert_eq!(e.path_id, 0);
            self.erase_key(&Key::Vpn(e.nlri.key()), family, id);
            count += 1;
        }
        for e in &mp.labeled_withdrawn {
            assert_eq!(e.path_id, 0);
            self.erase_key(&Key::Lu(e.nlri.prefix), family, id);
            count += 1;
        }
        for e in &mp.evpn_withdrawn {
            self.erase_key(&Key::Evpn(e.key()), family, id);
            count += 1;
        }
        for e in &mp.bgpls_withdrawn {
            self.erase_key(&Key::Ls(e.key()), family, id);
            count += 1;
        }
        for e in &mp.rtc_withdrawn {
            self.erase_key(&Key::Rtc(*e), family, id);
            count += 1;
        }
        assert!(mp.flowspec_withdrawn.is_empty() && mp.vpn_flowspec_withdrawn.is_empty());
        count > 0
    }

    pub fn record(&mut self, id: u8, messages: Vec<Message>) {
        self.sent.clear();
        self.refresh.clear();
        let v4 = (Afi::Ipv4, Safi::Unicast);
        for message in messages {
            let frame = match message {
                Message::Update(u) => u,
                Message::RouteRefresh(rr) => {
                    self.refresh.push((rr.afi_raw, rr.safi_raw, rr.subtype_raw));
                    self.trace.push(Event::Refresh {
                        afi: rr.afi_raw,
                        safi: rr.safi_raw,
                        subtype: rr.subtype_raw,
                    });
                    continue;
                }
                other => panic!("peer {id}: unexpected {other:?}"),
            };
            // Peer 3 negotiates IPv4 unicast Add-Path; peer 6 is the legacy
            // two-octet AS_PATH session. Other families carry no Add-Path.
            let parsed = frame.parse(id != 6, id == 3, &[]).unwrap();
            assert_eq!(parsed.bgpls_nlri_discarded, 0);
            if let Some(family) = parsed.end_of_rib_family() {
                assert!(
                    !self.markers.contains(&family),
                    "peer {id} repeated {family:?} End-of-RIB"
                );
                self.markers.push(family);
                self.trace.push(Event::Marker(family));
                continue;
            }
            if !parsed.withdrawn.is_empty() {
                for entry in &parsed.withdrawn {
                    self.erase_key(
                        &Key::Unicast(Prefix::V4(entry.prefix), entry.path_id),
                        v4,
                        id,
                    );
                }
                self.trace.push(Event::Withdraw(v4));
            }
            let mut reach = None;
            let mut attrs = vec![];
            for attr in parsed.attributes {
                match attr {
                    PathAttribute::MpReachNlri(mp) => assert!(reach.replace(mp).is_none()),
                    PathAttribute::MpUnreachNlri(mp) => {
                        let family = (mp.afi, mp.safi);
                        if self.remove(mp.as_ref(), id) {
                            self.trace.push(Event::Withdraw(family));
                        }
                    }
                    other => attrs.push(other),
                }
            }
            let mut attrs = canonical(attrs);
            let next_hop = body_next_hop(&attrs);
            // NEXT_HOP belongs to the row's reach next hop, never its attrs.
            attrs.retain(|attr| !matches!(attr, PathAttribute::NextHop(_)));
            if let Some(mp) = reach {
                let family = (mp.afi, mp.safi);
                insert(&mut self.rows, *mp, &attrs);
                self.sent.push(family);
                self.trace.push(Event::Announce(family));
            }
            if !parsed.announced.is_empty() {
                for entry in &parsed.announced {
                    insert_unicast(
                        &mut self.rows,
                        Afi::Ipv4,
                        next_hop,
                        None,
                        NlriEntry {
                            path_id: entry.path_id,
                            prefix: Prefix::V4(entry.prefix),
                        },
                        &attrs,
                    );
                }
                self.sent.push(v4);
                self.trace.push(Event::Announce(v4));
            }
        }
    }
}
