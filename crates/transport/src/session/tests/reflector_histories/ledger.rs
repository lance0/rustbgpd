//! Receiver state, not an Adj-RIB-Out query. A replacement overwrites the
//! previous payload at the same key; a withdrawal must find a live key.
use super::*;
use rustbgpd_wire::{BgpLsNlriKey, EvpnRouteKey, VpnRouteKey};

#[derive(Debug, PartialEq, Eq, Hash)]
pub(super) enum Key {
    Vpn(VpnRouteKey),
    Lu(Prefix),
    Unicast(Prefix),
    Evpn(EvpnRouteKey),
    Ls(BgpLsNlriKey),
    Rtc(RtcNlri),
}

#[derive(Debug, PartialEq, Eq)]
pub(super) struct Row {
    pub mp: MpReachNlri,
    attrs: Vec<PathAttribute>,
}

pub(super) type Table = HashMap<Key, Row>;

#[derive(Default)]
pub(super) struct Ledger {
    pub rows: Table,
    pub markers: Vec<Family>,
    pub refresh: Vec<(u16, u8, u8)>,
    pub sent: Vec<Family>,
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

pub(super) fn insert(rows: &mut Table, mut mp: MpReachNlri, attrs: &[PathAttribute]) {
    assert!(mp.flowspec_announced.is_empty() && mp.vpn_flowspec_announced.is_empty());
    let mut count = 0;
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
    split!(announced, |e: &rustbgpd_wire::NlriEntry| Key::Unicast(
        e.prefix
    ));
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
    fn remove(&mut self, mp: MpUnreachNlri, id: u8) {
        let mut erase = |key| {
            let old = self.rows.remove(&key).unwrap_or_else(|| {
                panic!("peer {id}: duplicate or unsolicited withdrawal {key:?}")
            });
            assert_eq!((old.mp.afi, old.mp.safi), (mp.afi, mp.safi));
        };
        for e in mp.vpn_withdrawn {
            assert_eq!(e.path_id, 0);
            erase(Key::Vpn(e.nlri.key()));
        }
        for e in mp.labeled_withdrawn {
            assert_eq!(e.path_id, 0);
            erase(Key::Lu(e.nlri.prefix));
        }
        for e in mp.evpn_withdrawn {
            erase(Key::Evpn(e.key()));
        }
        for e in mp.bgpls_withdrawn {
            erase(Key::Ls(e.key()));
        }
        for e in mp.rtc_withdrawn {
            erase(Key::Rtc(e));
        }
        assert!(
            mp.withdrawn.is_empty()
                && mp.flowspec_withdrawn.is_empty()
                && mp.vpn_flowspec_withdrawn.is_empty()
        );
    }

    pub fn record(&mut self, id: u8, messages: Vec<Message>) {
        self.sent.clear();
        self.refresh.clear();
        for message in messages {
            let frame = match message {
                Message::Update(u) => u,
                Message::RouteRefresh(rr) => {
                    self.refresh.push((rr.afi_raw, rr.safi_raw, rr.subtype_raw));
                    continue;
                }
                other => panic!("peer {id}: unexpected {other:?}"),
            };
            let parsed = frame.parse(id != 6, id == 3, &[]).unwrap();
            assert_eq!(parsed.bgpls_nlri_discarded, 0);
            if let Some(family) = parsed.end_of_rib_family() {
                assert!(
                    !self.markers.contains(&family),
                    "peer {id} repeated {family:?} End-of-RIB"
                );
                self.markers.push(family);
                continue;
            }
            assert!(parsed.announced.is_empty() && parsed.withdrawn.is_empty());
            let mut reach = None;
            let mut attrs = vec![];
            for attr in parsed.attributes {
                match attr {
                    PathAttribute::MpReachNlri(mp) => assert!(reach.replace(mp).is_none()),
                    PathAttribute::MpUnreachNlri(mp) => self.remove(*mp, id),
                    other => attrs.push(other),
                }
            }
            if let Some(mp) = reach {
                self.sent.push((mp.afi, mp.safi));
                insert(&mut self.rows, *mp, &canonical(attrs));
            }
        }
    }
}
