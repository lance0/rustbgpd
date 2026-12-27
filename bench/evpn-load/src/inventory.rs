//! A received bulk bit means both key and content matched. Keep the few
//! competing paths separately: their expected source changes during a round.
use super::{
    Client, ENCAP_VXLAN, EvpnRoute, ExtendedCommunity, IpAddr, Ipv4Addr, Origin, PathAttribute,
    ROUTE_TARGET, Safi, Shape, View, classify, fixtures, next_hop, refresh, router_id, secondary,
};
use fixtures::{Row, Stage};
use rustbgpd_wire::{COMMUNITY_LLGR_STALE, COMMUNITY_NO_EXPORT};
use std::{collections::HashSet, sync::Arc};

#[derive(Default)]
pub(super) struct State {
    pub(super) stage: Stage,
    pub(super) denied: bool,
    pub(super) uninterested: bool,
    pub(super) vpn: bool,
    /// Only the replaying source may have less than its full window.
    pub(super) replay: Option<(u32, u32)>,
}

impl State {
    pub(super) fn window(&self, shape: Shape, c: &Client) -> (Vec<u32>, Vec<u32>) {
        let mut count = shape.type2 + shape.type5;
        if let Some((source, replay)) = self.replay
            && c.index == source
        {
            count = replay;
        }
        (
            shape.window2(c.shifts).take(count as usize).collect(),
            shape
                .window5(c.shifts)
                .take(count.saturating_sub(shape.type2) as usize)
                .collect(),
        )
    }

    pub(super) fn expected(&self, shape: Shape, me: u32) -> u64 {
        let omitted = match self.replay {
            Some((source, count)) if me != source => shape.type2 + shape.type5 - count,
            _ => 0,
        };
        shape.expected() - u64::from(omitted)
    }

    fn rows(&self, me: u32) -> Vec<Row> {
        if (self.denied && me == 5) || (self.uninterested && me == 6) {
            vec![]
        } else {
            fixtures::expected(me, self.stage)
        }
    }
}

/// The table is held fixed from just before a new OPEN until the receiver
/// consumes EOR. Test the snapshot *at* the marker, never after it.
pub(super) fn initial(shape: Shape, clients: &[Client], me: u32) -> Vec<u64> {
    let mut bits = vec![0; (shape.clients as usize * shape.block()).div_ceil(64)];
    for c in clients.iter().filter(|c| c.index != me) {
        let base = c.index as usize * shape.block();
        for i in shape
            .window2(c.shifts)
            .chain(shape.window5(c.shifts).map(|i| shape.pool2() + i))
        {
            let bit = base + i as usize;
            bits[bit / 64] |= 1 << (bit % 64);
        }
    }
    bits
}

#[derive(Default)]
pub(super) struct Tracking {
    initial: Option<Vec<u64>>,
    pub(super) drop_table: bool,
    pub(super) lose_withdrawal: Option<usize>,
    pub(super) rows: Vec<Row>,
    pub(super) stale: HashSet<usize>,
    /// Keys that the current step may withdraw. A receiver that loses any
    /// other key has lost a route its source still wants, even if the
    /// reflector sends it again before the next table check.
    pub(super) leaving: Arc<HashSet<usize>>,
    /// Fixture routes that must be here after the current step, so none of
    /// them may leave during it.
    keep: Vec<Row>,
    pub(super) refresh: refresh::Refresh,
    pub(super) error: Option<String>,
    secondary: secondary::Secondary,
}

impl Tracking {
    pub(super) fn new(initial: Option<Vec<u64>>) -> Self {
        Self {
            initial,
            ..Self::default()
        }
    }

    /// Name what the current step leaves at this receiver.
    pub(super) fn keep(&mut self, me: u32, state: &State) {
        self.keep = state.rows(me);
        self.secondary.keep = secondary::expected(me, !state.uninterested, state.vpn);
    }

    fn withdraw_fixture(&mut self, route: &EvpnRoute) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.keep.iter().any(|r| fixtures::key_eq(&r.route, route)),
            "withdrawal of a route that must stay: {route:?}"
        );
        self.rows.retain(|r| !fixtures::key_eq(&r.route, route));
        Ok(())
    }

    pub(super) fn exact(&self, me: u32, state: &State) -> bool {
        let rows = state.rows(me);
        self.error.is_none()
            && self.stale.is_empty()
            && self.rows.len() == rows.len()
            && rows.iter().all(|r| self.rows.contains(r))
            && self.secondary.exact(me, !state.uninterested, state.vpn)
    }

    pub(super) fn difference(&self, me: u32, state: &State) -> String {
        format!(
            "stale={} received={:?} expected={:?} secondary={:?} refresh={}",
            self.stale.len(),
            self.rows,
            state.rows(me),
            self.secondary,
            self.refresh.evidence()
        )
    }

    pub(super) fn receive(
        &mut self,
        view: &mut View,
        me: u32,
        shape: Shape,
        attrs: &[PathAttribute],
    ) -> anyhow::Result<()> {
        self.secondary.apply(me, attrs)?;
        for attr in attrs {
            match attr {
                PathAttribute::MpReachNlri(mp) if mp.safi == Safi::Evpn => {
                    let IpAddr::V4(hop) = mp.next_hop else {
                        anyhow::bail!("foreign next hop {}", mp.next_hop);
                    };
                    let [_, _, x, y] = hop.octets();
                    let origin = u32::from(x) * 200 + u32::from(y.saturating_sub(1));
                    anyhow::ensure!(
                        origin < shape.clients && next_hop(origin) == mp.next_hop,
                        "foreign next hop {hop}"
                    );
                    anyhow::ensure!(
                        origin != me && mp.link_local_next_hop.is_none(),
                        "self reflection or unexpected link-local next hop"
                    );
                    let Attributes {
                        target,
                        mobility,
                        stale,
                    } = attributes(attrs, origin, me)?;
                    if self.drop_table {
                        continue;
                    }
                    for route in &mp.evpn_announced {
                        if let Some((source, offset)) = classify(route, shape) {
                            anyhow::ensure!(
                                origin == source && target == ROUTE_TARGET && mobility.is_none(),
                                "wrong attributes on {route:?}: {attrs:?}"
                            );
                            let bit = source as usize * shape.block() + offset;
                            self.refresh.observe(bit);
                            if stale {
                                anyhow::ensure!(source == 2, "LLGR_STALE outside the LLGR source");
                                self.stale.insert(bit);
                            } else {
                                self.stale.remove(&bit);
                            }
                            view.apply(me, shape, route, true);
                        } else {
                            anyhow::ensure!(
                                target == ROUTE_TARGET + 100 && !stale,
                                "unexpected fixture attributes: {attrs:?}"
                            );
                            self.rows.retain(|r| !fixtures::key_eq(&r.route, route));
                            self.rows.push(Row {
                                route: route.clone(),
                                origin,
                                mobility,
                            });
                        }
                    }
                }
                PathAttribute::MpUnreachNlri(mp) if mp.safi == Safi::Evpn => {
                    if mp.evpn_withdrawn.is_empty() {
                        anyhow::ensure!(attrs.len() == 1, "mixed EOR");
                        if view.eors == 0 {
                            let exact = self
                                .initial
                                .take()
                                .map_or(view.live == 0, |bits| bits == view.bits);
                            anyhow::ensure!(
                                exact && self.rows.is_empty() && self.stale.is_empty(),
                                "incomplete initial table at EOR: {} rows",
                                view.live
                            );
                        } else {
                            anyhow::ensure!(
                                me == 4 && self.refresh.complete(),
                                "unexpected or premature EOR: {}",
                                self.refresh.evidence()
                            );
                        }
                        view.eors += 1;
                    }
                    for route in &mp.evpn_withdrawn {
                        if let Some((source, offset)) = classify(route, shape) {
                            let bit = source as usize * shape.block() + offset;
                            if self.lose_withdrawal == Some(bit) {
                                self.lose_withdrawal = None;
                                continue;
                            }
                            anyhow::ensure!(
                                self.leaving.contains(&bit),
                                "withdrawal of a route that must stay: {route:?}"
                            );
                            self.stale.remove(&bit);
                            view.apply(me, shape, route, false);
                        } else {
                            self.withdraw_fixture(route)?;
                        }
                    }
                }
                _ => {}
            }
        }
        Ok(())
    }
}

struct Attributes {
    target: u64,
    mobility: Option<(u32, bool)>,
    stale: bool,
}

/// Check the path before setting any membership bit. No additional path
/// attributes are sent by these sources. LLGR adds a community and, toward
/// the GR-only receiver, `NO_EXPORT` and local preference zero.
fn attributes(attrs: &[PathAttribute], source: u32, me: u32) -> anyhow::Result<Attributes> {
    let mut target = None;
    let mut mobility = None;
    let mut stale = false;
    let mut pref = None;
    let mut required = 0;
    for attr in attrs {
        match attr {
            PathAttribute::Origin(Origin::Igp) => required |= 1,
            PathAttribute::AsPath(p) if p.segments.is_empty() => required |= 2,
            PathAttribute::OriginatorId(id) if *id == router_id(source) => required |= 4,
            PathAttribute::ClusterList(ids) if ids.as_slice() == [Ipv4Addr::new(10, 0, 0, 1)] => {
                required |= 8;
            }
            PathAttribute::MpReachNlri(_) => required |= 16,
            PathAttribute::LocalPref(p) => pref = Some(*p),
            PathAttribute::Communities(c) => {
                stale = true;
                anyhow::ensure!(
                    c.contains(&COMMUNITY_LLGR_STALE)
                        && if me == 1 {
                            c.len() == 2 && c.contains(&COMMUNITY_NO_EXPORT)
                        } else {
                            c.len() == 1
                        },
                    "wrong LLGR communities {c:?}"
                );
            }
            PathAttribute::ExtendedCommunities(ext) => {
                for &v in ext {
                    if let Some((sticky, seq)) = v.as_mac_mobility() {
                        mobility = Some((seq, sticky));
                    } else if v != ExtendedCommunity::new(ENCAP_VXLAN) {
                        target = Some(v.as_u64());
                    }
                }
                anyhow::ensure!(
                    ext.len() == 2 + usize::from(mobility.is_some())
                        && ext.contains(&ExtendedCommunity::new(ENCAP_VXLAN)),
                    "wrong extended communities {ext:?}"
                );
            }
            _ => anyhow::bail!("unexpected reflected attribute {attr:?} from source {source}"),
        }
    }
    anyhow::ensure!(
        required == 31
            && attrs.len() == 7 + usize::from(stale)
            && pref == Some(if stale && me == 1 { 0 } else { 100 }),
        "wrong reflected path from {source}: {attrs:?}"
    );
    Ok(Attributes {
        target: target.ok_or_else(|| anyhow::anyhow!("missing RT"))?,
        mobility,
        stale,
    })
}
