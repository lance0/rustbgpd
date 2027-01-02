//! An EVPN route that a client could not be sent counts as refused only while
//! the client would otherwise get it.

use std::collections::{BTreeMap, BTreeSet};

use rustbgpd_policy::PolicyChain;
use rustbgpd_wire::EvpnRouteKey;

use super::cursor_presize::rpol_chain;
use super::exportability::{MockExactExportEncoder, message_too_long_rejections};
use super::*;

const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);
const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
/// Two route sources, and the client, which has routes of its own.
const SOURCES: [Ipv4Addr; 3] = [
    Ipv4Addr::new(10, 0, 0, 2),
    Ipv4Addr::new(10, 0, 0, 3),
    CLIENT,
];
const WAITER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 4);
const NO_ADVERTISE: u32 = 0xFFFF_FF02;
const NO_EXPORT: u32 = 0xFFFF_FF01;
const TAGGED: u32 = 65001 << 16 | 1;
const DENY_TAGGED: &str =
    "policy p { term t { if route.communities has 65001:1 { reject } accept } }";
const DENY_ALL: &str = "policy p { term t { reject } }";
const KEYS: u32 = 24;

fn policy(source: &str) -> PolicyChain {
    rpol_chain(source, &rustbgpd_policy::datasets::DatasetBindings::new())
}

/// The EVPN route `index` of `source`, with one community and one target.
fn route(source: Ipv4Addr, index: u32, community: u32, target: u16) -> EvpnRibRoute {
    let mut route = make_evpn_imet(Ipv4Addr::new(192, 0, 2, 1), index);
    route.peer = peer_v4(source);
    route.peer_router_id = source;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::LocalPref(100),
        PathAttribute::Communities(vec![community]),
        PathAttribute::ExtendedCommunities(vec![rt(target)]),
    ]);
    route
}

fn key(index: u32) -> EvpnRouteKey {
    route(CLIENT, index, 0, 0).key()
}

struct Router {
    manager: RibManager,
    rx: Option<mpsc::Receiver<OutboundRouteUpdate>>,
    waiter: Option<mpsc::Receiver<OutboundRouteUpdate>>,
    /// What the client holds.
    held: BTreeMap<EvpnRouteKey, String>,
}

impl Router {
    fn new(credit: usize, waiter: bool) -> Self {
        let (_tx, rx) = mpsc::channel(8);
        let mut manager = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(10, 0, 0, 100)),
            BgpMetrics::new(),
        )
        .with_outbound_row_credit(credit);
        if waiter {
            manager = manager.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: peer_v4(WAITER).into(),
                    families: vec![EVPN],
                }],
            });
        }
        manager.flush_poll_budget = Duration::ZERO;
        let mut rr = Self {
            manager,
            rx: None,
            waiter: None,
            held: BTreeMap::new(),
        };
        for source in &SOURCES[..2] {
            rr.source_up(*source, 1);
        }
        rr
    }

    fn up(
        &mut self,
        address: Ipv4Addr,
        session_id: u64,
        channel: usize,
        sendable_families: Vec<(Afi, Safi)>,
        export_policy: Option<PolicyChain>,
    ) -> mpsc::Receiver<OutboundRouteUpdate> {
        let (outbound_tx, rx) = mpsc::channel(channel);
        self.manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id,
            peer: peer_v4(address),
            peer_asn: 65000,
            peer_router_id: address,
            outbound_tx,
            export_policy,
            sendable_families,
            is_ebgp: false,
            // The second source and the client are not route-reflector clients.
            route_reflector_client: address == SOURCES[0],
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        rx
    }

    fn source_up(&mut self, source: Ipv4Addr, session_id: u64) {
        std::mem::forget(self.up(source, session_id, 4096, vec![V4], None));
    }

    /// The client connects. It can't be sent `refused`.
    fn client_up(
        &mut self,
        session_id: u64,
        channel: usize,
        families: Vec<(Afi, Safi)>,
        policy: Option<PolicyChain>,
        refused: impl IntoIterator<Item = u32>,
    ) {
        let encoder = MockExactExportEncoder::accepting(1);
        let refused = refused.into_iter().map(|n| ExactExportKey::Evpn(key(n)));
        encoder.set_profile(1, refused);
        self.manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer: peer_v4(CLIENT),
            session_id,
            encoder,
        });
        self.held.clear();
        self.rx = Some(self.up(CLIENT, session_id, channel, families, policy));
    }

    fn received(&mut self, source: Ipv4Addr, session_id: u64, announced: Vec<EvpnRibRoute>) {
        self.changed(source, session_id, announced, vec![]);
    }

    fn changed(
        &mut self,
        source: Ipv4Addr,
        session_id: u64,
        evpn_announced: Vec<EvpnRibRoute>,
        evpn_withdrawn: Vec<EvpnRouteKey>,
    ) {
        self.manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(source),
            session_id,
            announced: vec![],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced,
            evpn_withdrawn,
            validated_with: None,
        });
        drain_route_chunks(&mut self.manager);
    }

    fn targets(&mut self, session_id: u64, add: &[u16], drop: &[u16]) {
        let route = |target: &u16| make_rtc_rib_route(CLIENT, *target, 100);
        self.manager.handle_update(RibUpdate::RtcRoutesReceived {
            peer: peer_v4(CLIENT),
            session_id,
            announced: add.iter().map(route).collect(),
            withdrawn: drop.iter().map(|target| route(target).key()).collect(),
        });
    }

    fn end_of_rib(&mut self, address: Ipv4Addr, session_id: u64, family: (Afi, Safi)) {
        self.manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(address),
            session_id,
            afi: family.0,
            safi: family.1,
        });
    }

    fn set_policy(&mut self, policy: Option<PolicyChain>) {
        self.manager
            .replace_peer_export_policy_synchronously(peer_v4(CLIENT), policy)
            .unwrap();
    }

    fn read(&mut self) {
        while self.waiter.as_mut().is_some_and(|rx| rx.try_recv().is_ok()) {}
        while let Ok(update) = self.rx.as_mut().unwrap().try_recv() {
            for key in &update.evpn_withdraw {
                assert!(self.held.remove(key).is_some(), "withdrawn, not held");
            }
            for route in update.evpn_announce.iter() {
                self.held
                    .insert(route.key(), format!("{:?}", route.attributes));
            }
        }
    }

    fn settle(&mut self) {
        for _ in 0..10_000 {
            self.read();
            if !self.manager.resync_tick_pending() {
                return;
            }
            self.manager.resync_dirty_peers_bounded();
        }
        panic!("the client never gets all its routes");
    }

    fn refused(&self) -> BTreeSet<EvpnRouteKey> {
        let refused = self.manager.peer_unexportable.get(&peer_v4(CLIENT));
        (refused.into_iter().flatten())
            .map(|key| match key {
                ExactExportKey::Evpn(key) => *key,
                other => panic!("{other:?}"),
            })
            .collect()
    }

    fn rejections(&self) -> String {
        message_too_long_rejections(&self.manager, peer_v4(CLIENT), "l2vpn_evpn").to_string()
    }
}

/// Each way to stop a refused EVPN route that is still received ends the
/// refusal, so the route is refused and counted again once it is permitted.
#[test]
fn a_stopped_evpn_route_is_no_longer_refused() {
    type Change = fn(&mut Router);
    let cases: [(&str, Change, Change); 4] = [
        (
            "policy",
            |r| r.set_policy(Some(policy(DENY_TAGGED))),
            |r| r.set_policy(None),
        ),
        (
            "NO_ADVERTISE",
            |r| r.received(SOURCES[0], 1, vec![route(SOURCES[0], 1, NO_ADVERTISE, 100)]),
            |r| r.received(SOURCES[0], 1, vec![route(SOURCES[0], 1, TAGGED, 100)]),
        ),
        (
            "Route Target",
            |r| r.targets(1, &[], &[100]),
            |r| r.targets(1, &[100], &[]),
        ),
        (
            "own route",
            |r| {
                let mut own = route(CLIENT, 1, TAGGED, 100);
                AttrSet::edit(&mut own.attributes, |attrs| {
                    attrs[1] = PathAttribute::LocalPref(200);
                });
                r.received(CLIENT, 1, vec![own]);
            },
            |r| r.changed(CLIENT, 1, vec![], vec![key(1)]),
        ),
    ];
    let mut results = Vec::new();
    for (name, stop, permit) in cases {
        let mut rr = Router::new(4096, false);
        rr.client_up(1, 64, vec![V4, EVPN, RTC], None, [1, 2]);
        rr.targets(1, &[100, 200], &[]);
        rr.end_of_rib(CLIENT, 1, RTC);
        let routes = [
            route(SOURCES[0], 1, TAGGED, 100),
            route(SOURCES[0], 2, 0, 200),
            route(SOURCES[0], 3, 0, 200),
        ];
        rr.received(SOURCES[0], 1, routes.to_vec());
        rr.settle();
        let explained = |rr: &Router| {
            let peer = peer_v4(CLIENT);
            let answer = rr
                .manager
                .explain_evpn_route(key(1), None, Some(peer), None);
            answer.export.unwrap().reasons[0].code
        };
        let sent = |rr: &Router| {
            let out = &rr.manager.adj_ribs_out[&peer_v4(CLIENT)];
            assert_eq!(rr.held.len(), out.evpn_len());
            rr.held.keys().copied().collect::<Vec<_>>()
        };
        assert_eq!(rr.refused(), BTreeSet::from([key(1), key(2)]), "{name}");
        assert_eq!(rr.rejections(), "2", "{name}");
        assert_eq!(explained(&rr), "exact_export_rejected", "{name}");
        assert_eq!(sent(&rr), [key(3)], "{name}");

        stop(&mut rr);
        rr.settle();
        assert_ne!(explained(&rr), "exact_export_rejected", "{name}");
        assert_eq!(sent(&rr), [key(3)], "{name}");
        let stopped = rr.refused();

        permit(&mut rr);
        rr.settle();
        assert_eq!(explained(&rr), "exact_export_rejected", "{name}");
        assert_eq!(rr.refused(), BTreeSet::from([key(1), key(2)]), "{name}");
        assert_eq!(sent(&rr), [key(3)], "{name}");
        results.push((name, stopped.contains(&key(1)), rr.rejections()));
    }
    let expected = cases.map(|(name, ..)| (name, false, "3".to_string()));
    assert_eq!(results, expected, "refused while stopped, refusals counted");
}

struct Rng(u64);

impl Rng {
    /// splitmix64.
    fn below(&mut self, bound: u32) -> u32 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        u32::try_from((z ^ (z >> 31)) % u64::from(bound)).unwrap()
    }

    fn one_in(&mut self, n: u32) -> bool {
        self.below(n) == 0
    }

    fn pick<T: Clone>(&mut self, from: &[T]) -> T {
        from[self.below(u32::try_from(from.len()).unwrap()) as usize].clone()
    }

    fn route(&mut self, source: Ipv4Addr, index: u32) -> EvpnRibRoute {
        let community = self.pick(&[0, 0, TAGGED, NO_ADVERTISE, NO_EXPORT]);
        let target = self.pick(&[100, 200]);
        let mut route = route(source, index, community, target);
        let preference = 100 + self.below(3);
        let unusable = self.one_in(6);
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs[1] = PathAttribute::LocalPref(preference);
            if unusable {
                let sid = "2001:db8:111:1::".parse().unwrap();
                let structure = Some([255; 6]);
                attrs.push(crate::srv6::tests::service_attribute(6, sid, 24, structure));
            }
        });
        assert_eq!(crate::srv6::evpn_eligible(&route), !unusable);
        route
    }
}

#[expect(clippy::too_many_lines, reason = "one list of the events of a history")]
fn history(seed: u64) {
    let mut rng = Rng(seed);
    let policies = [None, Some(policy(DENY_TAGGED)), Some(policy(DENY_ALL))];
    let families = rng.pick(&[vec![EVPN], vec![V4, EVPN], vec![V4, EVPN, RTC]]);
    let filtered = families.contains(&RTC);
    let channel = rng.pick(&[1, 3, 4096]);
    let waits = rng.one_in(2);
    let refused: Vec<_> = (0..KEYS).filter(|n| n % 3 != 1).collect();
    let mut rr = Router::new(rng.pick(&[4, 16, 4096]), waits);
    let mut routes: [BTreeMap<u32, EvpnRibRoute>; 3] = Default::default();
    let mut sessions = [1; 3];
    let mut chosen = None;
    let mut targets = BTreeSet::from([100, 200]);
    let mut held = false;
    rr.client_up(1, channel, families.clone(), None, refused.clone());
    if filtered {
        rr.targets(1, &[100, 200], &[]);
        rr.end_of_rib(CLIENT, 1, RTC);
    }
    for step in 0..60 {
        match rng.below(12) {
            0..=5 => {
                let source = rng.below(3) as usize;
                let mut announced = BTreeMap::new();
                let mut withdrawn = BTreeSet::new();
                for _ in 0..=rng.below(12) {
                    let index = rng.below(KEYS);
                    if announced.contains_key(&index) || withdrawn.contains(&index) {
                        continue;
                    }
                    if rng.one_in(3) {
                        routes[source].remove(&index);
                        withdrawn.insert(index);
                    } else {
                        announced.insert(index, rng.route(SOURCES[source], index));
                    }
                }
                routes[source].extend(announced.clone());
                rr.changed(
                    SOURCES[source],
                    sessions[source],
                    announced.into_values().collect(),
                    withdrawn.into_iter().map(key).collect(),
                );
            }
            6 | 7 => {
                chosen = rng.pick(&policies);
                rr.set_policy(chosen.clone());
            }
            8 if filtered => {
                let target = rng.pick(&[100, 200]);
                if targets.remove(&target) {
                    rr.targets(1, &[], &[target]);
                } else {
                    targets.insert(target);
                    rr.targets(1, &[target], &[]);
                }
            }
            9 => {
                let request = RibUpdate::RouteRefreshRequest {
                    peer: peer_v4(CLIENT),
                    session_id: 1,
                    afi: EVPN.0,
                    safi: EVPN.1,
                    queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                };
                rr.manager.handle_update(request);
            }
            10 => {
                let source = rng.below(2) as usize;
                rr.manager.handle_update(RibUpdate::PeerDown {
                    peer: peer_v4(SOURCES[source]),
                    session_id: sessions[source],
                });
                sessions[source] += 1;
                routes[source].clear();
                rr.source_up(SOURCES[source], sessions[source]);
            }
            11 if waits && !held => {
                held = true;
                let waiter = RibUpdate::SetPeerGracefulRestartContext {
                    peer: peer_v4(WAITER),
                    session_id: 7,
                    peer_restart_state: false,
                    peer_gr_helper: true,
                    peer_restart_time: 120,
                    peer_gr_families: preserved([EVPN]),
                    peer_enhanced_refresh: false,
                    peer_llgr_families: vec![],
                    local_llgr_stale_time: 0,
                };
                rr.manager.handle_update(waiter);
                rr.waiter = Some(rr.up(WAITER, 7, 4096, vec![EVPN], None));
                assert!(rr.manager.selection_deferred(EVPN));
            }
            11 if held => rr.end_of_rib(WAITER, 7, EVPN),
            _ => {}
        }
        if rng.one_in(3) {
            rr.read();
        }
        for _ in 0..rng.below(3) {
            rr.manager.resync_dirty_peers_bounded();
        }
        let last = step == 59;
        if last && held {
            rr.end_of_rib(WAITER, 7, EVPN);
        }
        if last || step % 20 == 19 && !rr.manager.selection_deferred(EVPN) {
            rr.settle();
            let mut fresh = Router::new(4096, false);
            for (source, routes) in SOURCES.iter().zip(&routes).take(2) {
                fresh.received(*source, 1, routes.values().cloned().collect());
            }
            fresh.client_up(1, 4096, families.clone(), chosen.clone(), refused.clone());
            fresh.received(CLIENT, 1, routes[2].values().cloned().collect());
            if filtered {
                let targets: Vec<_> = targets.iter().copied().collect();
                fresh.targets(1, &targets, &[]);
                fresh.end_of_rib(CLIENT, 1, RTC);
            }
            fresh.settle();
            let when = format!("seed {seed} step {step}");
            assert_eq!(rr.held, fresh.held, "{when}: routes held");
            assert_eq!(rr.refused(), fresh.refused(), "{when}: refused");
        }
    }
}

/// After any history, the client holds the routes, and counts as unable to
/// get the routes, that it would if it connected now.
#[test]
fn random_evpn_histories_match_a_new_client() {
    let seeds = std::env::var("EVPN_REFUSAL_SEEDS").ok();
    let seeds = seeds.and_then(|seeds| seeds.parse().ok()).unwrap_or(150);
    for seed in 0..seeds {
        history(seed);
    }
}
