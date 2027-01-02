//! `[rpki] rank_by_validation` in every place that orders unicast paths:
//! Loc-RIB, per-client best, Add-Path, ORR, multipath and explain; for tables
//! learned before and after the cache's data, and for a held startup family.
//!
//! Three paths of one prefix. Without validation state W is best, E equals it
//! up to the BGP Identifier (so both install as multipath) and V has a lower
//! `LOCAL_PREF`. The per-client-best client may not have E, and the ORR client
//! is closer to E's next hop.

use super::super::orr_and_held_first_table::{Rng, setting};
use super::*;
use crate::ValidationRanking;
use crate::best_path::BestPathReason;
use rustbgpd_rpki::{AspaRecord, AspaTable, VrpEntry, VrpTable};
use rustbgpd_wire::{AspaValidation, AspaValidationContext};

/// (name, source address, origin AS, `LOCAL_PREF`)
type Path = (char, Ipv4Addr, u32, u32);
const PATHS: [Path; 3] = [
    ('W', Ipv4Addr::new(192, 0, 2, 11), 65003, 200),
    ('E', Ipv4Addr::new(192, 0, 2, 12), 65005, 200),
    ('V', Ipv4Addr::new(192, 0, 2, 13), 65004, 100),
];
const NEIGHBOR_AS: u32 = 65001;
const GATE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 20);
const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);

/// The paths each reader holds, by name. An Add-Path or multipath set carries
/// no order: outbound path identifiers do not rank.
#[derive(Debug, PartialEq)]
struct View {
    loc_rib: String,
    single_best: String,
    per_client_best: String,
    add_path: String,
    orr: String,
    multipath: String,
}

/// What a cache says, by the names of the paths it finds valid; it finds the
/// others invalid. `""` is a cache that connected without data or went away.
fn expected(ranking: ValidationRanking, valid: &str) -> View {
    let [
        loc_rib,
        single_best,
        per_client_best,
        add_path,
        orr,
        multipath,
    ] = match (ranking, valid) {
        (ValidationRanking::Off, _) | (_, "") => ["W", "W", "W", "WE", "E", "WE"],
        (_, "EV") => ["E", "E", "V", "EV", "E", "E"],
        (_, "W") => ["W", "W", "W", "WE", "W", "W"],
        _ => unreachable!(),
    }
    .map(String::from);
    View {
        loc_rib,
        single_best,
        per_client_best,
        add_path,
        orr,
        multipath,
    }
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Source {
    Rpki,
    Aspa,
}

impl Source {
    fn state(self, route: &Route) -> String {
        match self {
            Self::Rpki => route.validation_state.to_string(),
            Self::Aspa => route.aspa_state.to_string(),
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Shape {
    ranking: ValidationRanking,
    source: Source,
    /// Every receiver computes its own rows.
    ungrouped: bool,
    /// The family is held at startup, and released after the first cache data.
    held: bool,
}

/// A neighbor's address, its queue, and the paths it holds by path identifier.
type Receiver = (
    PeerId,
    mpsc::Receiver<OutboundRouteUpdate>,
    HashMap<u32, char>,
);

struct Rig {
    shape: Shape,
    manager: RibManager,
    receivers: Vec<Receiver>,
    bmp: mpsc::Receiver<rustbgpd_bmp::BmpEvent>,
}

/// `C` is the route of `[[networks]]`.
fn path_name(peer: PeerId) -> char {
    if peer == PeerId::LOCAL {
        return 'C';
    }
    let named = PATHS.iter().find(|path| peer_v4(path.1) == peer);
    named.expect("a source of the fixture").0
}

fn set(paths: impl Iterator<Item = char>) -> String {
    let held: Vec<_> = paths.collect();
    let named = std::iter::once('C').chain(PATHS.iter().map(|path| path.0));
    named.filter(|name| held.contains(name)).collect()
}

fn drain(manager: &mut RibManager) {
    drain_route_chunks(manager);
    drain_unicast_release(manager);
    drain_resync_ticks(manager);
}

/// A chain that denies the routes `narrow` matches and permits the others.
fn deny(narrow: impl Fn(&mut rustbgpd_policy::PolicyStatement)) -> rustbgpd_policy::PolicyChain {
    let mut chain = deny_default_prefix_chain();
    let entry = &mut chain.policies[0].policy.entries[0];
    entry.prefix = None;
    narrow(entry);
    chain
}

impl Rig {
    fn new(shape: Shape) -> Self {
        let (bmp_tx, bmp) = mpsc::channel(256);
        let mut manager = RibManager::new(
            mpsc::channel(1).1,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(10, 255, 0, 1)),
            BgpMetrics::new(),
        )
        .with_validation_ranking(shape.ranking)
        .with_eager_dataplane_prefix_index()
        .with_bmp_tx(bmp_tx);
        manager.test_force_ungrouped = shape.ungrouped;
        if shape.held {
            manager = manager.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(1),
                waiters: vec![SelectionDeferralWaiterConfig {
                    peer: peer_v4(GATE).into(),
                    families: vec![FAMILY],
                }],
            });
            for update in receive_only_waiter(peer_v4(GATE), 1, &[FAMILY]) {
                manager.handle_update(update);
            }
        }
        for source in PATHS.map(|path| path.1).into_iter().chain([ORR_FEED]) {
            manager.handle_update(registering_peer_up(peer_v4(source), 0));
        }
        manager.handle_update(feed_update(
            crate::orr::fixtures::square_topology(ORR_FEED),
            vec![],
        ));
        let mut rig = Self {
            shape,
            manager,
            receivers: Vec::new(),
            bmp,
        };
        rig.join();
        rig
    }

    /// Four new receivers replace the ones `view` reads.
    fn join(&mut self) {
        let first = u8::try_from(self.receivers.len()).unwrap();
        for n in 0..4u8 {
            let peer = peer_v4(Ipv4Addr::new(10, 0, 0, 2 + first + n));
            let (tx, rx) = mpsc::channel(64);
            let mut up = lifecycle::test_peer_up(peer, 0, tx);
            let RibUpdate::PeerUp {
                per_client_best,
                export_policy,
                add_path_send_families,
                is_ebgp,
                route_reflector_client,
                orr_vantage,
                ..
            } = &mut up
            else {
                unreachable!()
            };
            match n {
                0 => {}
                1 => {
                    *per_client_best = true;
                    *export_policy = Some(deny(|entry| {
                        entry.match_as_path =
                            Some(rustbgpd_policy::AsPathRegex::new("_65005_").unwrap());
                    }));
                }
                2 => *add_path_send_families = add_path_limits([FAMILY], 2),
                _ => {
                    *is_ebgp = false;
                    *route_reflector_client = true;
                    *orr_vantage = Some(vantage_at_node_b());
                }
            }
            self.manager.handle_update(up);
            self.receivers
                .insert(usize::from(n), (peer, rx, HashMap::new()));
        }
        drain(&mut self.manager);
    }

    /// Each receiver asks for its routes again and replaces what it held.
    fn refresh(&mut self) {
        self.receive();
        for (peer, _, held) in &mut self.receivers {
            held.clear();
            self.manager.handle_update(RibUpdate::RouteRefreshRequest {
                queued: Arc::default(),
                peer: *peer,
                session_id: 0,
                afi: FAMILY.0,
                safi: FAMILY.1,
            });
        }
        drain(&mut self.manager);
    }

    fn announce(&mut self, (name, source, origin, local_pref): Path) {
        let asns = vec![NEIGHBOR_AS, origin];
        let mut route = make_multipath_route(orr_prefix(), source, asns, local_pref);
        route.next_hop = match name {
            'W' => orr_nh_x(),
            'E' => orr_nh_y(),
            _ => source.into(),
        };
        route.aspa_context = crate::route::AspaContextId::intern(AspaValidationContext {
            neighbor_asn: Some(NEIGHBOR_AS),
            local_role: None,
            first_as_check_exempt: false,
        });
        self.manager
            .handle_update(lifecycle::test_session_routes_received(
                peer_v4(source),
                0,
                vec![route],
            ));
        drain(&mut self.manager);
    }

    /// The cache's data becomes "these paths are valid, the others are not".
    fn cache(&mut self, valid: &str) {
        while self.bmp.try_recv().is_ok() {}
        let is_valid = |path: &&Path| valid.contains(path.0);
        match self.shape.source {
            Source::Rpki => {
                let vrps = PATHS.iter().filter(is_valid).map(|path| VrpEntry {
                    prefix: orr_prefix().addr.into(),
                    prefix_len: 24,
                    max_len: 24,
                    origin_asn: path.2,
                });
                let table = Arc::new(VrpTable::new(vrps.collect()));
                self.manager.handle_rpki_cache_update(table, None);
            }
            Source::Aspa => {
                let records = PATHS.iter().filter(|_| !valid.is_empty()).map(|path| {
                    let provider = if is_valid(&path) { NEIGHBOR_AS } else { 65099 };
                    AspaRecord {
                        customer_asn: path.2,
                        provider_asns: vec![provider],
                    }
                });
                let table = Arc::new(AspaTable::new(records.collect()));
                self.manager.handle_aspa_cache_update(table, None);
            }
        }
        drain(&mut self.manager);
        for path in PATHS {
            let rib = self.manager.ribs.get(&peer_v4(path.1));
            let Some(route) = rib.and_then(|rib| rib.get(&orr_prefix_key().0, 0)) else {
                continue;
            };
            let wanted = match (valid, self.shape.source) {
                ("", Source::Rpki) => "not_found",
                ("", Source::Aspa) => "unknown",
                _ if is_valid(&&path) => "valid",
                _ => "invalid",
            };
            let state = self.shape.source.state(route);
            assert_eq!(state, wanted, "{} is revalidated either way", path.0);
        }
        // A monitored best path that changed says why it is best.
        while let Ok(event) = self.bmp.try_recv() {
            let rustbgpd_bmp::BmpEvent::LocRibRouteMonitoring { path_status, .. } = event else {
                continue;
            };
            let reason = self.lookup().best_reason;
            assert_eq!(
                path_status.unwrap().reason,
                reason.and_then(crate::bmp_sync::path_marking_reason_code),
                "{:?} {valid:?}: {reason:?}",
                self.shape
            );
        }
    }

    fn lookup(&mut self) -> crate::update::ExplainBestPath {
        let (reply, mut found) = oneshot::channel();
        self.manager.handle_update(RibUpdate::LookupBestPath {
            prefix: orr_prefix_key().0,
            reply,
        });
        found.try_recv().unwrap().unwrap()
    }

    /// Apply what was sent since the last call; the number of rows.
    fn receive(&mut self) -> usize {
        let mut rows = 0;
        for (_, rx, held) in &mut self.receivers {
            while let Ok(update) = rx.try_recv() {
                for (_, path_id) in update.unicast_withdrawals() {
                    held.remove(path_id);
                    rows += 1;
                }
                for route in update.announce.iter() {
                    held.insert(route.path_id, path_name(route.peer));
                    rows += 1;
                }
            }
        }
        rows
    }

    fn view(&mut self) -> View {
        self.receive();
        let prefix = orr_prefix_key().0;
        let [single_best, per_client_best, add_path, orr] =
            [0, 1, 2, 3].map(|n: usize| set(self.receivers[n].2.values().copied()));
        let multipath = self.multipath(prefix);
        let view = View {
            loc_rib: path_name(self.manager.loc_rib.get(&prefix).unwrap().peer).into(),
            single_best,
            per_client_best,
            add_path,
            orr,
            multipath,
        };
        self.check_explain(&view);
        view
    }

    /// The install set, which all three queries for it agree on.
    fn multipath(&mut self, prefix: Prefix) -> String {
        let (max_paths, relax, weighted) = (8, true, false);
        let deadline = full_snapshot_query_deadline();
        let (reply, mut full) = oneshot::channel();
        self.manager
            .handle_update(RibUpdate::QueryFibInstallCandidates {
                max_paths,
                relax,
                weighted,
                deadline,
                reply,
            });
        let (reply, mut page) = oneshot::channel();
        self.manager
            .handle_update(RibUpdate::QueryFibInstallCandidatesPage {
                after: None,
                max_paths,
                relax,
                weighted,
                deadline,
                reply,
            });
        let (reply, mut exact) = oneshot::channel();
        self.manager
            .handle_update(RibUpdate::QueryFibInstallCandidatesExact {
                prefixes: vec![prefix],
                max_paths,
                relax,
                weighted,
                deadline,
                reply,
            });
        let exact = exact.try_recv().unwrap().unwrap().candidates;
        let [full, page, exact] = [
            full.try_recv().unwrap(),
            page.try_recv().unwrap().unwrap().candidates,
            exact.into_iter().flatten().collect(),
        ]
        .map(|candidates| {
            assert_eq!(candidates.len(), 1, "{:?}", self.shape);
            let hops = candidates[0].next_hops.iter();
            set(hops.map(|hop| match hop.next_hop {
                next_hop if next_hop.is_unspecified() => 'C',
                next_hop if next_hop == orr_nh_y() => 'E',
                _ => 'W',
            }))
        });
        assert_eq!((&page, &exact), (&full, &full), "{:?}", self.shape);
        full
    }

    fn exact(&mut self, peer: Option<PeerId>) -> crate::update::ExplainBestPath {
        let (reply, mut explain) = oneshot::channel();
        self.manager.handle_update(RibUpdate::ExplainBestPath {
            prefix: orr_prefix_key().0,
            peer,
            reply,
        });
        explain.try_recv().unwrap().unwrap()
    }

    fn advertised(
        &mut self,
        n: usize,
        source: Option<crate::update::RouteSourceIdentity>,
    ) -> crate::update::ExplainAdvertisedRoute {
        let (reply, mut explain) = oneshot::channel();
        self.manager
            .handle_update(RibUpdate::ExplainAdvertisedRoute {
                peer: self.receivers[n].0,
                prefix: orr_prefix_key().0,
                rd: None,
                labeled: false,
                source,
                reply,
            });
        explain.try_recv().unwrap().unwrap()
    }

    // With two paths the down exit is the runner-up. With three, the
    // lower-preference V beats that exit and loses to the winner on LP.
    fn check_down(&mut self, down: Path, hop: IpAddr, runner_up: BestPathReason) {
        let detail = format!("next_hop {hop} unreachable");
        let add_path = self.receivers[2].0;
        let orr = self.receivers[3].0;
        for explain in [
            self.lookup(),
            self.exact(None),
            self.exact(Some(add_path)),
            self.exact(Some(orr)),
        ] {
            assert_eq!(explain.best_reason, Some(runner_up));
            if runner_up == BestPathReason::NextHopUnreachable {
                assert_eq!(explain.best_reason_detail, detail);
            }
            let loser = explain
                .candidates
                .iter()
                .find(|c| c.route.peer == peer_v4(down.1))
                .unwrap();
            assert_eq!(loser.vs_best_reason, BestPathReason::NextHopUnreachable);
            assert_eq!(loser.vs_best_detail, detail);
            assert_eq!(loser.multipath, crate::MultipathEligibility::None);
            if explain.peer == Some(add_path) {
                for c in explain.candidates {
                    let name = path_name(c.route.peer);
                    let sent = self.receivers[2]
                        .2
                        .iter()
                        .find_map(|(&id, &src)| (name == src).then_some(id));
                    assert_eq!(c.advertised_path_id, sent.unwrap_or(0));
                    let source = crate::update::RouteSourceIdentity {
                        peer: c.route.peer,
                        path_id: c.route.path_id,
                    };
                    let advertised = self.advertised(2, Some(source));
                    assert_eq!(advertised.path_id, sent.unwrap_or(0));
                    assert_eq!(
                        advertised.decision == crate::update::ExplainDecision::Advertise,
                        sent.is_some()
                    );
                }
            }
        }
        if runner_up == BestPathReason::NextHopUnreachable {
            assert!(
                self.advertised(3, None)
                    .reasons
                    .iter()
                    .any(|r| r.code == "next_hop_unreachable" && r.message.contains(&detail))
            );
        }
    }

    /// Explain reports the setting and the paths that are really in use, and
    /// names a validation step only when that step ran.
    fn check_explain(&mut self, view: &View) {
        let step = match self.shape.source {
            Source::Rpki => BestPathReason::RpkiPreference,
            Source::Aspa => BestPathReason::AspaPreference,
        };
        for (n, held) in [
            (0, &view.single_best),
            (1, &view.per_client_best),
            (3, &view.orr),
        ] {
            let explain = self.advertised(n, None);
            let advertised = path_name(explain.route_peer.unwrap());
            assert_eq!(advertised.to_string(), *held, "{:?}", self.shape);
        }
        let mut explains = vec![(None, &view.loc_rib, self.lookup())];
        for (peer, best) in [
            (None, &view.loc_rib),
            (Some(self.receivers[2].0), &view.loc_rib),
            (Some(self.receivers[3].0), &view.orr),
        ] {
            explains.push((peer, best, self.exact(peer)));
        }
        for (peer, best, explain) in explains {
            assert_eq!(explain.validation_ranking, self.shape.ranking);
            let winner = explain.best.as_ref().unwrap();
            assert_eq!(path_name(winner.peer).to_string(), *best);
            let configured = best == "C";
            assert_eq!(explain.candidates.len(), 2 + usize::from(configured));
            assert!(
                !configured || explain.best_reason == Some(BestPathReason::ConfiguredNetwork),
                "{peer:?}: {:?}",
                explain.best_reason
            );
            for candidate in &explain.candidates {
                if configured {
                    assert_eq!(candidate.vs_best_reason, BestPathReason::ConfiguredNetwork);
                    assert_eq!(candidate.vs_best_detail, "ebgp vs config");
                    continue;
                }
                let source = self.shape.source;
                let differs = source.state(&candidate.route) != source.state(winner);
                assert_eq!(
                    candidate.vs_best_reason == step,
                    differs && self.shape.ranking == ValidationRanking::On,
                    "{peer:?}: {:?}",
                    candidate.vs_best_reason
                );
            }
        }
    }

    fn check(&mut self, valid: &str, when: &str) {
        let shape = self.shape;
        let view = self.view();
        assert_eq!(view, expected(shape.ranking, valid), "{when}: {shape:?}");
    }

    fn release(&mut self) {
        if self.shape.held {
            assert!(self.manager.loc_rib.is_empty(), "held until the release");
            self.manager.handle_update(RibUpdate::EndOfRib {
                peer: peer_v4(GATE),
                session_id: 1,
                afi: FAMILY.0,
                safi: FAMILY.1,
            });
            drain(&mut self.manager);
        }
    }
}

/// E is the ORR winner and the global runner-up. A change to E must reach
/// both ORR and Add-Path even though the global best stays put.
#[test]
fn next_hop_changes_the_runner_up_without_moving_the_best() {
    for shape in shapes().into_iter().filter(|s| s.source == Source::Rpki) {
        let mut rig = Rig::new(shape);
        for path in PATHS {
            rig.announce(path);
        }
        if shape.held {
            rig.manager.set_down_next_hops([orr_nh_y()]);
        }
        rig.release();
        let normal = expected(shape.ranking, "");
        let demoted = View {
            orr: "W".into(),
            add_path: "WV".into(),
            multipath: "W".into(),
            ..expected(shape.ranking, "")
        };
        assert_eq!(&rig.view(), if shape.held { &demoted } else { &normal });
        let survivor = rig.receivers[2]
            .2
            .iter()
            .find_map(|(id, name)| (*name == 'W').then_some(*id))
            .unwrap();
        for down in [!shape.held, shape.held, true] {
            rig.manager.set_down_next_hops(down.then(orr_nh_y));

            drain(&mut rig.manager);
            assert_eq!(
                &rig.view(),
                if down { &demoted } else { &normal },
                "{shape:?}"
            );
            assert_eq!(rig.receivers[2].2[&survivor], 'W');
            if down {
                rig.check_down(PATHS[1], orr_nh_y(), BestPathReason::HigherLocalPref);
            }
        }
        let ranked = rig.view();
        rig.join();
        assert_eq!(rig.view(), ranked);
        rig.refresh();
        assert_eq!(rig.view(), ranked);
    }
}

#[test]
fn next_hop_sole_down_still_exports_then_loses_to_an_alternative() {
    let mut rig = Rig::new(Shape {
        ranking: ValidationRanking::Off,
        source: Source::Rpki,
        ungrouped: false,
        held: false,
    });
    rig.manager.bmp_tx = None; // Permit the incremental challenger shortcut.
    rig.manager.set_down_next_hops([orr_nh_x()]);
    rig.announce(PATHS[0]);
    rig.receive();
    for (_, _, held) in &rig.receivers {
        assert_eq!(set(held.values().copied()), "W");
    }
    rig.announce(PATHS[1]);
    rig.receive();
    rig.check_down(PATHS[0], orr_nh_x(), BestPathReason::NextHopUnreachable);
    // Per-client policy denies E. Both eligible exits still fit send-max 2.
    for ((_, _, held), want) in rig.receivers.iter().zip(["E", "W", "WE", "E"]) {
        assert_eq!(set(held.values().copied()), want);
    }
}

/// The per-client receiver denies E. It must take V over the down W,
/// including when release or registration ranks the prefix in pages.
#[test]
fn next_hop_per_client_fallback_across_release_join_and_refresh() {
    for shape in shapes()
        .into_iter()
        .filter(|s| s.source == Source::Rpki && s.ranking == ValidationRanking::Off)
    {
        let mut rig = Rig::new(shape);
        rig.manager.set_down_next_hops([orr_nh_x()]);
        for path in PATHS {
            rig.announce(path);
        }
        rig.release();
        let want = expected(ValidationRanking::On, "EV");
        assert_eq!(rig.view(), want, "live or release: {shape:?}");
        rig.check_down(PATHS[0], orr_nh_x(), BestPathReason::HigherLocalPref);
        rig.join();
        assert_eq!(rig.view(), want, "join: {shape:?}");
        rig.refresh();
        assert_eq!(rig.view(), want, "refresh: {shape:?}");
    }
}

/// A prefix of `[[networks]]` is best for every reader, with the worst
/// `LOCAL_PREF` and MED there is, and no received change displaces it. Each
/// reader has its received path back once the prefix leaves the list.
#[test]
fn a_configured_network_is_best_for_every_reader() {
    let configure = |rig: &mut Rig, listed: bool| {
        let mut route = make_multipath_route(orr_prefix(), Ipv4Addr::UNSPECIFIED, vec![], 0);
        route.peer = PeerId::LOCAL;
        route.origin_type = crate::route::RouteOrigin::Local;
        route.peer_router_id = Ipv4Addr::UNSPECIFIED;
        route.path_id = crate::route::CONFIGURED_PATH_ID;
        AttrSet::edit(&mut route.attributes, |attributes| {
            attributes.push(PathAttribute::Med(u32::MAX));
        });
        rig.manager
            .handle_update(RibUpdate::UpdateConfiguredRoutes {
                routes: if listed { vec![route] } else { vec![] },
                withdrawn: if listed {
                    vec![]
                } else {
                    vec![orr_prefix_key().0]
                },
            });
        drain(&mut rig.manager);
    };
    for shape in shapes() {
        for first in [false, true] {
            let mut rig = Rig::new(shape);
            rig.cache("EV");
            if first {
                configure(&mut rig, true);
            }
            for path in PATHS {
                rig.announce(path);
            }
            rig.release();
            if !first {
                configure(&mut rig, true);
            }
            let (received, second) = match shape.ranking {
                ValidationRanking::Off => (expected(shape.ranking, "EV"), "CW"),
                ValidationRanking::On => (expected(shape.ranking, "EV"), "CE"),
            };
            let configured = View {
                loc_rib: "C".into(),
                single_best: "C".into(),
                per_client_best: "C".into(),
                add_path: second.into(),
                orr: "C".into(),
                multipath: "C".into(),
            };
            assert_eq!(rig.view(), configured, "{shape:?}");
            for path in PATHS {
                rig.announce(path);
            }
            assert_eq!(rig.view(), configured, "repeated: {shape:?}");
            rig.join();
            assert_eq!(rig.view(), configured, "joined: {shape:?}");
            rig.refresh();
            assert_eq!(rig.view(), configured, "refreshed: {shape:?}");
            configure(&mut rig, false);
            assert_eq!(rig.view(), received, "removed: {shape:?}");
        }
    }
}

fn shapes() -> Vec<Shape> {
    let mut shapes = Vec::new();
    for ranking in [ValidationRanking::Off, ValidationRanking::On] {
        for source in [Source::Rpki, Source::Aspa] {
            for ungrouped in [false, true] {
                for held in [false, true] {
                    shapes.push(Shape {
                        ranking,
                        source,
                        ungrouped,
                        held,
                    });
                }
            }
        }
    }
    shapes
}

/// A cache that connects, changes its mind and goes away. With the ranking off
/// no reader's paths move and no row is sent; with it on, Invalid loses
/// before `LOCAL_PREF` everywhere.
#[test]
fn a_cache_moves_paths_only_when_ranking_by_validation() {
    for shape in shapes() {
        let mut rig = Rig::new(shape);
        for path in PATHS {
            rig.announce(path);
        }
        if shape.held {
            rig.cache("EV");
            rig.release();
            rig.check("EV", "released after the cache connected");
        } else {
            rig.check("", "no cache");
        }
        for valid in ["EV", "W", "EV", ""] {
            rig.cache(valid);
            let sent = rig.receive();
            if shape.ranking == ValidationRanking::Off {
                assert_eq!(sent, 0, "rows for {valid:?}: {shape:?}");
            }
            rig.check(valid, &format!("cache now has {valid:?} valid"));
        }
    }
}

/// The incremental announce path, in every arrival order, with the cache's data
/// already there, and a later repeat of every path.
#[test]
fn announcements_after_the_cache_select_like_a_full_scan() {
    for shape in shapes() {
        for valid in ["EV", "W"] {
            for order in [
                [0, 1, 2],
                [0, 2, 1],
                [1, 0, 2],
                [1, 2, 0],
                [2, 0, 1],
                [2, 1, 0],
            ] {
                let mut rig = Rig::new(shape);
                rig.cache(valid);
                for n in order {
                    rig.announce(PATHS[n]);
                }
                rig.release();
                rig.check(valid, "learned after the cache");
                for n in order {
                    rig.announce(PATHS[n]);
                }
                rig.check(valid, "repeated");
            }
        }
    }
}

/// A receiver that joins after the cache's data, before or after the release
/// of a held family, and one that asks for a route refresh.
#[test]
fn a_later_receiver_and_a_refresh_select_like_a_full_scan() {
    for shape in shapes() {
        for valid in ["EV", "W"] {
            let mut rig = Rig::new(shape);
            rig.cache(valid);
            for path in PATHS {
                rig.announce(path);
            }
            rig.join();
            rig.release();
            rig.check(valid, "joined before the release");
            rig.join();
            rig.check(valid, "joined");
            rig.refresh();
            rig.check(valid, "refreshed");
        }
    }
}

/// The best path stays and only its validation state changes. The new state
/// must still reach the Loc-RIB and an export policy that matches it.
#[test]
fn a_new_state_of_an_unmoved_best_path_reaches_export_policy() {
    for ranking in [ValidationRanking::Off, ValidationRanking::On] {
        for source in [Source::Rpki, Source::Aspa] {
            let mut rig = Rig::new(Shape {
                ranking,
                source,
                ungrouped: false,
                held: false,
            });
            let (tx, mut rx) = mpsc::channel(64);
            let mut up = lifecycle::test_peer_up(peer_v4(Ipv4Addr::new(10, 0, 0, 9)), 0, tx);
            if let RibUpdate::PeerUp { export_policy, .. } = &mut up {
                *export_policy = Some(deny(|entry| match source {
                    Source::Rpki => entry.match_rpki_validation = Some(RpkiValidation::Invalid),
                    Source::Aspa => entry.match_aspa_validation = Some(AspaValidation::Invalid),
                }));
            }
            rig.manager.handle_update(up);
            rig.announce(PATHS[0]);
            let mut held = false;
            for (valid, permitted) in [
                ("W", true),
                ("EV", false),
                ("W", true),
                ("EV", false),
                ("", true),
            ] {
                rig.cache(valid);
                while let Ok(update) = rx.try_recv() {
                    held &= update.unicast_withdrawals().next().is_none();
                    held |= !update.announce.is_empty();
                }
                let best = rig.manager.loc_rib.get(&orr_prefix_key().0).unwrap();
                let invalid = source.state(best) == "invalid";
                assert_eq!(invalid, !permitted, "{ranking:?} {source:?} {valid:?}");
                assert_eq!(held, permitted, "{ranking:?} {source:?} {valid:?}: export");
            }
        }
    }
}

/// Announce, withdraw, revalidate, refresh and reconnect at random, then
/// compare every reader with a RIB that learned only the final state, and what
/// each receiver holds with a plain sort of all paths. Half of the receivers
/// have an export policy that acts on validation state.
/// `RANKING_FIRST=1000 RANKING_SEEDS=2000` runs other histories.
#[test]
fn random_histories_end_like_a_fresh_table() {
    histories(false);
}

#[test]
fn next_hop_random_histories_end_like_a_fresh_table() {
    histories(true);
}

fn histories(tracking: bool) {
    let first = setting("RANKING_FIRST", 0);
    for seed in first..first + setting("RANKING_SEEDS", 40) {
        for ranking in [ValidationRanking::Off, ValidationRanking::On] {
            let mut rng = Rng::new(seed.wrapping_mul(0x2545_f491_4f6c_dd1d));
            let ungrouped = rng.next(2) == 0;
            let mut routes = BTreeMap::new();
            let mut tables = Tables::default();
            let mut lived = Fleet::new(ranking, ungrouped, &tables);
            let mut down = Vec::new();
            let mut flips = Rng::new(seed ^ 0x7c38_01b2);
            for _ in 0..12 + rng.next(12) {
                if tracking && flips.next(3) == 0 {
                    down = [orr_nh_x(), orr_nh_y()]
                        .into_iter()
                        .filter(|_| flips.next(2) == 0)
                        .collect();
                    lived.manager.set_down_next_hops(down.iter().copied());
                    lived.settle();
                }
                match rng.next(10) {
                    0..=4 => {
                        let key = (rng.next(SOURCES), rng.next(PREFIXES), rng.next(2));
                        let path = (rng.next(3), 100 + 100 * rng.next(2), rng.next(2) == 0);
                        routes.insert(key, path);
                        lived.announce(&[(key, path)]);
                    }
                    5 => {
                        let nth = rng.next(routes.len().max(1));
                        if let Some(&key) = routes.keys().nth(nth) {
                            routes.remove(&key);
                            lived.withdraw(key);
                        }
                    }
                    6..=8 => {
                        let new = tables.next(&mut rng);
                        lived.revalidate(&tables, &new, rng.next(3) == 0);
                        tables = new;
                    }
                    _ => lived.reconnect(rng.next(RECEIVERS), rng.next(2) == 0),
                }
            }
            let mut fresh = Fleet::new(ranking, ungrouped, &tables);
            if tracking {
                fresh.manager.set_down_next_hops(down);
            }
            let mut last: Vec<_> = routes.into_iter().collect();
            for n in (1..last.len()).rev() {
                last.swap(n, rng.next(n + 1));
            }
            fresh.announce(&last);
            assert_eq!(lived.state(), fresh.state(), "{ranking:?} seed {seed}");
            assert_eq!(
                fresh.sources(),
                fresh.sorted(ranking),
                "{ranking:?} seed {seed}"
            );
        }
    }
}

const SOURCES: usize = 4;
const PREFIXES: usize = 3;
const RECEIVERS: usize = 8;
/// (source, prefix, path identifier)
type Key = (usize, usize, usize);
/// (origin AS, `LOCAL_PREF`, whether the next hop is closer to the ORR vantage)
type Choice = (usize, usize, bool);

fn origin(n: usize) -> u32 {
    65010 + u32::try_from(n).unwrap()
}

fn history_prefix(n: usize) -> Ipv4Prefix {
    Ipv4Prefix::new(
        Ipv4Addr::new(198, 51, u8::try_from(100 + n).unwrap(), 0),
        24,
    )
}

fn history_source(n: usize) -> PeerId {
    peer_v4(Ipv4Addr::new(192, 0, 2, u8::try_from(11 + n).unwrap()))
}

/// The origins that each prefix authorizes, and per origin AS nothing, the
/// neighbor of every path (Valid) or another provider (Invalid).
#[derive(Clone, Default)]
struct Tables {
    vrps: Vec<VrpEntry>,
    aspas: [u8; 3],
}

impl Tables {
    /// One kind changes, both do, or the cache loses everything.
    fn next(&self, rng: &mut Rng) -> Self {
        let mut new = self.clone();
        let kind = rng.next(4);
        if kind == 3 {
            return Self::default();
        }
        if kind != 0 {
            new.vrps = (0..PREFIXES * 3)
                .filter(|_| rng.next(4) == 0)
                .map(|n| VrpEntry {
                    prefix: history_prefix(n / 3).addr.into(),
                    prefix_len: 24,
                    max_len: 24,
                    origin_asn: origin(n % 3),
                })
                .collect();
        }
        if kind != 1 {
            new.aspas = std::array::from_fn(|_| u8::try_from(rng.next(3)).unwrap());
        }
        new
    }

    fn aspa_table(&self) -> Arc<AspaTable> {
        let records = self
            .aspas
            .iter()
            .enumerate()
            .filter(|(_, kind)| **kind != 0);
        let records = records.map(|(n, &kind)| AspaRecord {
            customer_asn: origin(n),
            provider_asns: vec![if kind == 1 { NEIGHBOR_AS } else { 65099 }],
        });
        Arc::new(AspaTable::new(records.collect()))
    }
}

/// Four kinds of receiver, each without and with a policy on validation state.
struct Fleet {
    manager: RibManager,
    turns: Option<Rng>,
    receivers: Vec<(mpsc::Receiver<OutboundRouteUpdate>, Held)>,
}

/// What a receiver holds: the source of each row and its attributes.
type Held = BTreeMap<(Prefix, u32), (PeerId, String)>;

fn receiver(n: usize) -> PeerId {
    peer_v4(Ipv4Addr::new(10, 0, 0, u8::try_from(2 + n).unwrap()))
}

impl Fleet {
    fn new(ranking: ValidationRanking, ungrouped: bool, tables: &Tables) -> Self {
        let mut manager = RibManager::new(
            mpsc::channel(1).1,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(10, 255, 0, 1)),
            BgpMetrics::new(),
        )
        .with_validation_ranking(ranking);
        manager.test_force_ungrouped = ungrouped;
        for source in (0..SOURCES).map(history_source).chain([peer_v4(ORR_FEED)]) {
            manager.handle_update(registering_peer_up(source, 0));
        }
        let topology = crate::orr::fixtures::square_topology(ORR_FEED);
        manager.handle_update(feed_update(topology, vec![]));
        let mut fleet = Self {
            manager,
            turns: None,
            receivers: Vec::new(),
        };
        for n in 0..RECEIVERS {
            fleet.receivers.push((mpsc::channel(1).1, Held::new()));
            fleet.reconnect(n, true);
        }
        fleet.revalidate(&Tables::default(), tables, true);
        fleet
    }

    /// A new session, or a Route Refresh on the present one.
    fn reconnect(&mut self, n: usize, session: bool) {
        self.settle();
        self.receivers[n].1.clear();
        if !session {
            self.manager.handle_update(RibUpdate::RouteRefreshRequest {
                queued: Arc::default(),
                peer: receiver(n),
                session_id: 0,
                afi: FAMILY.0,
                safi: FAMILY.1,
            });
            return self.settle();
        }
        self.manager.handle_update(RibUpdate::PeerDown {
            peer: receiver(n),
            session_id: 0,
        });
        let (tx, rx) = mpsc::channel(256);
        self.receivers[n].0 = rx;
        let mut up = lifecycle::test_peer_up(receiver(n), 0, tx);
        let RibUpdate::PeerUp {
            per_client_best,
            export_policy,
            add_path_send_families,
            is_ebgp,
            route_reflector_client,
            orr_vantage,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        match n % 4 {
            0 => {}
            1 => *per_client_best = true,
            2 => *add_path_send_families = add_path_limits([FAMILY], 2),
            _ => {
                *is_ebgp = false;
                *route_reflector_client = true;
                *orr_vantage = Some(vantage_at_node_b());
            }
        }
        if n >= 4 {
            // Deny RPKI Invalid, then ASPA Invalid, then mark RPKI Valid.
            let mut chain =
                deny(|entry| entry.match_rpki_validation = Some(RpkiValidation::Invalid));
            chain.policies.extend(
                deny(|entry| entry.match_aspa_validation = Some(AspaValidation::Invalid)).policies,
            );
            chain.policies.extend(
                deny(|entry| {
                    entry.match_rpki_validation = Some(RpkiValidation::Valid);
                    entry.action = rustbgpd_policy::PolicyAction::Permit;
                    entry.modifications.communities_add = vec![0xfde8_0001];
                })
                .policies,
            );
            *export_policy = Some(chain);
        }
        self.manager.handle_update(up);
        self.settle();
    }

    fn announce(&mut self, routes: &[(Key, Choice)]) {
        for &((source, prefix, path_id), (origin_as, local_pref, near)) in routes {
            let source = history_source(source);
            let std::net::IpAddr::V4(address) = source.addr() else {
                unreachable!()
            };
            let mut route = make_multipath_route(
                history_prefix(prefix),
                address,
                vec![NEIGHBOR_AS, origin(origin_as)],
                u32::try_from(local_pref).unwrap(),
            );
            route.path_id = u32::try_from(path_id).unwrap();
            route.next_hop = if near { orr_nh_y() } else { orr_nh_x() };
            route.aspa_context = crate::route::AspaContextId::intern(AspaValidationContext {
                neighbor_asn: Some(NEIGHBOR_AS),
                local_role: None,
                first_as_check_exempt: false,
            });
            self.manager
                .handle_update(lifecycle::test_session_routes_received(
                    source,
                    0,
                    vec![route],
                ));
            self.settle();
        }
    }

    fn withdraw(&mut self, (source, prefix, path_id): Key) {
        let mut update = lifecycle::test_session_routes_received(history_source(source), 0, vec![]);
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update {
            let path_id = u32::try_from(path_id).unwrap();
            withdrawn.push((Prefix::V4(history_prefix(prefix)), path_id));
        }
        self.manager.handle_update(update);
        self.settle();
    }

    /// The tables that differ change in one update, whole or by their delta.
    fn revalidate(&mut self, old: &Tables, new: &Tables, whole: bool) {
        while self.manager.advance_validation_walk() {}
        let vrps = (whole || old.vrps != new.vrps).then(|| {
            let changed = |a: &[VrpEntry], b: &[VrpEntry]| {
                let gone = a.iter().filter(|entry| !b.contains(entry));
                gone.cloned().collect::<Vec<_>>()
            };
            let mut delta = changed(&old.vrps, &new.vrps);
            delta.extend(changed(&new.vrps, &old.vrps));
            let table = Arc::new(VrpTable::new(new.vrps.clone()));
            rustbgpd_rpki::RpkiTableUpdate::new(table, (!whole).then_some(delta))
        });
        let aspas = (whole || old.aspas != new.aspas).then(|| {
            let changed = (0..3).filter(|&n| old.aspas[n] != new.aspas[n]);
            let changed = (!whole).then(|| changed.map(origin).collect());
            rustbgpd_rpki::AspaTableUpdate::new(new.aspa_table(), changed)
        });
        let update = rustbgpd_rpki::ValidationTableUpdate::new(vrps, aspas);
        self.manager.start_validation_walk(update, None);
        self.settle();
    }

    fn settle(&mut self) {
        if let Some(rng) = &mut self.turns {
            for _ in 0..rng.next(3) {
                self.manager.advance_validation_walk();
            }
        } else {
            while self.manager.advance_validation_walk() {}
        }
        drain(&mut self.manager);
        for (rx, held) in &mut self.receivers {
            while let Ok(update) = rx.try_recv() {
                for key in update.unicast_withdrawals() {
                    held.remove(key);
                }
                for route in update.announce.iter() {
                    let attributes = format!("{:?}", route.attributes);
                    held.insert((route.prefix, route.path_id), (route.peer, attributes));
                }
            }
        }
    }

    /// The source of each path that a receiver holds, by receiver and prefix.
    fn sources(&self) -> Vec<Vec<PeerId>> {
        let of = |held: &Held, n| {
            let rows = held
                .iter()
                .filter(|(key, _)| key.0 == Prefix::V4(history_prefix(n)));
            let mut sources: Vec<_> = rows.map(|(_, row)| row.0).collect();
            sources.sort();
            sources
        };
        let receivers = self.receivers.iter();
        receivers
            .flat_map(|(_, held)| (0..PREFIXES).map(move |n| of(held, n)))
            .collect()
    }

    /// The same from a sort of all received paths and no other RIB code.
    fn sorted(&self, ranking: ValidationRanking) -> Vec<Vec<PeerId>> {
        let of = |n: usize, prefix| {
            let ribs = self.manager.ribs.values();
            let mut paths: Vec<_> = ribs
                .flat_map(crate::adj_rib_in::AdjRibIn::iter)
                .filter(|route| route.prefix == Prefix::V4(history_prefix(prefix)))
                .collect();
            let cost = |route: &Route| Some(if route.next_hop == orr_nh_y() { 1 } else { 2 });
            paths.sort_by(|a, b| {
                if n % 4 == 3 {
                    crate::best_path::best_path_cmp_orr(a, b, cost(a), cost(b), ranking)
                } else {
                    crate::best_path::best_path_cmp(a, b, ranking)
                }
            });
            let permitted = |route: &&Route| {
                n < 4
                    || (route.validation_state != RpkiValidation::Invalid
                        && route.aspa_state != AspaValidation::Invalid)
            };
            let mut sources: Vec<_> = match n % 4 {
                // Per-client best and Add-Path pass over a denied path.
                1 => paths
                    .into_iter()
                    .filter(permitted)
                    .take(1)
                    .map(|r| r.peer)
                    .collect(),
                2 => paths
                    .into_iter()
                    .filter(permitted)
                    .take(2)
                    .map(|r| r.peer)
                    .collect(),
                _ => paths
                    .into_iter()
                    .take(1)
                    .filter(permitted)
                    .map(|r| r.peer)
                    .collect(),
            };
            sources.sort();
            sources
        };
        (0..RECEIVERS)
            .flat_map(|n| (0..PREFIXES).map(move |prefix| of(n, prefix)))
            .collect()
    }

    /// Every reader's answer. Outbound path identifiers keep their history.
    fn state(&mut self) -> Vec<String> {
        let mut state = Vec::new();
        for (n, (_, held)) in self.receivers.iter().enumerate() {
            let mut rows: Vec<_> = held
                .iter()
                .map(|(key, row)| format!("{} {row:?}", key.0))
                .collect();
            rows.sort();
            state.push(format!("receiver {n}: {rows:?}"));
        }
        let (reply, mut install) = oneshot::channel();
        self.manager
            .handle_update(RibUpdate::QueryFibInstallCandidates {
                max_paths: 8,
                relax: true,
                weighted: false,
                deadline: full_snapshot_query_deadline(),
                reply,
            });
        let mut install: Vec<_> = install
            .try_recv()
            .unwrap()
            .iter()
            .map(|row| {
                format!(
                    "{} {:?} {:?}",
                    row.best.prefix, row.best.peer, row.next_hops
                )
            })
            .collect();
        install.sort();
        state.push(format!("install: {install:?}"));
        for n in 0..PREFIXES {
            let prefix = Prefix::V4(history_prefix(n));
            let best = self.manager.loc_rib.get(&prefix).map(|r| {
                (
                    r.peer,
                    r.path_id,
                    r.status,
                    r.validation_state,
                    r.aspa_state,
                    r.attributes.clone(),
                )
            });
            let (reply, mut lookup) = oneshot::channel();
            self.manager.handle_update(RibUpdate::ExplainBestPath {
                prefix,
                peer: None,
                reply,
            });
            let explain = lookup.try_recv().unwrap().map(|explain| {
                let losers = explain.candidates.iter();
                let mut losers: Vec<_> = losers
                    .map(|c| {
                        let r = &c.route;
                        let states = (r.validation_state, r.aspa_state);
                        format!(
                            "{:?} {} {states:?} {:?}",
                            r.peer, r.path_id, c.vs_best_reason
                        )
                    })
                    .collect();
                losers.sort();
                (
                    explain.best.map(|r| (r.peer, r.path_id)),
                    explain.best_reason,
                    losers,
                )
            });
            state.push(format!("{prefix}: {best:?} {explain:?}"));
        }
        state
    }
}

/// Both exits remain visible (for example, through Add-Path). Each border
/// router advertises its own exit with next-hop self. The other router's
/// cache authorizes that exit alone. Compare the two forwarding decisions.
#[test]
fn two_routers_with_different_caches_loop_only_when_ranking_by_validation() {
    let r1 = Ipv4Addr::new(10, 0, 0, 1);
    let r2 = Ipv4Addr::new(10, 0, 0, 2);
    let a = Ipv4Addr::new(192, 0, 2, 1);
    let b = Ipv4Addr::new(192, 0, 2, 2);
    let next_hop = |ranking, exit, local_origin, other, remote_origin| {
        let prefix = orr_prefix();
        let table = VrpTable::new(vec![VrpEntry {
            prefix: prefix.addr.into(),
            prefix_len: prefix.len,
            max_len: prefix.len,
            origin_asn: remote_origin,
        }]);
        let mut direct = make_multipath_route(prefix, exit, vec![local_origin], 100);
        let mut remote = make_multipath_route(prefix, other, vec![remote_origin], 100);
        remote.origin_type = crate::route::RouteOrigin::Ibgp;
        for path in [&mut direct, &mut remote] {
            path.validation_state = validate_route_rpki(path, &table, Some(65000));
        }
        let mut rib = LocRib::new();
        rib.set_validation_ranking(ranking);
        let key = Prefix::V4(prefix);
        rib.recompute(key, [&direct, &remote].into_iter());
        rib.get(&key).unwrap().next_hop
    };
    let hops = |ranking| {
        [
            next_hop(ranking, b, 65200, r2, 65100),
            next_hop(ranking, a, 65100, r1, 65200),
        ]
    };
    // Equal LOCAL_PREF and path length leave each direct eBGP exit ahead.
    assert_eq!(hops(ValidationRanking::Off), [IpAddr::V4(b), IpAddr::V4(a)]);
    // Each router sends the packet back to the other.
    assert_eq!(
        hops(ValidationRanking::On),
        [IpAddr::V4(r2), IpAddr::V4(r1)]
    );
}

#[test]
fn next_hop_runner_up_changes_during_paged_repair() {
    let first = setting("RANKING_WALK_FIRST", 700_000);
    for seed in first..first + setting("RANKING_WALK_SEEDS", 16) {
        for ranking in [ValidationRanking::Off, ValidationRanking::On] {
            let mut rng = Rng::new(seed.wrapping_mul(0x2545_f491_4f6c_dd1d) | 1);
            let rows = crate::loc_rib::TEST_PAGE_ROWS.replace(1 + rng.next(4));
            let ungrouped = rng.next(2) == 0;
            let mut routes = BTreeMap::new();
            let mut tables = Tables::default();
            let mut lived = Fleet::new(ranking, ungrouped, &tables);
            let mut down = Vec::new();
            lived.turns = Some(Rng::new(seed | 1));
            for _ in 0..20 + rng.next(20) {
                match rng.next(14) {
                    0..=3 => {
                        down = [orr_nh_x(), orr_nh_y()]
                            .into_iter()
                            .filter(|_| rng.next(2) == 0)
                            .collect();
                        while lived.manager.advance_validation_walk() {}
                        lived.manager.handle_update(RibUpdate::NextHopSnapshot {
                            down: Arc::new(down.iter().copied().collect()),
                        });
                        lived.settle();
                    }
                    4..=9 => {
                        let key = (rng.next(SOURCES), rng.next(PREFIXES), rng.next(2));
                        let path = (rng.next(3), 100 + 100 * rng.next(2), rng.next(2) == 0);
                        routes.insert(key, path);
                        lived.announce(&[(key, path)]);
                    }
                    10 => {
                        let nth = rng.next(routes.len().max(1));
                        if let Some(&key) = routes.keys().nth(nth) {
                            routes.remove(&key);
                            lived.withdraw(key);
                        }
                    }
                    11..=12 => {
                        let new = tables.next(&mut rng);
                        lived.revalidate(&tables, &new, rng.next(3) == 0);
                        tables = new;
                    }
                    _ => lived.reconnect(rng.next(RECEIVERS), rng.next(2) == 0),
                }
            }
            lived.turns = None;
            lived.settle();
            let mut fresh = Fleet::new(ranking, ungrouped, &tables);
            fresh.manager.set_down_next_hops(down);
            let last: Vec<_> = routes.into_iter().collect();
            fresh.announce(&last);
            assert_eq!(lived.state(), fresh.state(), "{ranking:?} seed {seed}");
            assert_eq!(
                lived.sources(),
                lived.sorted(ranking),
                "sorted {ranking:?} seed {seed}"
            );
            crate::loc_rib::TEST_PAGE_ROWS.set(rows);
        }
    }
}
