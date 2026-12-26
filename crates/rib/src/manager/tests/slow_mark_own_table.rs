//! A slow mark that is set or cleared on a client which has its own table
//! with or without the mark. Nothing that the client gets depends on it, so
//! it must send nothing, forget nothing and evaluate nothing.

use super::flowspec::make_destless_flowspec_route;
use super::orr_and_held_first_table::{
    ORR_FEED, PageSizeGuard, Rng, SRC_X, SRC_Y, V4, V6, ibgp_route, install_limits, next_hop_of,
    orr_vantage_b, received, register_rr_source, rr_client_peer_up, v4_prefix, v6_prefix,
};
use super::own_policy_first_table::{cond_set, is_idle, own_up, peer_ctx, pfx, run_jobs};
use super::work_scaling::checkpoints_in;
use super::*;
use crate::ConditionalAdvertisementSet;
use crate::manager::slice_timing::group_work;
use crate::manager::update_groups::GroupMembership;
use crate::orr::fixtures::square_topology;
use rustbgpd_policy::PolicyChain;

const CLIENT: Ipv4Addr = Ipv4Addr::new(10, 220, 0, 1);
/// A second client, so that a client without an own policy finds a group.
const NEIGHBOR: Ipv4Addr = Ipv4Addr::new(10, 220, 0, 2);
const OTHER_FAMILIES: [(Afi, Safi); 4] = [
    (Afi::L2Vpn, Safi::Evpn),
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::Ipv4, Safi::FlowSpec),
    (Afi::Ipv4, Safi::LabeledUnicast),
];

/// Why the client has its own table.
#[derive(Clone, Copy, Debug, PartialEq)]
enum Own {
    Policy,
    PerClientBest,
    AddPath,
    Orr,
    Orf,
    Condition,
    /// Only while its policy reads the client.
    AtTimes,
}

const ALWAYS: [Own; 6] = [
    Own::Policy,
    Own::PerClientBest,
    Own::AddPath,
    Own::Orr,
    Own::Orf,
    Own::Condition,
];

struct Side {
    m: RibManager,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    metrics: BgpMetrics,
    own: Own,
    families: Vec<(Afi, Safi)>,
    session: u64,
    paused: bool,
    /// What the client holds, by family and key.
    held: BTreeMap<String, String>,
    markers: BTreeMap<String, usize>,
}

fn client() -> PeerId {
    peer_v4(CLIENT)
}

/// Runs `work` and returns its checkpoints and policy evaluations.
fn work_of(work: impl FnOnce()) -> usize {
    let evaluated = || group_work().get("export_policy_context").copied();
    let before = evaluated().unwrap_or(0);
    let checkpoints = checkpoints_in(work)["checkpoints"];
    checkpoints + evaluated().unwrap_or(0) - before
}

impl Side {
    fn new(own: Own, families: &[(Afi, Safi)], paged: bool) -> Self {
        let (_tx, rx) = mpsc::channel(64);
        let metrics = BgpMetrics::new();
        let cluster = Some(Ipv4Addr::new(10, 255, 0, 1));
        let mut m = RibManager::new(rx, dummy_query_rx(), None, cluster, metrics.clone());
        if own == Own::Condition {
            m = m.with_conditional_advertisements(cond_set(client()));
        }
        m.initial_dump_defer_min_routes = usize::MAX;
        m.initial_member_replays.min_routes = Some(if paged { 1 } else { usize::MAX });
        m.flush_poll_budget = Duration::ZERO;
        for source in [ORR_FEED, SRC_X, SRC_Y] {
            register_rr_source(&mut m, source, 1);
        }
        m.handle_update(RibUpdate::BgpLsRoutesReceived {
            session_id: 1,
            peer: peer_v4(ORR_FEED),
            announced: square_topology(ORR_FEED),
            withdrawn: Vec::new(),
        });
        let (tx, rx) = mpsc::channel(4096);
        std::mem::forget(rx);
        m.handle_update(own_up(NEIGHBOR, 1, tx, families.to_vec(), false, None));
        Self {
            m,
            rx: mpsc::channel(1).1,
            metrics,
            own,
            families: families.to_vec(),
            session: 0,
            paused: false,
            held: BTreeMap::new(),
            markers: BTreeMap::new(),
        }
    }

    fn connect(&mut self, capacity: usize, policy: Option<PolicyChain>) {
        if self.session > 0 {
            self.m.handle_update(RibUpdate::PeerDown {
                peer: client(),
                session_id: self.session,
            });
        }
        self.session += 1;
        let (tx, rx) = mpsc::channel(capacity);
        self.rx = rx;
        self.held.clear();
        self.markers.clear();
        let (session, families) = (self.session, self.families.clone());
        let mut up = if self.own == Own::Orr {
            let vantage = Some(orr_vantage_b());
            rr_client_peer_up(CLIENT, session, tx, families, vantage, Vec::new(), policy)
        } else {
            let best = self.own == Own::PerClientBest;
            own_up(CLIENT, session, tx, families, best, policy)
        };
        if let RibUpdate::PeerUp {
            add_path_send_families,
            negotiated_orf_recv,
            ..
        } = &mut up
        {
            match self.own {
                Own::AddPath => *add_path_send_families = vec![(V4, 2), (V6, 2)],
                Own::Orf => *negotiated_orf_recv = vec![V4],
                _ => {}
            }
        }
        self.m.handle_update(up);
        if self.m.pending_initial_registrations.contains(&client()) {
            self.m.complete_outbound_registration(client());
        }
        if self.own == Own::Orf {
            self.refresh(V4);
        }
    }

    fn refresh(&mut self, (afi, safi): (Afi, Safi)) {
        self.m.handle_update(RibUpdate::RouteRefreshRequest {
            peer: client(),
            session_id: self.session,
            afi,
            safi,
            queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
        });
    }

    /// Marks the client. If it has its own table before and after, the mark
    /// changes nothing that the client gets or that the RIB owes it.
    fn mark(&mut self, slow: bool) {
        let look = |side: &Self| (side.m.grouped_member_of(client()), side.state());
        let before = look(self);
        self.m.handle_update(RibUpdate::PeerSlowState {
            peer: client(),
            session_id: self.session,
            slow,
        });
        let after = look(self);
        if before.0.is_none() && after.0.is_none() {
            assert_eq!(before, after, "{:?} slow {slow}", self.own);
        } else {
            assert_eq!(self.own, Own::AtTimes);
        }
    }

    fn policy(&mut self, export_policy: Option<PolicyChain>) {
        let (reply, _done) = oneshot::channel();
        self.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer: client(),
            export_policy,
            reply,
        });
    }

    fn read(&mut self) {
        while !self.paused
            && let Ok(update) = self.rx.try_recv()
        {
            let mut gone = Vec::new();
            let mut rows = Vec::new();
            let unicast = update.withdraw.iter().chain(update.shared_withdraw.iter());
            gone.extend(unicast.map(|key| format!("unicast {key:?}")));
            gone.extend(update.evpn_withdraw.iter().map(|k| format!("evpn {k:?}")));
            gone.extend(update.vpn_withdraw.iter().map(|k| format!("vpn {k:?}")));
            let flowspec = update.flowspec_withdraw.iter();
            gone.extend(flowspec.map(|k| format!("flowspec {k:?}")));
            let labeled = update.labeled_withdraw.iter();
            gone.extend(labeled.map(|k| format!("labeled {k:?}")));
            macro_rules! rows {
                ($name:literal, $list:expr, $key:expr) => {
                    for route in $list {
                        let (hop, attributes) = (&route.next_hop, &route.attributes);
                        rows.push((
                            format!("{} {:?}", $name, $key(route)),
                            format!("{} {hop:?} {attributes:?}", route.peer),
                        ));
                    }
                };
            }
            let excluded = update.announce_source_exclusion;
            let announce = || update.announce.iter().filter(|r| Some(r.peer) != excluded);
            rows!("unicast", announce(), |r: &Route| (r.prefix, r.path_id));
            rows!("evpn", update.evpn_announce.iter(), |r: &EvpnRibRoute| r
                .key());
            rows!("vpn", update.vpn_announce.iter(), |r: &VpnRibRoute| r.key());
            for route in &update.flowspec_announce {
                rows.push((
                    format!("flowspec {:?}", route.selection_key()),
                    format!("{} {:?}", route.peer, route.attributes),
                ));
            }
            rows!(
                "labeled",
                update.labeled_announce.iter(),
                |r: &crate::route::LabeledRibRoute| r.key()
            );
            for key in gone {
                self.held.remove(&key);
            }
            self.held.extend(rows);
            if update.refresh_markers.is_empty() {
                for family in &update.end_of_rib {
                    *self.markers.entry(format!("{family:?}")).or_default() += 1;
                }
            }
        }
    }

    fn step(&mut self) {
        self.read();
        self.m.settle_orr_rebuild();
        run_jobs(&mut self.m, client());
        self.read();
    }

    fn settle(&mut self) {
        self.paused = false;
        for _ in 0..10_000 {
            self.step();
            drain_route_chunks(&mut self.m);
            if is_idle(&self.m, client()) {
                self.read();
                return;
            }
        }
        panic!("{:?} does not settle", self.own);
    }

    /// What the RIB still has to do for the client, what it reports as
    /// advertised, and how many messages wait in the queue.
    fn state(&self) -> String {
        let owing = self.m.owing(client()).map(|owing| {
            let mut keys = owing.rendered();
            keys.sort();
            keys
        });
        let table = self.m.adj_ribs_out.get(&client()).map(|table| {
            let mut rows: Vec<_> = table
                .iter()
                .map(|route| format!("{} {} {}", route.prefix, route.path_id, route.peer))
                .collect();
            rows.sort();
            (rows, table.evpn_len(), table.vpn_len())
        });
        let marked = [
            self.m.dirty_peers.contains(&client()),
            self.m.force_outbound_peers.contains(&client()),
            self.m.loc_rib.first_table_open(client()),
            self.m.eor_retry_pending(client()),
            self.m.resync_tick_pending(),
            self.m.outbound_operation_live(client()),
        ];
        format!(
            "queued {} owing {owing:?} marked {marked:?} denied {:?} fallbacks {:?} table {table:?}",
            self.rx.len(),
            self.denied(),
            paced_fallbacks(&self.metrics),
        )
    }

    /// The routes that the client holds. Path identifiers may be given out in
    /// another order.
    fn routes(&self) -> BTreeSet<String> {
        self.held
            .iter()
            .map(|(key, row)| {
                let name = match key.rsplit_once("), ") {
                    Some((prefix, _)) if key.starts_with("unicast") => prefix,
                    _ => key,
                };
                format!("{name} {row}")
            })
            .collect()
    }

    fn denied(&self) -> BTreeSet<(Prefix, PeerId, u32)> {
        let denied = self.m.policy_filtered_routes.get(&client());
        let buckets = denied.into_iter().flat_map(|denied| denied.values());
        buckets
            .flat_map(crate::manager::PolicyFilteredBucket::iter)
            .map(|key| (key.prefix, key.source_peer, key.path_id))
            .collect()
    }

    /// Route `index` of family `kind` comes from `source` or goes.
    fn change(&mut self, kind: usize, source: Ipv4Addr, index: usize, pref: Option<u32>) {
        let octet = u8::try_from(index).unwrap();
        let (peer, session_id) = (peer_v4(source), 1);
        let set = |attributes: &mut Arc<AttrSet>| {
            *attributes = AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::LocalPref(pref.unwrap_or(100)),
            ]);
        };
        let mut update = received(source, 1, Vec::new(), Vec::new());
        let RibUpdate::RoutesReceived {
            announced,
            withdrawn,
            flowspec_announced,
            flowspec_withdrawn,
            evpn_announced,
            evpn_withdrawn,
            ..
        } = &mut update
        else {
            unreachable!()
        };
        match kind {
            0 | 1 => {
                let prefix = [v4_prefix, v6_prefix][kind](index);
                let hop = next_hop_of(source);
                match pref {
                    Some(pref) => {
                        announced.push(ibgp_route(prefix, source, hop, pref, Vec::new()));
                    }
                    None => withdrawn.push((prefix, 0)),
                }
            }
            2 => {
                let mut route = make_evpn_imet(SRC_X, u32::from(octet));
                (route.peer, route.peer_router_id) = (peer, source);
                route.next_hop = IpAddr::V4(source);
                set(&mut route.attributes);
                match pref {
                    Some(_) => evpn_announced.push(route),
                    None => evpn_withdrawn.push(route.key()),
                }
            }
            3 => {
                let route = make_vpn_rib_route(source, octet, 100, pref.unwrap_or(100));
                let (announced, withdrawn) = match pref {
                    Some(_) => (vec![route], Vec::new()),
                    None => (Vec::new(), vec![route.key()]),
                };
                update = RibUpdate::VpnRoutesReceived {
                    peer,
                    session_id,
                    announced,
                    withdrawn,
                };
            }
            4 => {
                let mut route = make_destless_flowspec_route(Afi::Ipv4, source, octet);
                set(&mut route.attributes);
                match pref {
                    Some(_) => flowspec_announced.push(route),
                    None => flowspec_withdrawn.push(route.selection_key()),
                }
            }
            _ => {
                let route = make_labeled_rib_route(source, octet, 100, pref.unwrap_or(100));
                let (announced, withdrawn) = match pref {
                    Some(_) => (vec![route], Vec::new()),
                    None => (Vec::new(), vec![route.key()]),
                };
                update = RibUpdate::LabeledRoutesReceived {
                    peer,
                    session_id,
                    announced,
                    withdrawn,
                };
            }
        }
        self.m.handle_update(update);
        drain_route_chunks(&mut self.m);
    }
}

fn own_policy(denied: u8) -> PolicyChain {
    peer_ctx(pfx(denied), Some(IpAddr::V4(CLIENT)), None, None)
}

/// A mark costs the same at any table size, and leaves nothing to do. Before,
/// it evaluated the whole table and counted a fallback for it.
#[test]
fn a_mark_on_a_client_with_its_own_table_evaluates_nothing() {
    let _guard = PageSizeGuard::set(8, 1024);
    let families: Vec<_> = [V4, V6].into_iter().chain(OTHER_FAMILIES).collect();
    for own in ALWAYS {
        let work = [16, 128].map(|routes| {
            let mut side = Side::new(own, &families, true);
            for index in 0..routes {
                for kind in 0..6 {
                    side.change(kind, SRC_X, index, Some(100));
                }
            }
            let policy = matches!(own, Own::Policy | Own::PerClientBest).then(|| own_policy(3));
            side.connect(4096, policy);
            side.settle();
            let held = side.held.len();
            assert!(held >= 6 * routes - 4, "{own:?}: {held}");
            let spent = [true, false, true, true].map(|slow| {
                let spent = work_of(|| side.mark(slow));
                let reason = side.m.update_groups.membership(client());
                assert_eq!(reason == Some(&GroupMembership::SlowPeer), slow, "{own:?}");
                spent
            });
            assert!(is_idle(&side.m, client()), "{own:?}");
            spent
        });
        assert_eq!(work[0], work[1], "{own:?}: 16 and 128 routes per family");
    }
}

#[derive(Clone)]
enum Event {
    Change(usize, Ipv4Addr, usize, Option<u32>),
    Policy(Option<PolicyChain>),
    Refresh((Afi, Safi)),
    Resend,
    Limits(u32),
    Conditions(ConditionalAdvertisementSet),
    SourceDown,
    Reconnect,
    None,
}

/// Drives the same history on two managers and marks the client on only one.
/// Both clients must end with the same routes, denials and End-of-RIB. The
/// messages on the way differ, because owed routes go out in hash order.
#[expect(
    clippy::too_many_lines,
    reason = "one random history with every event, and its checks"
)]
fn run_seed(seed: u64) {
    let mut rng = Rng::new(seed.wrapping_mul(0x2545_f491_4f6c_dd1d));
    let own = ALWAYS
        .get(usize::try_from(seed % 8).unwrap())
        .copied()
        .unwrap_or(Own::AtTimes);
    let mut families = vec![V4, V6];
    if own == Own::PerClientBest || rng.next(2) == 0 {
        families.extend(OTHER_FAMILIES);
    }
    let kinds = families.len();
    let (capacity, paged) = ([1, 2, 3, 64][rng.next(4)], rng.next(2) == 0);
    let policies = [
        Some(own_policy(2)),
        Some(own_policy(3)),
        Some(deny_prefixes_chain(&[v4_prefix(4)])),
        None,
    ];
    let choices = if own == Own::Policy { 2 } else { 4 };
    let mut policy = policies[rng.next(choices)].clone();
    let mut sides = [(); 2].map(|()| Side::new(own, &families, paged));
    for side in &mut sides {
        for index in 0..12 {
            for kind in 0..kinds {
                let source = [SRC_X, SRC_Y][(index + kind) % 2];
                side.change(kind, source, index, Some(100));
            }
        }
        side.connect(capacity, policy.clone());
    }
    let (mut slow, mut down) = (false, false);
    for step in 0..30 {
        if rng.next(4) == 0 {
            let paused = !sides[0].paused;
            for side in &mut sides {
                side.paused = paused;
            }
        }
        for _ in 0..[0, 0, 1, 1, 2, 3][rng.next(6)] {
            slow = !slow;
            sides[0].mark(slow);
        }
        let event = match rng.next(16) {
            0..=5 => {
                let source = [SRC_X, SRC_Y][rng.next(if down { 1 } else { 2 })];
                let pref = [None, Some(90), Some(100), Some(110)][rng.next(4)];
                Event::Change(rng.next(kinds), source, rng.next(16), pref)
            }
            6 | 7 => {
                policy.clone_from(&policies[rng.next(choices)]);
                Event::Policy(policy.clone())
            }
            8 => Event::Refresh(families[rng.next(kinds)]),
            9 => Event::Resend,
            10 => Event::Limits([4, 9, 40][rng.next(3)]),
            11 if own == Own::Condition || own == Own::AtTimes && rng.next(2) == 0 => {
                Event::Conditions(cond_set(client()))
            }
            11 if own == Own::AtTimes => Event::Conditions(ConditionalAdvertisementSet::default()),
            12 if !down => {
                down = true;
                Event::SourceDown
            }
            13 if step > 8 => {
                slow = false;
                Event::Reconnect
            }
            _ => Event::None,
        };
        for side in &mut sides {
            match event.clone() {
                Event::Change(kind, source, index, pref) => side.change(kind, source, index, pref),
                Event::Policy(policy) => side.policy(policy),
                Event::Refresh(family) => side.refresh(family),
                Event::Resend => {
                    let (reply, _done) = oneshot::channel();
                    side.m.handle_update(RibUpdate::RefreshPeerOutbound {
                        peer: client(),
                        reply,
                        done: None,
                    });
                }
                Event::Limits(limit) => install_limits(&mut side.m, step + 1, client(), limit, 40),
                Event::Conditions(set) => {
                    let (reply, _done) = oneshot::channel();
                    side.m
                        .handle_update(RibUpdate::InstallConditionalAdvertisements {
                            set,
                            prior_gates: BTreeMap::new(),
                            swapping_datasets: Vec::new(),
                            reply,
                        });
                }
                Event::SourceDown => side.m.handle_update(RibUpdate::PeerDown {
                    peer: peer_v4(SRC_Y),
                    session_id: 1,
                }),
                Event::Reconnect => side.connect(capacity, policy.clone()),
                Event::None => {}
            }
        }
        for _ in 0..rng.next(3) {
            sides.iter_mut().for_each(Side::step);
        }
    }
    if own == Own::AtTimes && slow {
        // A group keeps the denials of its members itself.
        sides[0].mark(false);
    }
    // A limit can have stopped other routes on a client that changed groups.
    for side in &mut sides {
        install_limits(&mut side.m, 99, client(), 500, 500);
        side.settle();
    }
    let label = format!("seed {seed} {own:?}");
    let [marked, plain] = &sides;
    let (left, right) = (marked.routes(), plain.routes());
    let only = [&left - &right, &right - &left];
    assert_eq!(only, [const { BTreeSet::new() }; 2], "{label}: routes");
    assert_eq!(marked.held.len(), plain.held.len(), "{label}: routes");
    assert_eq!(marked.markers, plain.markers, "{label}: End-of-RIB");
    assert_eq!(marked.denied(), plain.denied(), "{label}: denials");
}

#[test]
fn a_mark_at_any_time_changes_nothing_for_a_client_with_its_own_table() {
    let _guard = PageSizeGuard::set(3, 12);
    for seed in 0..512 {
        run_seed(seed);
    }
}
