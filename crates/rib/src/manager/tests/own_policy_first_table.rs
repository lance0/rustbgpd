//! Paged private first tables for peer-context export policies (best path
//! and per-client best), conditional advertisements, and slow-peer isolation.
//! Reuses fixtures from [`super::orr_and_held_first_table`].

use super::orr_and_held_first_table::{
    PageSizeGuard, Reader, Rng, V4, V6, eor, ibgp_route, install_limits, received,
    register_rr_source, register_rr_source_with_families, rr_client_peer_up, v4_prefix, v6_prefix,
};
use super::update_groups::deny_statement;
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::{ConditionalAdvertiseIf, ConditionalAdvertisement, ConditionalAdvertisementSet};
use rustbgpd_policy::{NeighborSetMatch, Policy, PolicyAction, PolicyChain, sets::PrefixSetEntry};
use rustbgpd_wire::BgpRole;

const SRC_A: Ipv4Addr = Ipv4Addr::new(10, 254, 1, 1);
const SRC_B: Ipv4Addr = Ipv4Addr::new(10, 254, 1, 2);
const V6_SRC: Ipv4Addr = Ipv4Addr::new(10, 254, 2, 1);

fn pfx(n: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(10, 16, 0, n), 32)
}

fn peer_ctx(
    denied: Ipv4Prefix,
    addr: Option<IpAddr>,
    asn: Option<u32>,
    grp: Option<&str>,
) -> PolicyChain {
    let mut stmt = deny_statement(denied);
    let mut ns = NeighborSetMatch::default();
    if let Some(a) = addr {
        ns.addresses.push(a);
    }
    if let Some(a) = asn {
        ns.remote_asns.push(a);
    }
    if let Some(g) = grp {
        ns.peer_groups.push(g.into());
    }
    stmt.match_neighbor_set = Some(ns.into());
    let chain = PolicyChain::new(vec![Policy {
        entries: vec![stmt],
        default_action: PolicyAction::Permit,
    }]);
    assert!(chain.requires_peer_context());
    chain
}

fn cond_set(peer: PeerId) -> ConditionalAdvertisementSet {
    let name: Arc<str> = Arc::from("cond-v4");
    let adv = PolicyChain::new(vec![Policy {
        entries: vec![rustbgpd_policy::PolicyStatement {
            action: PolicyAction::Permit,
            ..deny_statement(pfx(1))
        }],
        default_action: PolicyAction::Deny,
    }]);
    let entry = PrefixSetEntry {
        prefix: Prefix::V4(pfx(0)),
        ge: None,
        le: None,
    };
    let def = ConditionalAdvertisement {
        name: Arc::clone(&name),
        advertise_policy: adv,
        advertise_if: ConditionalAdvertiseIf::Present,
        condition_prefixes: vec![entry],
        condition_policy: None,
        settle_time: Duration::ZERO,
        retiring: false,
    };
    ConditionalAdvertisementSet {
        definitions: vec![def],
        attachments: BTreeMap::from([(peer.endpoint().unwrap(), vec![name])]),
    }
}

fn send(m: &mut RibManager, src: Ipv4Addr, ann: Vec<Route>, wd: Vec<(Prefix, u32)>) {
    m.handle_update(received(src, 1, ann, wd));
    drain_route_chunks(m);
}

fn seed_v4(m: &mut RibManager, src: Ipv4Addr, count: usize, lp: u32) {
    for start in (0..count).step_by(4096) {
        let batch = (start..(start + 4096).min(count))
            .map(|i| ibgp_route(v4_prefix(i), src, IpAddr::V4(src), lp, Vec::new()))
            .collect();
        send(m, src, batch, Vec::new());
    }
}

fn own_up(
    addr: Ipv4Addr,
    sid: u64,
    tx: mpsc::Sender<OutboundRouteUpdate>,
    fams: Vec<(Afi, Safi)>,
    pcb: bool,
    pol: Option<PolicyChain>,
) -> RibUpdate {
    let mut up = rr_client_peer_up(addr, sid, tx, fams, None, Vec::new(), pol);
    if let RibUpdate::PeerUp {
        is_ebgp,
        route_reflector_client,
        per_client_best,
        peer_asn,
        ..
    } = &mut up
    {
        (
            *is_ebgp,
            *route_reflector_client,
            *per_client_best,
            *peer_asn,
        ) = (true, false, pcb, 65_200);
    }
    up
}

/// Work-count regression: peak rows sent per step stays bounded by one page
/// and flat at 32,000 and 128,000 routes for best-path and per-client-best
/// peer-context clients (red before widening `first_table_page_families`).
#[test]
fn own_policy_first_table_work_per_step_is_flat_at_32k_and_128k() {
    let ip = Ipv4Addr::new(10, 201, 0, 1);
    let client = peer_v4(ip);
    let pol = peer_ctx(
        Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24),
        Some(IpAddr::V4(ip)),
        None,
        None,
    );
    for pcb in [false, true] {
        let mut peaks = [0usize; 2];
        for (slot, routes) in [32_000usize, 128_000usize].into_iter().enumerate() {
            let (_tx, rx) = mpsc::channel(64);
            let metrics = BgpMetrics::new();
            let mut m = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
            m.flush_poll_budget = Duration::ZERO;
            register_rr_source(&mut m, SRC_A, 1);
            seed_v4(&mut m, SRC_A, routes, 100);
            let (ctx, mut crx) = mpsc::channel(4096);
            m.handle_update(own_up(ip, 1, ctx, vec![V4], pcb, Some(pol.clone())));
            assert!(
                m.loc_rib.first_table_open(client),
                "pcb={pcb} routes={routes}"
            );
            let (mut total, mut eors, mut peak) = (0, 0, 0);
            while eors == 0 {
                let _ = m.resync_dirty_peers(true);
                let mut step_rows = 0;
                while let Ok(u) = crx.try_recv() {
                    step_rows += u.announce.len();
                    eors += u.end_of_rib.len();
                }
                total += step_rows;
                peak = peak.max(step_rows);
            }
            assert_eq!(
                (total, eors, m.grouped_member_of(client)),
                (routes, 1, None)
            );
            assert!(peak <= REGISTRATION_PAGE_SIZE, "peak={peak}");
            assert_paced_fallbacks(&metrics, &[]);
            peaks[slot] = peak;
        }
        assert!(peaks[0].abs_diff(peaks[1]) <= 64, "pcb={pcb}: {peaks:?}");
    }
}

/// Pending and registered eligibility agree across all private-client shapes,
/// and ineligible one-turn private shapes count `initial_replay/ineligible_shape`.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "checks pending/registered parity across nine shapes"
)]
fn private_client_shapes_pending_and_registered_parity() {
    #[derive(Clone, Copy, Debug)]
    enum Shape {
        Addr,
        AsnPcb,
        GroupRole,
        Cond,
        Slow,
        Groupable,
        Orf,
        Limit,
        NonUnicastPcb,
    }
    let _guard = PageSizeGuard::set(1, 16);
    let ip = Ipv4Addr::new(10, 202, 0, 1);
    let peer = peer_v4(ip);
    let cases = [
        (Shape::Addr, true, false),
        (Shape::AsnPcb, true, false),
        (Shape::GroupRole, true, false),
        (Shape::Cond, true, false),
        (Shape::Slow, true, false),
        (Shape::Groupable, false, false),
        (Shape::Orf, false, false),
        (Shape::Limit, false, true),
        (Shape::NonUnicastPcb, false, true),
    ];
    for (shape, paged, fallback) in cases {
        let (tx, rx) = mpsc::channel(32);
        let metrics = BgpMetrics::new();
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
        if matches!(shape, Shape::Cond) {
            m = m.with_conditional_advertisements(cond_set(peer));
        }
        m.initial_dump_defer_min_routes = 1;
        m.initial_member_replays.min_routes = Some(1);
        register_rr_source(&mut m, SRC_A, 1);
        seed_v4(&mut m, SRC_A, 4, 100);
        if matches!(shape, Shape::Limit) {
            install_limits(&mut m, 1, peer, 100, 100);
        }
        if matches!(shape, Shape::GroupRole) {
            m.handle_update(RibUpdate::SetPeerExportContext {
                peer,
                session_id: 1,
                local_role: Some(BgpRole::Customer),
            });
        }
        let pol = match shape {
            Shape::Addr | Shape::Limit => Some(peer_ctx(pfx(0), Some(IpAddr::V4(ip)), None, None)),
            Shape::AsnPcb => Some(peer_ctx(pfx(0), None, Some(65_200), None)),
            Shape::GroupRole => Some(peer_ctx(pfx(0), None, None, Some("edge"))),
            Shape::Groupable => Some(deny_prefixes_chain(&[v4_prefix(0)])),
            _ => None,
        };
        let fams = if matches!(shape, Shape::NonUnicastPcb) {
            vec![V4, (Afi::Ipv4, Safi::MplsVpn)]
        } else {
            vec![V4]
        };
        let (ctx, _crx) = mpsc::channel(64);
        let pcb = matches!(shape, Shape::AsnPcb | Shape::NonUnicastPcb);
        let mut up = own_up(ip, 1, ctx, fams, pcb, pol);
        if matches!(shape, Shape::Orf)
            && let RibUpdate::PeerUp {
                negotiated_orf_recv,
                ..
            } = &mut up
        {
            *negotiated_orf_recv = vec![V4];
        }
        tx.try_send(received(SRC_A, 1, Vec::new(), Vec::new()))
            .unwrap();
        m.handle_update(up);
        if matches!(shape, Shape::Slow) {
            m.handle_update(RibUpdate::PeerSlowState {
                peer,
                session_id: 1,
                slow: true,
            });
        }
        let pending = m.live_sessions[&peer].last().unwrap();
        assert!(pending.registration_wait_since.is_some(), "{shape:?}");
        assert_eq!(
            m.first_table_page_families(peer, Some(pending)).is_some(),
            paged,
            "{shape:?}: pending"
        );
        if !matches!(shape, Shape::Groupable) {
            assert_eq!(m.joins_in_pages(peer), paged, "{shape:?}: walk");
        }
        m.complete_outbound_registration(peer);
        assert_eq!(m.loc_rib.first_table_open(peer), paged, "{shape:?}: open");
        assert_eq!(
            m.first_table_page_families(peer, None).is_some(),
            paged,
            "{shape:?}: registered"
        );
        if fallback {
            assert_paced_fallbacks(&metrics, &[("initial_replay", "ineligible_shape", 1.0)]);
        } else if paged {
            assert_paced_fallbacks(&metrics, &[]);
        }
    }
}

struct Arm {
    m: RibManager,
    rx: Option<mpsc::Receiver<OutboundRouteUpdate>>,
    wire: Reader,
    sid: u64,
    paused: bool,
}

impl Arm {
    fn new(mode: usize, paged: bool, client: PeerId) -> Self {
        let (_tx, rx) = mpsc::channel(64);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        if mode == 2 {
            let waiters = vec![
                SelectionDeferralWaiterConfig {
                    peer: peer_v4(SRC_A).into(),
                    families: vec![V4],
                },
                SelectionDeferralWaiterConfig {
                    peer: peer_v4(V6_SRC).into(),
                    families: vec![V6],
                },
            ];
            m = m.with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(5),
                waiters,
            });
        } else if mode == 3 {
            m = m.with_conditional_advertisements(cond_set(client));
        }
        let min = if paged { 1 } else { usize::MAX };
        m.initial_dump_defer_min_routes = min;
        m.initial_member_replays.min_routes = Some(min);
        m.flush_poll_budget = Duration::ZERO;
        register_rr_source_with_families(&mut m, SRC_A, 1, vec![V4]);
        register_rr_source(&mut m, SRC_B, 1);
        if mode == 2 {
            register_rr_source_with_families(&mut m, V6_SRC, 1, vec![V4, V6]);
        }
        seed_v4(&mut m, SRC_A, 18, 100);
        seed_v4(&mut m, SRC_B, 10, 90);
        if mode == 2 {
            let v6 = (0..6)
                .map(|i| ibgp_route(v6_prefix(i), V6_SRC, IpAddr::V4(V6_SRC), 100, Vec::new()))
                .collect();
            send(&mut m, V6_SRC, v6, Vec::new());
            m.handle_update(eor(SRC_A, 1, V4));
            drain_unicast_release(&mut m);
        }
        Self {
            m,
            rx: None,
            wire: Reader::default(),
            sid: 0,
            paused: false,
        }
    }

    fn connect(
        &mut self,
        ip: Ipv4Addr,
        c: usize,
        fams: &[(Afi, Safi)],
        pcb: bool,
        pol: Option<PolicyChain>,
    ) {
        self.sid += 1;
        let (tx, rx) = mpsc::channel(c);
        (self.rx, self.wire) = (Some(rx), Reader::default());
        self.m
            .handle_update(own_up(ip, self.sid, tx, fams.to_vec(), pcb, pol));
        let client = peer_v4(ip);
        if self.m.pending_initial_registrations.contains(&client) {
            self.m.complete_outbound_registration(client);
        }
    }

    fn drain(&mut self) {
        if !self.paused
            && let Some(rx) = &mut self.rx
        {
            while let Ok(u) = rx.try_recv() {
                self.wire.take(&u, &|_, _| {});
            }
        }
    }

    fn step(&mut self, peer: PeerId) {
        self.drain();
        if self.m.first_group_build.is_some() {
            self.m.advance_first_group_build();
        }
        if self.m.slow_handoff_runnable() {
            self.m.advance_slow_handoff();
        }
        if self.m.initial_member_replays.runnable() {
            let _ = self.m.service_initial_member_replay();
        }
        if self.m.source_departure.is_some() {
            self.m.advance_source_departure();
        }
        if self.m.unicast_release_runnable() {
            self.m.advance_unicast_release();
        }
        if self.m.resync_tick_pending() || self.m.eor_retry_pending(peer) {
            let _ = self.m.resync_dirty_peers(true);
        }
        self.drain();
    }

    fn settle(&mut self, peer: PeerId) {
        self.paused = false;
        for _ in 0..10_000 {
            self.step(peer);
            drain_route_chunks(&mut self.m);
            let idle = !self.m.loc_rib.first_table_open(peer)
                && !self.m.dirty_peers.contains(&peer)
                && !self.m.force_outbound_peers.contains(&peer)
                && self.m.owing(peer).is_none()
                && self.m.first_group_build.is_none()
                && self.m.slow_handoff.is_none()
                && self.m.waiting_slow.is_empty()
                && !self.m.is_initial_member_replay(peer)
                && self.m.source_departure.is_none()
                && !self.m.unicast_release_runnable()
                && !self.m.resync_tick_pending()
                && !self.m.eor_retry_pending(peer);
            if idle {
                break;
            }
        }
        self.drain();
    }

    fn apply_event(&mut self, ev: usize, client: PeerId, pol: Option<PolicyChain>, slow: bool) {
        let (reply, _) = oneshot::channel();
        match ev {
            2 => self.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                expected_registration: None,
                peer: client,
                export_policy: pol,
                reply,
            }),
            3 => self.m.handle_update(RibUpdate::RouteRefreshRequest {
                peer: client,
                session_id: self.sid,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            }),
            4 => self.m.handle_update(RibUpdate::RefreshPeerOutbound {
                peer: client,
                reply,
                done: None,
            }),
            5 => self.m.handle_update(RibUpdate::PeerSlowState {
                peer: client,
                session_id: self.sid,
                slow,
            }),
            6 => self.m.handle_update(eor(V6_SRC, 1, V6)),
            _ => {}
        }
    }

    fn denied(&self, peer: PeerId) -> BTreeSet<(Prefix, PeerId, u32)> {
        self.m
            .policy_filtered_routes
            .get(&peer)
            .into_iter()
            .flat_map(|m| {
                m.values()
                    .flat_map(|b| b.iter().map(|k| (k.prefix, k.source_peer, k.path_id)))
            })
            .collect()
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "differential oracle drives all interleaved event classes in one seed loop"
)]
fn run_seed(seed: u64) {
    let (mode, mut rng) = (usize::try_from(seed % 4).unwrap(), Rng::new(seed));
    let (cap, ip) = (
        [2usize, 3, 4, 64][rng.next(4)],
        Ipv4Addr::new(10, 211, 0, 1),
    );
    let (client, fams, pcb) = (
        peer_v4(ip),
        if mode == 2 { vec![V4, V6] } else { vec![V4] },
        mode == 1,
    );
    let policies = [
        Some(peer_ctx(pfx(2), Some(IpAddr::V4(ip)), None, None)),
        Some(peer_ctx(pfx(3), None, Some(65_200), None)),
        Some(deny_prefixes_chain(&[v4_prefix(4)])),
        None,
    ];
    let mut arms = vec![Arm::new(mode, true, client), Arm::new(mode, false, client)];
    let mut cur_pol = if mode == 3 { 3 } else { 0 };
    arms[0].connect(ip, cap, &fams, pcb, policies[cur_pol].clone());
    arms[1].connect(ip, 4096, &fams, pcb, policies[cur_pol].clone());
    assert!(
        arms[0].m.loc_rib.first_table_open(client) && !arms[1].m.loc_rib.first_table_open(client),
        "seed {seed}"
    );
    let (mut slow, mut v6_rel) = (false, mode != 2);
    for step in 0..(8 + rng.next(12)) {
        arms[0].paused = cap <= 4 && rng.next(3) == 0;
        let ev = rng.next(8);
        match ev {
            0 => {
                let src = if rng.next(2) == 0 { SRC_A } else { SRC_B };
                let r = ibgp_route(
                    v4_prefix(rng.next(20)),
                    src,
                    IpAddr::V4(src),
                    [80, 100, 120][rng.next(3)],
                    Vec::new(),
                );
                for a in &mut arms {
                    send(&mut a.m, src, vec![r.clone()], Vec::new());
                }
            }
            1 => {
                let (src, p) = (
                    if rng.next(2) == 0 { SRC_A } else { SRC_B },
                    v4_prefix(rng.next(20)),
                );
                for a in &mut arms {
                    send(&mut a.m, src, Vec::new(), vec![(p, 0)]);
                }
            }
            2..=5 => {
                if ev == 2 {
                    cur_pol = rng.next(policies.len());
                }
                if ev == 5 {
                    slow = !slow;
                }
                for a in &mut arms {
                    a.apply_event(ev, client, policies[cur_pol].clone(), slow);
                }
            }
            6 if !v6_rel && step >= 2 => {
                v6_rel = true;
                for a in &mut arms {
                    a.apply_event(6, client, None, slow);
                }
            }
            _ if step % 4 == 3 => {
                for (i, c) in [(0, cap), (1, 4096)] {
                    let sid = arms[i].sid;
                    arms[i].m.handle_update(RibUpdate::PeerDown {
                        peer: client,
                        session_id: sid,
                    });
                    arms[i].connect(ip, c, &fams, pcb, policies[cur_pol].clone());
                }
            }
            _ => {}
        }
        for a in &mut arms {
            a.step(client);
        }
    }
    if !v6_rel {
        for a in &mut arms {
            a.apply_event(6, client, None, slow);
        }
    }
    for a in &mut arms {
        a.settle(client);
    }
    assert!(
        !arms[0].m.loc_rib.first_table_open(client),
        "seed {seed} mode {mode}"
    );
    assert_eq!(
        arms[0].wire.paths(&fams),
        arms[1].wire.paths(&fams),
        "seed {seed} mode {mode}: wire"
    );
    assert!(
        arms[0].wire.markers.get(&V4).copied().unwrap_or(0) >= 1,
        "seed {seed}: V4 EoR"
    );
    if mode == 2 {
        assert!(
            arms[0].wire.markers.get(&V6).copied().unwrap_or(0) >= 1,
            "seed {seed}: V6 EoR"
        );
    }
    assert_eq!(
        arms[0].denied(client),
        arms[1].denied(client),
        "seed {seed} mode {mode}: denied"
    );
}

#[test]
fn own_policy_random_histories_match_one_turn_join() {
    let _g = PageSizeGuard::set(3, 12);
    for s in 0..3_072u64 {
        run_seed(s);
    }
}
