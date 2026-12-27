//! Paged private first tables for peer-context export policies (best path
//! and per-client best), conditional advertisements, and slow-peer isolation.
//! Reuses fixtures from [`super::orr_and_held_first_table`].

use super::cursor_presize::rpol_chain;
use super::orr_and_held_first_table::{
    PageSizeGuard, Reader, Rng, V4, V6, eor, ibgp_route, install_limits, local_blackhole_route,
    received, register_rr_source, register_rr_source_with_families, rr_client_peer_up, setting,
    v4_prefix, v6_prefix,
};
use super::update_groups::deny_statement;
use super::*;
use crate::loc_rib::REGISTRATION_PAGE_SIZE;
use crate::update::DatasetSwap;
use crate::{ConditionalAdvertiseIf, ConditionalAdvertisement, ConditionalAdvertisementSet};
use rustbgpd_policy::datasets::{DatasetBindings, DatasetData, DatasetHandle, DatasetKind};
use rustbgpd_policy::sets::PrefixSet;
use rustbgpd_policy::{NeighborSetMatch, Policy, PolicyAction, PolicyChain, sets::PrefixSetEntry};
use rustbgpd_wire::BgpRole;

pub(super) const SRC_A: Ipv4Addr = Ipv4Addr::new(10, 254, 1, 1);
pub(super) const SRC_B: Ipv4Addr = Ipv4Addr::new(10, 254, 1, 2);
const ORIGIN: u32 = 64_510;
const V6_SRC: Ipv4Addr = Ipv4Addr::new(10, 254, 2, 1);

pub(super) fn pfx(n: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(10, 16, 0, n), 32)
}

pub(super) fn peer_ctx(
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

pub(super) fn cond_set(peer: PeerId) -> ConditionalAdvertisementSet {
    let name: Arc<str> = Arc::from("cond-v4");
    let adv = PolicyChain::new(vec![Policy {
        entries: [1, 6, 11, 16]
            .map(|n| rustbgpd_policy::PolicyStatement {
                action: PolicyAction::Permit,
                ..deny_statement(pfx(n))
            })
            .to_vec(),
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

/// `route` with an origin AS, which a VRP can match.
pub(super) fn with_origin(mut route: Route) -> Route {
    let mut attributes: Vec<_> = route.attributes.iter().cloned().collect();
    attributes.push(PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![ORIGIN])],
    }));
    route.attributes = AttrSet::new(attributes);
    route
}

fn seed_v4(m: &mut RibManager, src: Ipv4Addr, count: usize, lp: u32) {
    for start in (0..count).step_by(4096) {
        let batch = (start..(start + 4096).min(count))
            .map(|i| {
                with_origin(ibgp_route(
                    v4_prefix(i),
                    src,
                    IpAddr::V4(src),
                    lp,
                    Vec::new(),
                ))
            })
            .collect();
        send(m, src, batch, Vec::new());
    }
}

pub(super) fn own_up(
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
    reason = "checks pending/registered parity across ten shapes"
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
        AddrWithVpn,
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
        (Shape::AddrWithVpn, true, false),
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
            Shape::Addr | Shape::Limit | Shape::AddrWithVpn => {
                Some(peer_ctx(pfx(0), Some(IpAddr::V4(ip)), None, None))
            }
            Shape::AsnPcb => Some(peer_ctx(pfx(0), None, Some(65_200), None)),
            Shape::GroupRole => Some(peer_ctx(pfx(0), None, None, Some("edge"))),
            Shape::Groupable => Some(deny_prefixes_chain(&[v4_prefix(0)])),
            _ => None,
        };
        let fams = if matches!(shape, Shape::NonUnicastPcb | Shape::AddrWithVpn) {
            vec![V4, (Afi::Ipv4, Safi::MplsVpn)]
        } else {
            vec![V4]
        };
        let (ctx, _crx) = mpsc::channel(64);
        let pcb = matches!(
            shape,
            Shape::AsnPcb | Shape::NonUnicastPcb | Shape::AddrWithVpn
        );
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
            // Under queued input a client with VPN routes waits: they go out
            // in the registration turn.
            let walk = paged && !matches!(shape, Shape::AddrWithVpn);
            assert_eq!(m.joins_in_pages(peer), walk, "{shape:?}: walk");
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
    /// Routes that changed since the client joined.
    touched: HashSet<Prefix>,
    /// An event that can change every export since then.
    judged: bool,
    early: Vec<Prefix>,
}

/// What one random step does to both managers.
enum Event {
    Policy(Option<PolicyChain>),
    Refresh,
    Resend,
    Slow(bool),
    Release,
    /// Without the swap every route is evaluated again.
    Dataset(Option<DatasetSwap>),
    Vrps(Arc<rustbgpd_rpki::VrpTable>),
    Inject(Prefix),
    WithdrawInjected(Prefix),
    Conditions(ConditionalAdvertisementSet),
}

/// One step of every job that the actor would run.
pub(super) fn run_jobs(m: &mut RibManager, peer: PeerId) {
    if m.first_group_build.is_some() {
        m.advance_first_group_build();
    }
    if m.slow_handoff_runnable() {
        m.advance_slow_handoff();
    }
    if m.initial_member_replays.runnable() {
        let _ = m.service_initial_member_replay();
    }
    if m.validation_walk_runnable() {
        m.advance_validation_walk();
    }
    if m.source_departure.is_some() {
        m.advance_source_departure();
    }
    if m.unicast_release_runnable() {
        m.advance_unicast_release();
    }
    if m.resync_tick_pending() || m.eor_retry_pending(peer) {
        let _ = m.resync_dirty_peers(true);
    }
}

/// Whether nothing is left to do for `peer`.
pub(super) fn is_idle(m: &RibManager, peer: PeerId) -> bool {
    !m.loc_rib.first_table_open(peer)
        && !m.dirty_peers.contains(&peer)
        && !m.force_outbound_peers.contains(&peer)
        && m.owing(peer).is_none()
        && m.first_group_build.is_none()
        && m.slow_handoff.is_none()
        && m.waiting_slow.is_empty()
        && !m.is_initial_member_replay(peer)
        && m.source_departure.is_none()
        && !m.validation_walk_runnable()
        && !m.unicast_release_runnable()
        && !m.resync_tick_pending()
        && !m.eor_retry_pending(peer)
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
            touched: HashSet::new(),
            judged: false,
            early: Vec::new(),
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
        self.touched.clear();
        // A walk that goes on can still change exports, and a gate withholds
        // routes without a denial.
        self.judged = self.m.validation_walk.is_some()
            || self.m.waiting_validation.is_some()
            || self.m.conditional_gate(peer_v4(ip), false, None).is_some();
        self.m
            .handle_update(own_up(ip, self.sid, tx, fams.to_vec(), pcb, pol));
        let client = peer_v4(ip);
        if self.m.pending_initial_registrations.contains(&client) {
            self.m.complete_outbound_registration(client);
        }
    }

    fn drain(&mut self, peer: PeerId) {
        if !self.paused
            && let Some(rx) = &mut self.rx
        {
            let early = std::cell::RefCell::new(Vec::new());
            let denied = self.m.policy_filtered_routes.get(&peer);
            // A group keeps the denials of its members itself.
            let judged = self.judged || self.m.grouped_member_of(peer).is_some();
            while let Ok(u) = rx.try_recv() {
                // End-of-RIB follows every route of its family that did not
                // change since the join.
                self.wire.take(&u, &|family, wire| {
                    let held = wire.paths(&[family]);
                    let missing = self.m.loc_rib.iter().map(|route| route.prefix);
                    early.borrow_mut().extend(missing.filter(|prefix| {
                        !judged
                            && crate::manager::helpers::prefix_family(prefix) == family
                            && !self.touched.contains(prefix)
                            && !held.contains_key(prefix)
                            && !denied.is_some_and(|denied| denied.contains_key(prefix))
                    }));
                });
            }
            self.early.extend(early.into_inner());
        }
    }

    fn step(&mut self, peer: PeerId) {
        self.drain(peer);
        run_jobs(&mut self.m, peer);
        self.drain(peer);
    }

    fn settle(&mut self, peer: PeerId) {
        self.paused = false;
        for _ in 0..10_000 {
            self.step(peer);
            drain_route_chunks(&mut self.m);
            if is_idle(&self.m, peer) {
                break;
            }
        }
        self.drain(peer);
    }

    fn apply_event(&mut self, event: &Event, client: PeerId) {
        self.judged |= !matches!(
            event,
            Event::Refresh | Event::Resend | Event::Slow(_) | Event::Release
        );
        // What a member did not read yet was sent under the denials of its
        // group. They are not its own at once when it leaves.
        self.judged |= matches!(event, Event::Slow(_))
            && self.m.grouped_member_of(client).is_some()
            && self.rx.as_ref().is_some_and(|rx| !rx.is_empty());
        match event {
            Event::Policy(policy) => {
                let (reply, _) = oneshot::channel();
                self.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer: client,
                    export_policy: policy.clone(),
                    reply,
                });
            }
            Event::Refresh => self.m.handle_update(RibUpdate::RouteRefreshRequest {
                peer: client,
                session_id: self.sid,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
                queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            }),
            Event::Resend => {
                let (reply, _) = oneshot::channel();
                self.m.handle_update(RibUpdate::RefreshPeerOutbound {
                    peer: client,
                    reply,
                    done: None,
                });
            }
            Event::Slow(slow) => self.m.handle_update(RibUpdate::PeerSlowState {
                peer: client,
                session_id: self.sid,
                slow: *slow,
            }),
            Event::Release => self.m.handle_update(eor(V6_SRC, 1, V6)),
            Event::Dataset(swap) => {
                let (reply, _) = oneshot::channel();
                self.m
                    .handle_update(RibUpdate::ReevaluatePeerExportPolicies {
                        peers: vec![client],
                        swaps: swap.clone().map(|swap| vec![swap]),
                        reply,
                    });
            }
            Event::Vrps(table) => {
                let update = RibUpdate::ValidationTables {
                    update: rustbgpd_rpki::RpkiTableUpdate {
                        table: Arc::clone(table),
                        delta: None,
                    }
                    .into(),
                    admission: None,
                };
                // The forwarder merges what waits into one update.
                if self.m.validation_waits(&update) {
                    self.m.waiting_validation = Some(Box::new(update));
                } else {
                    self.m.handle_update(update);
                }
            }
            Event::Inject(prefix) => {
                let (reply, _) = oneshot::channel();
                self.m.handle_update(RibUpdate::InjectRoute {
                    route: local_blackhole_route(*prefix),
                    reply,
                });
            }
            Event::WithdrawInjected(prefix) => {
                let (reply, _) = oneshot::channel();
                self.m.handle_update(RibUpdate::WithdrawInjected {
                    prefix: *prefix,
                    path_id: 0,
                    allow_missing: true,
                    owner: String::new(),
                    override_owner: false,
                    reply,
                });
            }
            Event::Conditions(set) => {
                let (reply, _) = oneshot::channel();
                self.m
                    .handle_update(RibUpdate::InstallConditionalAdvertisements {
                        set: set.clone(),
                        prior_gates: BTreeMap::new(),
                        swapping_datasets: Vec::new(),
                        reply,
                    });
            }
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
    let handle = Arc::new(DatasetHandle::new(
        "refused",
        DatasetKind::Prefix,
        DatasetData::Prefix(PrefixSet::new([PrefixSetEntry::exact(v4_prefix(5))])),
    ));
    let mut bindings = DatasetBindings::new();
    bindings.insert(Arc::clone(&handle));
    let dataset = rpol_chain(
        "dataset prefix-set refused\n\
         policy p { term own { if peer.asn == 65200 && route.prefix in refused { reject } } term rest { accept } }",
        &bindings,
    );
    let mut invalid = deny_statement(pfx(0));
    invalid.prefix = None;
    invalid.match_rpki_validation = Some(rustbgpd_wire::RpkiValidation::Invalid);
    invalid.match_neighbor_set = Some(
        NeighborSetMatch {
            remote_asns: vec![65_200],
            ..NeighborSetMatch::default()
        }
        .into(),
    );
    let validated = PolicyChain::new(vec![Policy {
        entries: vec![invalid],
        default_action: PolicyAction::Permit,
    }]);
    assert!(dataset.requires_peer_context() && validated.requires_peer_context());
    let policies = [
        Some(peer_ctx(pfx(2), Some(IpAddr::V4(ip)), None, None)),
        Some(peer_ctx(pfx(3), None, Some(65_200), None)),
        Some(dataset),
        Some(validated),
        Some(deny_prefixes_chain(&[v4_prefix(4)])),
        None,
    ];
    let own_policies = 4;
    let mut arms = vec![Arm::new(mode, true, client), Arm::new(mode, false, client)];
    let mut cur_pol = if mode == 3 {
        policies.len() - 1
    } else {
        rng.next(own_policies)
    };
    arms[0].connect(ip, cap, &fams, pcb, policies[cur_pol].clone());
    arms[1].connect(ip, 4096, &fams, pcb, policies[cur_pol].clone());
    assert!(
        arms[0].m.loc_rib.first_table_open(client) && !arms[1].m.loc_rib.first_table_open(client),
        "seed {seed}"
    );
    let (mut slow, mut v6_rel, mut condition) = (false, mode != 2, true);
    for step in 0..(8 + rng.next(12)) {
        arms[0].paused = cap <= 4 && rng.next(3) == 0;
        let index = rng.next(20);
        let source = if rng.next(2) == 0 { SRC_A } else { SRC_B };
        let either = |i: usize| {
            if mode == 2 && i % 2 == 1 {
                v6_prefix(i)
            } else {
                v4_prefix(i)
            }
        };
        let event = match rng.next(16) {
            0 => {
                let lp = [80, 100, 120][rng.next(3)];
                let next_hop = IpAddr::V4(source);
                let route = ibgp_route(v4_prefix(index), source, next_hop, lp, Vec::new());
                let route = with_origin(route);
                for a in &mut arms {
                    a.touched.insert(route.prefix);
                    send(&mut a.m, source, vec![route.clone()], Vec::new());
                }
                None
            }
            1 => {
                for a in &mut arms {
                    a.touched.insert(v4_prefix(index));
                    send(&mut a.m, source, Vec::new(), vec![(v4_prefix(index), 0)]);
                }
                None
            }
            2 => {
                cur_pol = rng.next(policies.len());
                Some(Event::Policy(policies[cur_pol].clone()))
            }
            3 => Some(Event::Refresh),
            4 => Some(Event::Resend),
            5 | 6 => {
                slow = !slow;
                Some(Event::Slow(slow))
            }
            7 if !v6_rel && step >= 2 => {
                v6_rel = true;
                Some(Event::Release)
            }
            8 => {
                let refused = [index, index + 3].map(v4_prefix).map(PrefixSetEntry::exact);
                let prior = handle.pin();
                let changed = handle.refresh(DatasetData::Prefix(PrefixSet::new(refused)));
                let read = policies[cur_pol]
                    .as_ref()
                    .is_some_and(|policy| policy.references_dataset("refused"));
                (changed.is_some() && read).then(|| {
                    let swap = DatasetSwap {
                        handle: Arc::clone(&handle),
                        prior,
                    };
                    Event::Dataset((rng.next(2) == 0).then_some(swap))
                })
            }
            9 => {
                let vrp = |i: usize, origin_asn| rustbgpd_rpki::VrpEntry {
                    prefix: IpAddr::V4(Ipv4Addr::from(0x0a10_0000 + u32::try_from(i).unwrap())),
                    prefix_len: 32,
                    max_len: 32,
                    origin_asn,
                };
                let table = vec![vrp(index, ORIGIN + 1), vrp(rng.next(20), ORIGIN)];
                Some(Event::Vrps(Arc::new(rustbgpd_rpki::VrpTable::new(table))))
            }
            10 => Some(Event::Inject(either(index % 8))),
            11 => Some(Event::WithdrawInjected(either(index % 8))),
            12 if mode == 3 => Some(Event::Conditions(if rng.next(2) == 0 {
                cond_set(client)
            } else {
                ConditionalAdvertisementSet::default()
            })),
            13 | 14 if mode == 3 => {
                // The route that the condition waits for comes or goes.
                condition = !condition;
                for a in &mut arms {
                    a.judged = true;
                    for source in [SRC_A, SRC_B] {
                        let next_hop = IpAddr::V4(source);
                        let route = ibgp_route(v4_prefix(0), source, next_hop, 100, Vec::new());
                        let (come, go) = if condition {
                            (vec![with_origin(route)], Vec::new())
                        } else {
                            (Vec::new(), vec![(v4_prefix(0), 0)])
                        };
                        send(&mut a.m, source, come, go);
                    }
                }
                None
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
                None
            }
            _ => None,
        };
        for a in &mut arms {
            if let Some(event) = &event {
                a.apply_event(event, client);
            }
            a.step(client);
        }
    }
    if !v6_rel {
        for a in &mut arms {
            a.apply_event(&Event::Release, client);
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
    for (a, name) in arms.iter().zip(["pages", "one turn"]) {
        for family in &fams {
            assert_eq!(
                a.wire.markers.get(family),
                Some(&1),
                "seed {seed} mode {mode}, {name}: End-of-RIB of {family:?}"
            );
        }
        assert_eq!(
            a.early,
            Vec::<Prefix>::new(),
            "seed {seed} mode {mode}, {name}: End-of-RIB before a route"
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
    // A member turns slow before it read its End-of-RIB.
    const UNREAD: [u64; 4] = [8022, 26_014, 32_430, 35_194];
    let _g = PageSizeGuard::set(3, 12);
    let first = setting("HOLD_FIRST", 0);
    match setting("HOLD_SEEDS", 0) {
        0 => (0..1_024).chain(UNREAD).for_each(run_seed),
        count => (first..first + count).for_each(run_seed),
    }
}

/// A client that gets another reason to be sent its own table, or loses one
/// of two, keeps its pages: no step sends more than one page, every route
/// goes out once, and End-of-RIB follows them.
#[test]
fn a_first_table_stays_paged_while_the_client_stays_private() {
    #[derive(Clone, Copy, Debug)]
    enum Change {
        SlowOn,
        SlowOnAndOff,
        SlowAddPath,
        ConditionInsteadOfPolicy,
    }
    const ROUTES: usize = 64;
    const PAGE: usize = 4;
    let _guard = PageSizeGuard::set(PAGE, 1024);
    let ip = Ipv4Addr::new(10, 203, 0, 1);
    let peer = peer_v4(ip);
    let own = || peer_ctx(pfx(200), Some(IpAddr::V4(ip)), None, None);
    for change in [
        Change::SlowOn,
        Change::SlowOnAndOff,
        Change::SlowAddPath,
        Change::ConditionInsteadOfPolicy,
    ] {
        let (_tx, rx) = mpsc::channel(64);
        let metrics = BgpMetrics::new();
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
        if matches!(change, Change::ConditionInsteadOfPolicy) {
            m = m.with_conditional_advertisements(cond_set(peer));
        }
        m.initial_member_replays.min_routes = Some(1);
        m.flush_poll_budget = Duration::ZERO;
        register_rr_source(&mut m, SRC_A, 1);
        seed_v4(&mut m, SRC_A, ROUTES, 100);
        let (tx, mut rx) = mpsc::channel(4096);
        let add_path = matches!(change, Change::SlowAddPath);
        let policy = (!add_path).then(own);
        let mut up = own_up(ip, 1, tx, vec![V4], false, policy);
        if let RibUpdate::PeerUp {
            add_path_send_families,
            ..
        } = &mut up
            && add_path
        {
            add_path_send_families.push((V4, 2));
        }
        m.handle_update(up);
        for _ in 0..3 {
            let _ = m.resync_dirty_peers(true);
        }
        assert!(m.loc_rib.first_table_open(peer), "{change:?}");
        let (mut rows, mut markers, mut most) = (BTreeMap::new(), 0, 0);
        let mut read = |markers: &mut usize| {
            let mut step = 0;
            while let Ok(update) = rx.try_recv() {
                step += update.announce.len();
                for route in update.announce.iter() {
                    assert_eq!(*markers, 0, "{change:?}: route after End-of-RIB");
                    *rows.entry(route.prefix).or_insert(0usize) += 1;
                }
                *markers += update.end_of_rib.len();
            }
            step
        };
        read(&mut markers);
        let slow = |m: &mut RibManager, slow| {
            m.handle_update(RibUpdate::PeerSlowState {
                peer,
                session_id: 1,
                slow,
            });
        };
        match change {
            Change::SlowOn | Change::SlowAddPath => slow(&mut m, true),
            Change::SlowOnAndOff => {
                slow(&mut m, true);
                most = most.max(read(&mut markers));
                slow(&mut m, false);
            }
            Change::ConditionInsteadOfPolicy => {
                let (reply, _done) = oneshot::channel();
                m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    peer,
                    expected_registration: None,
                    export_policy: None,
                    reply,
                });
            }
        }
        most = most.max(read(&mut markers));
        for _ in 0..200 {
            if markers > 0 {
                break;
            }
            let _ = m.resync_dirty_peers(true);
            most = most.max(read(&mut markers));
        }
        let sent: Vec<_> = rows.values().copied().collect();
        assert_eq!(
            (most <= PAGE, markers, sent),
            (true, 1, vec![1; ROUTES]),
            "{change:?}: most rows in a step {most}"
        );
        assert_eq!(m.grouped_member_of(peer), None, "{change:?}");
    }
}

/// During a planned restart a condition holds End-of-RIB toward a helper until
/// it settles. The pages do not send it early, and the routes that the
/// condition controls go out before it, also when it settles between two pages.
#[tokio::test(start_paused = true)]
async fn a_condition_holds_end_of_rib_behind_the_pages() {
    const ROUTES: usize = 32;
    const SETTLE: Duration = Duration::from_secs(5);
    let _guard = PageSizeGuard::set(4, 1024);
    let ip = Ipv4Addr::new(10, 204, 0, 1);
    let peer = peer_v4(ip);
    for (min_routes, during) in [(1, true), (1, false), (usize::MAX, false)] {
        let start = tokio::time::Instant::now();
        let waiter = || SelectionDeferralWaiterConfig {
            peer: peer_v4(SRC_A).into(),
            families: vec![V4],
        };
        let mut set = cond_set(peer);
        let definition = &mut set.definitions[0];
        definition.advertise_if = ConditionalAdvertiseIf::Absent;
        definition.condition_prefixes = vec![PrefixSetEntry::exact(v4_prefix(ROUTES + 1))];
        definition.settle_time = SETTLE;
        let (_tx, rx) = mpsc::channel(64);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_conditional_advertisements(set)
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_mins(2),
                waiters: vec![waiter()],
            })
            .with_eor_source_wait([waiter()], start, start + Duration::from_mins(2));
        m.initial_member_replays.min_routes = Some(min_routes);
        m.flush_poll_budget = Duration::ZERO;
        register_rr_source_with_families(&mut m, SRC_A, 1, vec![V4]);
        seed_v4(&mut m, SRC_A, ROUTES, 100);
        m.handle_update(eor(SRC_A, 1, V4));
        drain_unicast_release(&mut m);
        m.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id: 1,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved([V4]),
            peer_enhanced_refresh: true,
            peer_llgr_families: Vec::new(),
            local_llgr_stale_time: 0,
        });
        let (tx, mut rx) = mpsc::channel(4096);
        m.handle_update(own_up(ip, 1, tx, vec![V4], false, None));
        let label = format!("min_routes {min_routes}, settles during the pages {during}");
        assert_eq!(m.loc_rib.first_table_open(peer), min_routes == 1, "{label}");
        let mut turn = |m: &mut RibManager, wire: &mut Reader| {
            if m.resync_tick_pending() || m.eor_retry_pending(peer) {
                let _ = m.resync_dirty_peers(true);
            }
            while let Ok(update) = rx.try_recv() {
                wire.take(&update, &|_, wire| {
                    let held = wire.paths(&[V4]);
                    assert_eq!(held.len(), ROUTES, "{label}: End-of-RIB before a route");
                });
            }
        };
        let mut wire = Reader::default();
        for _ in 0..if during { 3 } else { 64 } {
            turn(&mut m, &mut wire);
        }
        assert_eq!(m.loc_rib.first_table_open(peer), during, "{label}");
        assert_eq!(wire.markers.get(&V4), None, "{label}");
        let gated = wire.paths(&[V4]);
        assert!(
            [1, 6, 11, 16]
                .iter()
                .all(|&n| !gated.contains_key(&v4_prefix(n))),
            "{label}"
        );
        tokio::time::advance(SETTLE + Duration::from_secs(1)).await;
        let _ = m.fire_conditional_advertisement_timers(tokio::time::Instant::now());
        for _ in 0..64 {
            turn(&mut m, &mut wire);
        }
        assert_eq!(wire.markers.get(&V4), Some(&1), "{label}");
        assert_eq!(wire.paths(&[V4]).len(), ROUTES, "{label}");
    }
}

/// Injected routes that the policy denies in a held family are recorded and
/// counted once, in pages as in one turn.
#[test]
fn denied_injected_routes_of_a_held_family_count_as_in_one_turn() {
    let _guard = PageSizeGuard::set(3, 12);
    let ip = Ipv4Addr::new(10, 205, 0, 1);
    let client = peer_v4(ip);
    let own = |prefix| {
        let mut statement = deny_statement(pfx(0));
        statement.prefix = Some(prefix);
        statement.match_neighbor_set = Some(
            NeighborSetMatch {
                addresses: vec![IpAddr::V4(ip)],
                ..NeighborSetMatch::default()
            }
            .into(),
        );
        statement
    };
    let entries = vec![own(v6_prefix(1)), own(v4_prefix(2))];
    let results = [true, false].map(|paged| {
        let mut arm = Arm::new(2, paged, client);
        for prefix in [v6_prefix(1), v6_prefix(3)] {
            arm.apply_event(&Event::Inject(prefix), client);
        }
        let policy = PolicyChain::new(vec![Policy {
            entries: entries.clone(),
            default_action: PolicyAction::Permit,
        }]);
        arm.connect(ip, 4096, &[V4, V6], false, Some(policy));
        assert_eq!(arm.m.loc_rib.first_table_open(client), paged);
        let mut seen = Vec::new();
        for release in [false, true] {
            if release {
                arm.apply_event(&Event::Release, client);
            }
            arm.settle(client);
            let policy = arm.m.export_policy_for(client).unwrap();
            seen.push((
                arm.denied(client),
                arm.wire.paths(&[V4, V6]),
                format!("{:?}", policy.term_hit_rows()),
                policy.hit_counters().evals(),
            ));
        }
        seen
    });
    for (seen, denied) in results[0].iter().zip([2, 3]) {
        assert!(seen.0.iter().any(|key| key.0 == v6_prefix(1)), "{seen:?}");
        assert!(seen.0.len() <= denied, "{seen:?}");
    }
    assert_eq!(results[0], results[1]);
}

/// A client that may join a group in the middle gets the rest of its table in
/// one turn. An outbound refresh that its pages had not finished is part of
/// that turn: the rows sent before it go out again.
#[test]
fn a_client_that_joins_a_group_finishes_its_outbound_refresh() {
    const ROUTES: usize = 32;
    let _guard = PageSizeGuard::set(4, 1024);
    let ip = Ipv4Addr::new(10, 208, 0, 1);
    let peer = peer_v4(ip);
    let (_tx, rx) = mpsc::channel(64);
    let metrics = BgpMetrics::new();
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    m.initial_member_replays.min_routes = Some(1);
    m.flush_poll_budget = Duration::ZERO;
    register_rr_source(&mut m, SRC_A, 1);
    seed_v4(&mut m, SRC_A, ROUTES, 100);
    let (tx, mut rx) = mpsc::channel(4096);
    let own = peer_ctx(pfx(200), Some(IpAddr::V4(ip)), None, None);
    m.handle_update(own_up(ip, 1, tx, vec![V4], false, Some(own)));
    for _ in 0..3 {
        let _ = m.resync_dirty_peers(true);
    }
    let mut early = BTreeSet::new();
    while let Ok(update) = rx.try_recv() {
        early.extend(update.announce.iter().map(|route| route.prefix));
    }
    assert!(!early.is_empty() && early.len() < ROUTES);
    let (reply, _done) = oneshot::channel();
    m.handle_update(RibUpdate::RefreshPeerOutbound {
        peer,
        reply,
        done: None,
    });
    assert!(m.loc_rib.first_table_open(peer));
    let (reply, _done) = oneshot::channel();
    m.handle_update(RibUpdate::ReplacePeerExportPolicy {
        peer,
        expected_registration: None,
        export_policy: None,
        reply,
    });
    assert!(m.grouped_member_of(peer).is_some() && !m.loc_rib.first_table_open(peer));
    for _ in 0..64 {
        let _ = m.resync_dirty_peers(true);
    }
    let (mut again, mut markers) = (BTreeSet::new(), 0);
    while let Ok(update) = rx.try_recv() {
        again.extend(update.announce.iter().map(|route| route.prefix));
        markers += update.end_of_rib.len();
    }
    assert_eq!((again.len(), markers), (ROUTES, 1));
    assert_paced_fallbacks(
        &metrics,
        &[
            ("initial_replay", "forced_resync", 1.0),
            ("initial_replay", "group_changed", 1.0),
        ],
    );
}
