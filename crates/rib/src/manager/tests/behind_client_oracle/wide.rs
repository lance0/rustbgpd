//! The paged histories (`small_pages`) with more kinds of input: received path
//! IDs, MED and the other steps of the decision, validation data, ORF,
//! injected routes, router IDs that change, `NO_EXPORT`, originator IDs and
//! long-lived stale routes.
//!
//! Each seed builds one of the paged histories and layers these inputs on it;
//! the final table is compared with a new session, then every neighbor is
//! deleted to check no per-neighbor state remains.
use std::cell::Cell;

use super::small_pages::Op as Paged;
use super::*;
use rustbgpd_rpki::{RpkiTableUpdate, VrpEntry, VrpTable};
use rustbgpd_wire::{AddressPrefixOrf, LlgrFamily, OrfAction, OrfMatch, WhenToRefresh};

/// Test-only flags in the top two bits of `Config::non_clients`; peer bits
/// occupy the low six.
pub(super) const WIDE: u8 = 1 << 7;
const RANKED: u8 = 1 << 6;
/// In a client's families: it sends an outbound filter.
pub(super) const ORF: u8 = 1 << 7;
/// Wide histories are heavier than the plain paged ones; this keeps the
/// default test run under ten seconds in a debug build.
const WIDE_HISTORIES: u64 = 120;
/// Distinct IPv4 prefixes; the other keys are second paths.
const SPREAD: u8 = 48;
pub(super) const CHECKED: u8 = 7;
pub(super) const CHECKED_PRIVATE: u8 = 8;
/// Denies what has a `LOCAL_PREF` of 150 or more, in every family.
pub(super) const LIMITED: u8 = 9;

#[derive(Clone, Copy, Debug)]
pub(super) enum Op {
    Vrp(u8),
    Router(usize, u8),
    Orf(usize, u8, bool),
    Inject(u8, Body),
    Uninject(u8),
    LongLived(usize),
    End(usize, Fam),
    /// The source's next OPEN does not keep these families.
    Omit(usize, u8),
    /// The neighbor leaves the configuration, with its session or after it.
    Delete(usize, bool),
    /// The links that rank routes for clients with a vantage point.
    Topology(bool),
}

#[derive(Clone, Copy, Default)]
struct State {
    /// This history uses the wide generator.
    on: bool,
    /// Per-peer router ID version; zero keeps the base address.
    routers: [u8; PEERS + 1],
    /// Per-client ORF seed; zero sends `RemoveAll` only.
    filters: [u8; CLIENTS],
    /// Families each peer omits from its next OPEN and GR registration.
    omits: [u8; PEERS + 1],
}
thread_local! { static STATE: Cell<State> = const { Cell::new(State { on: false, routers: [0; PEERS + 1], filters: [0; CLIENTS], omits: [0; PEERS + 1] }) }; }

pub(super) fn on() -> bool {
    STATE.get().on
}

pub(super) fn configure(config: &Config, manager: RibManager) -> RibManager {
    STATE.set(State {
        on: config.non_clients & WIDE != 0,
        ..State::default()
    });
    let manager = if on() && held(config) {
        manager.with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: Duration::from_secs(25),
            waiters: vec![
                crate::SelectionDeferralWaiterConfig {
                    peer: id(CLIENTS).into(),
                    families: vec![Fam::V4.afi_safi(), Fam::Vpn.afi_safi()],
                },
                crate::SelectionDeferralWaiterConfig {
                    peer: id(CLIENTS + 1).into(),
                    families: vec![Fam::V4.afi_safi(), Fam::V6.afi_safi()],
                },
            ],
        })
    } else {
        manager
    };
    if on() && config.non_clients & RANKED != 0 {
        manager.with_validation_ranking(crate::best_path::ValidationRanking::On)
    } else {
        manager
    }
}

pub(super) fn router(peer: usize) -> Ipv4Addr {
    let [first, second, third, fourth] = addr(peer).octets();
    match STATE.get().routers[peer] {
        0 => Ipv4Addr::new(first, second, third, fourth),
        n => Ipv4Addr::new(first, second, 100 + n, 200 - fourth),
    }
}

/// The daemon starts with a selection hold.
fn held(config: &Config) -> bool {
    config.settle_ms % 2 == 1
}

/// Whether the source keeps this End-of-RIB to itself: it comes later.
pub(super) fn withholds(config: &Config, peer: usize, session: u64) -> bool {
    on() && held(config) && peer >= CLIENTS && session <= u64::try_from(PEERS).unwrap() + 1
}

/// The eBGP neighbor of a reflector.
pub(super) fn external(config: &Config, peer: usize) -> bool {
    !config.ibgp || (on() && peer == CLIENTS + 1)
}

pub(super) fn key(index: u8) -> (u8, u32) {
    if on() {
        (index % SPREAD, u32::from(index / SPREAD))
    } else {
        (index, 0)
    }
}

pub(super) fn attributes(config: &Config, peer: usize, (body, hide): Body) -> Vec<PathAttribute> {
    let mut path = vec![asn(peer)];
    if body & 0x10 != 0 {
        path.insert(0, 64_900);
    } else if body & 0x20 != 0 || config.ibgp {
        path.insert(0, 64_901 + u32::try_from(peer).unwrap());
    }
    let mut attributes = vec![
        PathAttribute::Origin(if body & 0xC0 == 0x80 {
            Origin::Incomplete
        } else {
            Origin::Igp
        }),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(path)],
        }),
        PathAttribute::LocalPref([100, 100, 200, 100][usize::from(body & 3)]),
        PathAttribute::ExtendedCommunities(vec![rt(u16::from(body & 3))]),
    ];
    if body & 0xC != 0 {
        attributes.push(PathAttribute::Med(10 * u32::from(body >> 2 & 3)));
    }
    let mut communities: Vec<u32> = (0..=CLIENTS)
        .filter(|bit| hide & (1 << bit) != 0)
        .map(|bit| if bit == CLIENTS { RS_ASN } else { asn(bit) })
        .collect();
    match body & 0xC0 {
        0x40 => communities.push(0xFFFF_FF01),
        0xC0 => communities.push(0xFFFF_FF02),
        _ => {}
    }
    if config.ibgp && !external(config, peer) {
        if hide & 1 != 0 {
            attributes.push(PathAttribute::OriginatorId(addr(0)));
        }
        if hide & 2 != 0 {
            attributes.push(PathAttribute::ClusterList(vec![Ipv4Addr::new(9, 9, 9, 9)]));
        }
    }
    if !config.ibgp && hide & 0xC0 != 0 {
        let large = |function, target| rustbgpd_wire::LargeCommunity {
            global_admin: RS_ASN,
            local_data1: function,
            local_data2: target,
        };
        let mut list = vec![];
        if hide & 0x40 != 0 {
            list.extend([large(102, asn(0)), large(101, 0)]);
        }
        if hide & 0x80 != 0 {
            list.push(large(0, asn(1)));
        }
        attributes.push(PathAttribute::LargeCommunities(list));
    }
    if hide & small_pages::ONLY_TO_CUSTOMER != 0 {
        attributes.push(PathAttribute::OnlyToCustomer(asn(peer)));
    }
    if !communities.is_empty() {
        attributes.push(PathAttribute::Communities(communities));
    }
    attributes
}

/// Give a generated route VPN targets; the rest of its attributes stays.
pub(super) fn vpn_row(
    mut row: crate::route::VpnRibRoute,
    index: u8,
    (body, hide): Body,
) -> crate::route::VpnRibRoute {
    if on() {
        AttrSet::edit(&mut row.attributes, |list| {
            list.retain(|one| !matches!(one, PathAttribute::ExtendedCommunities(_)));
            list.push(PathAttribute::ExtendedCommunities(vec![
                rt(u16::from((index ^ hide) % 5)),
                rt(u16::from(body >> 2 & 3)),
            ]));
        });
    }
    row
}

pub(super) fn limited_policy() -> PolicyChain {
    let mut deny = deny_statement(v4(1));
    deny.prefix = None;
    deny.match_local_pref_ge = Some(150);
    PolicyChain::new(vec![Policy {
        entries: vec![deny],
        default_action: PolicyAction::Permit,
    }])
}

pub(super) fn validation_policy(private: bool) -> PolicyChain {
    let mut roa = deny_statement(v4(1));
    roa.prefix = None;
    roa.match_rpki_validation = Some(rustbgpd_wire::RpkiValidation::Invalid);
    let mut entries = vec![roa];
    if private {
        let mut other = deny_statement(v4(3));
        other.match_neighbor_set = Some(
            NeighborSetMatch {
                addresses: vec![],
                remote_asns: vec![asn(0)],
                peer_groups: vec![],
            }
            .into(),
        );
        entries.push(other);
    }
    PolicyChain::new(vec![Policy {
        entries,
        default_action: PolicyAction::Permit,
    }])
}

fn long_lived() -> Vec<LlgrFamily> {
    [Fam::V4, Fam::V6, Fam::Vpn]
        .map(|fam| LlgrFamily {
            afi: fam.afi_safi().0,
            safi: fam.afi_safi().1,
            forwarding_preserved: true,
            stale_time: 50_000,
        })
        .to_vec()
}

fn filters(config: &Config, peer: usize) -> bool {
    on() && config
        .clients
        .get(peer)
        .is_some_and(|client| client.families & ORF != 0)
}

pub(super) fn registration(config: &Config, peer: usize, update: &mut RibUpdate) {
    if !on() {
        return;
    }
    match update {
        RibUpdate::PeerUp {
            interpret_rfc1997,
            peer_router_id,
            negotiated_orf_recv,
            negotiated_llgr_families,
            is_ebgp,
            peer_asn,
            route_reflector_client,
            ..
        } => {
            *peer_router_id = router(peer);
            if config.clients.get(peer).is_some_and(|client| client.rs) {
                *interpret_rfc1997 = false;
            }
            if external(config, peer) {
                *is_ebgp = true;
                *peer_asn = asn(peer);
                *route_reflector_client = false;
            }
            if filters(config, peer) {
                *negotiated_orf_recv = vec![Fam::V4.afi_safi()];
            }
            if peer % 2 == 1 {
                *negotiated_llgr_families =
                    vec![Fam::V4.afi_safi(), Fam::V6.afi_safi(), Fam::Vpn.afi_safi()];
            }
        }
        RibUpdate::SetPeerGracefulRestartContext {
            peer_llgr_families,
            local_llgr_stale_time,
            peer_gr_helper,
            peer_gr_families,
            ..
        } if peer >= CLIENTS || peer % 2 == 1 => {
            *peer_gr_helper = true;
            *peer_llgr_families = long_lived();
            *local_llgr_stale_time = 50_000;
            if peer < CLIENTS {
                *peer_gr_families = preserved([Fam::V4, Fam::V6, Fam::Vpn].map(Fam::afi_safi));
            }
            {
                let mut state = STATE.get();
                let omits = std::mem::take(&mut state.omits[peer]);
                STATE.set(state);
                let gone = |afi, safi, shift: u8| {
                    [Fam::V4, Fam::V6, Fam::Vpn]
                        .iter()
                        .enumerate()
                        .any(|(bit, fam)| {
                            fam.afi_safi() == (afi, safi)
                                && omits >> (u8::try_from(bit).expect("three families") + shift) & 1
                                    == 1
                        })
                };
                peer_gr_families.retain(|f| !gone(f.afi, f.safi, 0));
                for family in peer_llgr_families.iter_mut() {
                    family.forwarding_preserved = !gone(family.afi, family.safi, 3);
                }
            }
        }
        _ => {}
    }
}

impl Harness {
    pub(super) async fn registered(&self, peer: usize) {
        if filters(&self.config, peer) {
            self.filter(peer, WhenToRefresh::Immediate).await;
        }
    }

    async fn filter(&self, client: usize, when: WhenToRefresh) {
        let Some(session) = &self.sessions[client] else {
            return;
        };
        let seed = STATE.get().filters[client];
        let entry = |action, match_, sequence, max_len, prefix| AddressPrefixOrf {
            action,
            match_,
            sequence,
            min_len: 0,
            max_len,
            prefix,
        };
        let mut entries = vec![entry(OrfAction::RemoveAll, OrfMatch::Permit, 0, 0, None)];
        if seed != 0 {
            entries.extend(
                (0..SPREAD)
                    .filter(|index| (index ^ seed) % 3 == 0)
                    .map(|index| {
                        entry(
                            OrfAction::Add,
                            OrfMatch::Deny,
                            u32::from(index) + 1,
                            0,
                            Some(Prefix::V4(v4(index))),
                        )
                    }),
            );
            entries.push(entry(
                OrfAction::Add,
                OrfMatch::Permit,
                1000,
                32,
                Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))),
            ));
        }
        let (afi, safi) = Fam::V4.afi_safi();
        let (reply, _response) = oneshot::channel();
        self.send(RibUpdate::PeerOrfUpdate {
            peer: id(client),
            session_id: session.session_id,
            afi,
            safi,
            when,
            groups: vec![entries],
            reply,
        })
        .await;
        if when == WhenToRefresh::Defer {
            self.send(RibUpdate::RouteRefreshRequest {
                peer: id(client),
                session_id: session.session_id,
                afi,
                safi,
                queued: Arc::default(),
            })
            .await;
        }
    }

    /// Every neighbor is deleted, each client in its first table.
    pub(super) async fn delete_all(&mut self) -> Result<(), String> {
        for peer in 0..CLIENTS {
            self.up(peer).await;
        }
        small_pages::turns(
            u8::try_from(self.config.settle_ms % 7).expect("modulo 7 fits u8")
                + self.config.clients[0].families % 5,
        )
        .await;
        for peer in 0..=FILLER_PEER {
            self.apply_wide(Op::Delete(peer, peer % 2 == 0)).await;
        }
        for _ in 0..4 {
            self.tick().await?;
        }
        Ok(())
    }

    #[expect(clippy::too_many_lines, reason = "one arm per history operation")]
    pub(super) async fn apply_wide(&mut self, op: Op) {
        match op {
            Op::Vrp(seed) => {
                let entries = (0..SPREAD).filter_map(|index| {
                    let origin = match (index.wrapping_mul(7) ^ seed) % 5 {
                        0 | 1 => return None,
                        2 => asn(CLIENTS),
                        3 => asn(CLIENTS + 1),
                        _ => asn(0),
                    };
                    Some(VrpEntry {
                        prefix: IpAddr::V4(v4(index).addr),
                        prefix_len: 24,
                        max_len: 24,
                        origin_asn: origin,
                    })
                });
                let table = VrpTable::new(entries.collect());
                self.send(RibUpdate::ValidationTables {
                    update: RpkiTableUpdate::new(Arc::new(table), None).into(),
                    admission: None,
                })
                .await;
            }
            Op::Router(peer, n) => {
                let mut state = STATE.get();
                state.routers[peer] = n;
                STATE.set(state);
                self.up(peer).await;
            }
            Op::Orf(client, seed, immediate) => {
                if filters(&self.config, client) {
                    let mut state = STATE.get();
                    state.filters[client] = seed;
                    STATE.set(state);
                    self.filter(
                        client,
                        if immediate {
                            WhenToRefresh::Immediate
                        } else {
                            WhenToRefresh::Defer
                        },
                    )
                    .await;
                }
            }
            Op::Inject(index, body) => {
                let (prefix, path_id) = key(index);
                let mut route = make_route_with_lp(v4(prefix), Ipv4Addr::UNSPECIFIED, 100);
                route.path_id = path_id;
                route.peer = crate::manager::helpers::LOCAL_PEER;
                route.origin_type = crate::route::RouteOrigin::Local;
                route.peer_router_id = Ipv4Addr::UNSPECIFIED;
                let mut list = attributes(&self.config, CLIENTS, (body.0, body.1 & !3));
                list[1] = PathAttribute::AsPath(AsPath { segments: vec![] });
                list.push(PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 77)));
                route.next_hop = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 77));
                route.attributes = AttrSet::new(list);
                let (reply, _response) = oneshot::channel();
                self.send(RibUpdate::InjectRoute { route, reply }).await;
            }
            Op::End(peer, fam) => {
                let Some(session) = &self.sessions[peer] else {
                    return;
                };
                let (afi, safi) = fam.afi_safi();
                self.send(RibUpdate::EndOfRib {
                    peer: id(peer),
                    session_id: session.session_id,
                    afi,
                    safi,
                })
                .await;
            }
            Op::Delete(peer, ended) => {
                if ended {
                    self.down(peer).await;
                }
                self.sessions[peer] = None;
                self.restarted.remove(&peer);
                self.send(RibUpdate::PeerDeleted {
                    peer: id(peer),
                    label: None,
                    keep_series: false,
                })
                .await;
            }
            Op::Topology(near) => self.topology(near).await,
            Op::Omit(peer, bits) => {
                let mut state = STATE.get();
                state.omits[peer] = bits;
                STATE.set(state);
            }
            Op::Uninject(index) => {
                let (prefix, path_id) = key(index);
                let (reply, _response) = oneshot::channel();
                self.send(RibUpdate::WithdrawInjected {
                    prefix: Prefix::V4(v4(prefix)),
                    path_id,
                    allow_missing: true,
                    owner: String::new(),
                    override_owner: true,
                    reply,
                })
                .await;
            }
            Op::LongLived(source) => {
                let Some(session) = self.sessions[source].take() else {
                    return;
                };
                let families = [Fam::V4, Fam::V6, Fam::Vpn].map(Fam::afi_safi).to_vec();
                self.fresh_until = Some(tokio::time::Instant::now() + Duration::from_secs(1));
                self.send(RibUpdate::PeerGracefulRestart {
                    peer: id(source),
                    session_id: session.session_id,
                    restart_time: 1,
                    stale_routes_time: 1,
                    gr_families: families,
                    peer_notification_gr: false,
                    peer_llgr_capable: true,
                    peer_llgr_families: long_lived(),
                    llgr_stale_time: 50_000,
                })
                .await;
            }
        }
    }
}

fn wide_body(rng: &mut Rng) -> u8 {
    let mask = rng.pick(&[0, 0x3, 0xC, 0x1C, 0x1C, 0x2C, 0x3F, 0xFF]);
    rng.byte(255) & mask
}

fn wide_event(rng: &mut Rng) -> Paged {
    let source = rng.pick(&[CLIENTS, CLIENTS + 1]);
    let client = rng.index(CLIENTS);
    Paged::Wide(match rng.below(20) {
        18..=19 => Op::Topology(rng.one_in(2)),
        16 => Op::Delete(source, rng.one_in(2)),
        17 => Op::Delete(client, rng.one_in(2)),
        14..=15 => Op::Omit(rng.pick(&[source, source, client]), rng.byte(64)),
        0..=2 => Op::Vrp(rng.byte(200)),
        3 => Op::Router(source, rng.byte(3)),
        4 => Op::Router(client, rng.byte(3)),
        5..=7 => Op::Orf(client, rng.pick(&[0, 1, 2, 3, 77]), rng.one_in(2)),
        8..=9 => Op::Inject(
            rng.byte(PREFIXES),
            (wide_body(rng), rng.pick(&[0, 0, 4, 16])),
        ),
        10 => Op::Uninject(rng.byte(PREFIXES)),
        11 => Op::LongLived(source),
        12 => Op::LongLived(rng.pick(&[source, client])),
        _ => return Paged::Turns(1 + rng.byte(12)),
    })
}

#[expect(
    clippy::too_many_lines,
    reason = "one generator for the layered history"
)]
pub(super) fn wide_history(seed: u64) -> (Config, Vec<super::Op>) {
    let (mut config, mut ops) = if seed.is_multiple_of(3) {
        small_pages::reflector_history(seed)
    } else {
        small_pages::paged_history(seed)
    };
    let mut rng = Rng(seed ^ 0x5bd1_e995_0000_1234);
    config.non_clients |= WIDE;
    if rng.one_in(3) {
        config.settle_ms += 1;
        let at = rng.index(ops.len() + 1);
        for (source, fam) in [
            (CLIENTS, Fam::V4),
            (CLIENTS + 1, Fam::V6),
            (CLIENTS, Fam::Vpn),
            (CLIENTS + 1, Fam::V4),
        ] {
            if !rng.one_in(4) {
                let at = (at + rng.index(4)).min(ops.len());
                ops.insert(at, super::Op::Paged(Paged::Wide(Op::End(source, fam))));
            }
        }
    }
    if rng.one_in(3) {
        config.non_clients |= RANKED;
    }
    for client in &mut config.clients {
        let (orf, checked) = (rng.one_in(4), rng.one_in(3));
        let private = rng.one_in(3);
        if orf {
            client.families |= ORF;
        }
        if checked {
            client.policy = if private { CHECKED_PRIVATE } else { CHECKED };
        }
    }
    // The clients of a VPN reflector: unicast and VPN, some with interests.
    let mixed = config.ibgp && !rng.one_in(4);
    if mixed {
        config.non_clients &= !((1 << CLIENTS) - 1) | rng.pick(&[0, 0, 0, 1]);
        config.proof_limit = None;
        let first = rng.pick(&[0b101, 0b111, 0b100_0101, 0b100_0111]);
        for client in &mut config.clients {
            let families = if rng.one_in(4) {
                rng.pick(&[0b101, 0b100_0111, 0b11])
            } else {
                first
            };
            client.families = families;
            client.add_path = 0;
            client.orr = false;
            client.withheld = false;
            client.conditional = false;
            if !rng.one_in(6) {
                client.limit = 0;
            }
            client.policy = rng.pick(&[0, LIMITED, LIMITED, small_pages::LISTED]);
        }
    }
    for client in &mut config.clients {
        client.orr |= !client.per_client_best && rng.one_in(6);
    }
    config.credit = rng.pick(&[Some(16), Some(16), Some(40), Some(100), None]);
    let mut list = vec![super::Op::Paged(Paged::Wide(Op::Topology(true)))];
    for mut op in ops {
        if mixed
            && let super::Op::Update {
                peer,
                fam,
                announce,
                withdraw,
                ..
            } = &mut op
            && *fam != Fam::Rtc
            && rng.one_in(2)
        {
            *fam = Fam::Vpn;
            if rng.one_in(4) {
                (*peer, *fam) = (rng.index(CLIENTS), Fam::Rtc);
            }
            announce.0 %= FEW;
            withdraw.0 %= FEW;
        }
        if mixed && let super::Op::Policy(_, variant) | super::Op::Reload(variant) = &mut op {
            *variant = rng.pick(&[0, 3, LIMITED, LIMITED, small_pages::LISTED]);
        }
        match &mut op {
            super::Op::Update { body, .. } => {
                body.0 = wide_body(&mut rng);
                body.1 |= rng.pick(&[0, 0, 0, 0x40, 0x80, 0xC0]);
            }
            super::Op::Policy(_, variant) | super::Op::Reload(variant)
                if !mixed && rng.one_in(3) =>
            {
                *variant = rng.pick(&[CHECKED, CHECKED, CHECKED_PRIVATE]);
            }
            _ => {}
        }
        list.push(op);
        if rng.one_in(3) {
            list.push(super::Op::Paged(wide_event(&mut rng)));
        }
    }
    (config, list)
}

#[test]
fn wide_vpn_routes_keep_what_the_generator_gave_them() {
    let (mut config, _) = wide_history(0);
    config.ibgp = true;
    STATE.set(State {
        on: true,
        ..State::default()
    });
    // An incomplete origin, MED 10, ORIGINATOR_ID, CLUSTER_LIST.
    let body = (0x84, 3);
    let made = update(&config, CLIENTS, 1, Fam::Vpn, &[(1, body)], &[]);
    let RibUpdate::VpnRoutesReceived { announced, .. } = made else {
        unreachable!()
    };
    let others = |list: &[PathAttribute]| -> Vec<PathAttribute> {
        let others = list.iter().cloned();
        others
            .filter(|one| !matches!(one, PathAttribute::ExtendedCommunities(_)))
            .collect()
    };
    let given = attributes(&config, CLIENTS, body);
    assert_eq!(others(&announced[0].attributes), others(&given));
    assert_eq!(announced[0].attributes.extended_communities().len(), 2);
}

/// Compare each client's final table from a widened paged history with a fresh
/// session, then delete all neighbors and check no per-neighbor state remains.
#[test]
fn wide_inputs_end_with_a_new_sessions_table() {
    small_pages::check_histories_with(wide_history, WIDE_HISTORIES);
}

/// Per-neighbor state that is left once every neighbor was deleted.
#[expect(
    clippy::too_many_lines,
    reason = "one check per per-neighbor state map"
)]
pub(super) fn leftovers(m: &RibManager) {
    macro_rules! push_nonempty {
        ($m:ident, $left:ident, $($field:ident),+ $(,)?) => {
            $(if !$m.$field.is_empty() {
                $left.push(stringify!($field));
            })+
        };
    }
    let mut left: Vec<&str> = Vec::new();
    if m.ribs
        .keys()
        .any(|&peer| peer != crate::manager::helpers::LOCAL_PEER)
    {
        left.push("ribs");
    }
    push_nonempty!(
        m,
        left,
        adj_ribs_out,
        outbound_prefix_limits,
        outbound_peers,
        peer_metric_series,
        outbound_credit,
        owing_peers,
        owed_row_evicted,
        outbound_session_ids,
        live_sessions,
        retention_owner,
        stale_suppliers,
        superseded_session,
        peer_export_encoders,
        peer_unexportable,
        peer_sendable_families,
        peer_advertised_llgr_families,
        peer_is_ebgp,
        peer_is_rr_client,
        peer_local_roles,
        peer_otc_blocked,
        pending_otc_blocked,
        peer_orr_vantage,
        dirty_peers,
        dirty_since,
        held_policy_since,
        pending_inbound_refresh,
        force_outbound_peers,
        pending_refresh,
        pending_refresh_suppress_eor,
        pending_initial_registrations,
        refresh_in_progress,
        refresh_deadlines,
        refresh_stale_routes,
        refresh_stale_flowspec,
        refresh_stale_evpn,
        refresh_stale_bgpls,
        refresh_stale_vpn,
        refresh_stale_labeled,
        refresh_stale_rtc,
        refresh_stale_counts,
        gr_peers,
        gr_stale_timers,
        llgr_peers,
        llgr_expired_before_sync,
        llgr_peer_config,
        peer_add_path_send_limits,
        peer_per_client_best,
        peer_interpret_rfc1997,
        peer_rs_control,
        peer_asn,
        peer_group,
        peer_bgp_id,
        peer_add_path_send_families,
        peer_orf_filters,
        slow_isolated_peers,
        peer_rt_membership,
        peer_orf_pending,
        peer_may_hold_stale,
        orf_eor_hold,
        orf_eor_cap_passed,
        eor_grace_deadlines,
        policy_filtered_routes,
        export_policy_counters,
        pending_regroup_baseline,
        pending_extra_withdraws,
        hold_exempt_withdrawn,
        helper_stale_exempt,
    );
    if (0..=FILLER_PEER).any(|peer| m.is_initial_member_replay(id(peer))) {
        left.push("initial_member_replays");
    }
    if m.source_departure.is_some() {
        left.push("source_departure");
    }
    if m.first_group_build.is_some() {
        left.push("first_group_build");
    }
    if m.group_ribs.values().any(|group| !group.members.is_empty()) {
        left.push("group members");
    }
    let local = crate::manager::helpers::LOCAL_PEER;
    let leaked = [
        ("loc_rib", m.loc_rib.iter().any(|route| route.peer != local)),
        (
            "loc_rib_vpn",
            m.loc_rib.iter_vpn().any(|route| route.peer != local),
        ),
        (
            "loc_rib_labeled",
            m.loc_rib.iter_labeled().any(|route| route.peer != local),
        ),
        (
            "loc_rib_evpn",
            m.loc_rib.iter_evpn().any(|route| route.peer != local),
        ),
        (
            "loc_rib_bgpls",
            m.loc_rib.iter_bgpls().any(|route| route.peer != local),
        ),
        (
            "loc_rib_rtc",
            m.loc_rib.iter_rtc().any(|route| route.peer != local),
        ),
        (
            "loc_rib_flowspec",
            m.loc_rib.iter_flowspec().any(|route| route.peer != local),
        ),
    ];
    for (name, any) in leaked {
        if any {
            left.push(name);
        }
    }
    assert!(left.is_empty(), "left behind {left:?}");
}
