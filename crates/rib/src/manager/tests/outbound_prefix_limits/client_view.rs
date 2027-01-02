//! What a limited client was sent, against what its usage row and advertised
//! listing report: while a removed or undone limit still owes its recovery,
//! and across the other events that move a client's last slot.

use super::*;
use crate::manager::tests::exportability::MockExactExportEncoder;
use crate::manager::tests::update_groups::community_chain;
use crate::orr::fixtures::{A, X, Y, link_route, v4_interface, v4_neighbor};
use rustbgpd_policy::PolicyChain;
use std::num::NonZeroU64;

const FIRST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 11);
const SECOND: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 12);
const FEED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 13);
fn client(n: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(10, 113, 0, n))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Mode {
    Group,
    Private,
    Pcb,
    Add,
    Orr,
}
const MODES: [Mode; 5] = [Mode::Group, Mode::Private, Mode::Pcb, Mode::Add, Mode::Orr];

fn setup(mode: Mode) -> RibManager {
    let (_, rx) = mpsc::channel(16);
    let mut m = RibManager::new(
        rx,
        dummy_query_rx(),
        None,
        (mode == Mode::Orr).then_some(Ipv4Addr::new(10, 255, 0, 1)),
        BgpMetrics::new(),
    );
    m.test_force_ungrouped = mode == Mode::Private;
    if mode == Mode::Orr {
        register_test_peer(&mut m, peer_v4(FEED), 0);
        topology(&mut m, 1);
    }
    m
}

fn topology(m: &mut RibManager, cost: u32) {
    let announced = [(X, FIRST, cost), (Y, SECOND, 10)]
        .map(|(remote, nh, c)| {
            link_route(
                FEED,
                A,
                remote,
                Some(c),
                &[
                    v4_interface(Ipv4Addr::new(10, 0, A, remote)),
                    v4_neighbor(nh),
                ],
            )
        })
        .into();
    m.handle_update(RibUpdate::BgpLsRoutesReceived {
        session_id: 0,
        peer: peer_v4(FEED),
        announced,
        withdrawn: vec![],
    });
}

type Table = BTreeMap<(Prefix, u32), (PeerId, IpAddr, u32, Vec<u32>)>;
fn insert(table: &mut Table, r: &Route) {
    table.insert(
        (r.prefix, r.path_id),
        (r.peer, r.next_hop, r.local_pref(), r.communities().to_vec()),
    );
}
fn distinct(table: &Table) -> BTreeSet<Prefix> {
    table.keys().map(|k| k.0).collect()
}
fn stored(m: &mut RibManager, peer: PeerId) -> Table {
    listing(m, peer).expect("the advertised listing answers")
}
/// The advertised listing, or `None` while it refuses to answer.
fn listing(m: &mut RibManager, peer: PeerId) -> Option<Table> {
    let (reply, mut rx) = oneshot::channel();
    m.handle_query_routes_page_versioned(
        RouteQueryScope::Advertised { peer },
        None,
        None,
        None,
        64,
        reply,
    );
    let page = match rx.try_recv().unwrap() {
        Ok(page) => page,
        Err(crate::update::RoutePageError::ResyncInProgress) => return None,
        Err(error) => panic!("unexpected listing error {error:?}"),
    };
    assert!(!page.has_more);
    let mut table = Table::new();
    for route in page.routes {
        insert(&mut table, &route);
    }
    Some(table)
}

struct Client {
    peer: PeerId,
    session_id: u64,
    mode: Mode,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    wire: Table,
}
impl Client {
    fn up(
        m: &mut RibManager,
        mode: Mode,
        n: u8,
        session_id: u64,
        previous: u64,
        orf: bool,
        export_policy: Option<PolicyChain>,
    ) -> Self {
        let peer = client(n);
        let (outbound_tx, rx) = mpsc::channel(64);
        m.handle_update(RibUpdate::PeerUp {
            supersedes: NonZeroU64::new(previous),
            peer,
            session_id,
            peer_asn: 65000,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy,
            sendable_families: ipv4_sendable(),
            is_ebgp: mode == Mode::Pcb,
            route_reflector_client: mode == Mode::Orr,
            sole_neighbor: false,
            orr_vantage: (mode == Mode::Orr).then(vantage_at_node_a),
            per_client_best: mode == Mode::Pcb,
            interpret_rfc1997: true,
            add_path_send_families: if mode == Mode::Add {
                add_path_limits(ipv4_sendable(), 2)
            } else {
                vec![]
            },
            negotiated_orf_recv: if orf { ipv4_sendable() } else { vec![] },
            negotiated_llgr_families: vec![],
        });
        assert_eq!(m.outbound_session_ids.get(&peer), Some(&session_id));
        assert_eq!(
            m.grouped_member_of(peer).is_some(),
            !orf && matches!(mode, Mode::Group | Mode::Pcb),
            "mode {mode:?}"
        );
        Self {
            mode,
            peer,
            session_id,
            rx,
            wire: Table::new(),
        }
    }
    fn read(&mut self) {
        while let Ok(u) = self.rx.try_recv().map(delivered) {
            // Only IPv4 is negotiated. A complete enhanced refresh replaces the family.
            if u.refresh_markers
                .iter()
                .any(|m| m.2 == RouteRefreshSubtype::BoRR)
            {
                assert!(
                    u.refresh_markers
                        .iter()
                        .any(|m| m.2 == RouteRefreshSubtype::EoRR)
                );
                self.wire.clear();
            }
            for key in u.unicast_withdrawals() {
                self.wire.remove(key);
            }
            for (i, r) in u.announce.iter().enumerate() {
                if u.announces(i) {
                    insert(&mut self.wire, r);
                }
            }
        }
    }
    fn check(&mut self, m: &mut RibManager, usage: usize, step: &str) {
        self.read();
        let row = ipv4_row(m, self.peer);
        let listed = stored(m, self.peer);
        assert_eq!(
            distinct(&self.wire).len(),
            usage,
            "{:?} {step} delivered {:?} vs {row:?} list {listed:?}",
            self.mode,
            self.wire
        );
        assert_eq!(
            (row.usage, listed),
            (usage as u64, self.wire.clone()),
            "{:?} {step} {row:?}",
            self.mode
        );
        assert_eq!(
            row.headroom,
            row.limit
                .map(|n| n.saturating_sub(u32::try_from(usage).unwrap()))
        );
    }
    fn settle(&mut self, m: &mut RibManager) {
        for _ in 0..64 {
            self.read();
            if !m.resync_tick_pending() {
                break;
            }
            m.resync_dirty_peers_bounded();
        }
        self.read();
        assert!(
            !m.dirty_peers.contains(&self.peer)
                && m.outbound_limit_recovery_for(self.peer).is_empty(),
            "{:?} debt left",
            self.mode
        );
    }
    /// A BMP station connects and gets the client's table again.
    fn replay_to_bmp(&self, m: &mut RibManager, family: (Afi, Safi)) {
        let (replay, _enrolled) = rustbgpd_bmp::BmpReplay::new(Duration::from_mins(1));
        let (done, mut answer) = oneshot::channel();
        m.handle_update(RibUpdate::ReplayPeerOutbound {
            peer: self.peer,
            session_id: self.session_id,
            families: vec![family],
            replay,
            reply: done,
        });
        answer.try_recv().unwrap().unwrap();
    }
    fn refresh(&self, m: &mut RibManager) {
        m.handle_update(RibUpdate::RouteRefreshRequest {
            queued: Arc::new(true.into()),
            peer: self.peer,
            session_id: self.session_id,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        });
    }
    fn filter(&self, m: &mut RibManager, when: WhenToRefresh, only: Option<u8>) {
        let (reply, mut rx) = oneshot::channel();
        let entry = AddressPrefixOrf {
            action: if only.is_some() {
                OrfAction::Add
            } else {
                OrfAction::RemoveAll
            },
            match_: OrfMatch::Permit,
            sequence: 1,
            min_len: 0,
            max_len: 0,
            prefix: only.map(v4),
        };
        m.handle_update(RibUpdate::PeerOrfUpdate {
            peer: self.peer,
            session_id: self.session_id,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            when,
            groups: vec![vec![entry]],
            reply,
        });
        rx.try_recv().unwrap().unwrap();
    }
    fn policy(&self, m: &mut RibManager, export_policy: Option<PolicyChain>) {
        let (reply, mut rx) = oneshot::channel();
        m.handle_update(RibUpdate::ReplacePeerExportPolicy {
            peer: self.peer,
            expected_registration: None,
            export_policy,
            reply,
        });
        rx.try_recv().unwrap().unwrap();
    }
    fn down(self, m: &mut RibManager) {
        m.handle_update(RibUpdate::PeerDown {
            peer: self.peer,
            session_id: self.session_id,
        });
        drain_source_departure(m);
    }
    // Unlimited, equivalent late join. Compare only the admitted subset if capacity binds.
    fn compare(
        &mut self,
        m: &mut RibManager,
        usage: usize,
        policy: Option<PolicyChain>,
        orf: Option<u8>,
        step: &str,
    ) {
        self.settle(m);
        self.check(m, usage, step);
        let mut fresh = Self::up(m, self.mode, 99, 1, 0, orf.is_some(), policy);
        if orf.is_some() {
            fresh.filter(m, WhenToRefresh::Immediate, orf);
        }
        fresh.settle(m);
        let allowed = distinct(&fresh.wire);
        fresh.check(m, allowed.len(), "reference");
        let sent = distinct(&self.wire);
        assert!(sent.is_subset(&allowed), "{step} {sent:?} vs {allowed:?}");
        assert!(
            sent.len() == allowed.len() || ipv4_row(m, self.peer).headroom == Some(0),
            "{step}: unfilled slot"
        );
        fresh.wire.retain(|k, _| sent.contains(&k.0));
        // Path IDs are local to the session; compare the selected multiset across sessions.
        let selected = |table: &Table| {
            let mut rows: Vec<_> = table.iter().map(|(&(p, _), r)| (p, r.clone())).collect();
            rows.sort();
            rows
        };
        assert_eq!(
            selected(&self.wire),
            selected(&fresh.wire),
            "{:?} {step}",
            self.mode
        );
        fresh.down(m);
        self.settle(m);
        self.check(m, usage, "after reference leaves");
    }
}

fn config(n: Option<u32>) -> OutboundPrefixLimitConfig {
    limit_config(&[(client(1), n, None)], &[])
}
fn send(m: &mut RibManager, src: Ipv4Addr, n: u8, lp: u32) {
    let Prefix::V4(prefix) = v4(n) else {
        unreachable!()
    };
    announce(m, peer_v4(src), vec![make_route_with_lp(prefix, src, lp)]);
}
fn gone(m: &mut RibManager, src: Ipv4Addr, n: u8) {
    withdraw(m, peer_v4(src), vec![(v4(n), 0)]);
}
fn full(mode: Mode, orf: bool) -> (RibManager, Client) {
    let mut m = setup(mode);
    install(&mut m, 1, config(Some(1)));
    let mut c = Client::up(&mut m, mode, 1, 1, 0, orf, None);
    if orf {
        c.refresh(&mut m);
        c.settle(&mut m);
    }
    send(&mut m, FIRST, 1, 100);
    send(&mut m, FIRST, 2, 100);
    c.check(&mut m, 1, "full");
    assert_eq!(distinct(&c.wire), BTreeSet::from([v4(1)]));
    assert!(ipv4_row(&m, c.peer).blocking);
    (m, c)
}

#[test]
fn a_per_client_best_client_keeps_its_last_slot_when_it_is_also_the_source() {
    for busy in [false, true] {
        let (mut m, mut c) = full(Mode::Pcb, false);
        let mut sibling = Client::up(&mut m, Mode::Pcb, 2, 1, 0, false, None);
        sibling.check(&mut m, 2, "sibling joins");
        let held = busy.then(|| fill_writer(&m, c.peer));
        let IpAddr::V4(local) = c.peer.addr() else {
            unreachable!()
        };
        let Prefix::V4(p) = v4(1) else { unreachable!() };
        m.handle_update(
            crate::manager::tests::lifecycle::test_session_routes_received(
                c.peer,
                1,
                vec![make_route_with_lp(p, local, 300)],
            ),
        );
        drain_route_chunks(&mut m);
        sibling.check(&mut m, 2, "sibling sees own lane winner");
        assert_eq!(sibling.wire[&(v4(1), 0)].0, c.peer);
        sibling.down(&mut m);
        send(&mut m, SECOND, 1, 200);
        drop(held);
        c.settle(&mut m);
        c.check(&mut m, 1, "substitution for own winner");
        assert_eq!(c.wire[&(v4(1), 0)].0, peer_v4(SECOND));
        gone(&mut m, FIRST, 1);
        gone(&mut m, SECOND, 1);
        c.settle(&mut m);
        c.check(&mut m, 1, "no runner up");
        assert_eq!(distinct(&c.wire), BTreeSet::from([v4(2)]));
        m.handle_update(RibUpdate::RoutesReceived {
            session_id: 1,
            peer: c.peer,
            announced: vec![],
            withdrawn: vec![(v4(1), 0)],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut m);
        c.compare(&mut m, 1, None, None, "after own route withdrawn");
    }
}

#[test]
fn a_vantage_change_moves_a_limited_client_to_the_new_best_paths() {
    for orf in [false, true] {
        let (mut m, mut c) = full(Mode::Orr, orf);
        for n in [1, 2] {
            send(&mut m, SECOND, n, 100);
        }
        c.compare(&mut m, 1, None, None, "near X");
        assert_eq!(c.wire[&(v4(1), 0)].0, peer_v4(FIRST));
        let held = fill_writer(&m, c.peer);
        topology(&mut m, 100);
        gone(&mut m, FIRST, 1);
        send(&mut m, FIRST, 1, 100);
        c.refresh(&mut m);
        drop(held);
        c.compare(&mut m, 1, None, None, "near Y");
        assert_eq!(c.wire[&(v4(1), 0)].0, peer_v4(SECOND));
        install(&mut m, 2, config(None));
        c.compare(&mut m, 2, None, None, "both near Y");
        assert!(c.wire.values().all(|r| r.0 == peer_v4(SECOND)));
    }
}

#[test]
fn an_address_filter_change_moves_the_last_slot() {
    for mode in MODES {
        for defer in [false, true] {
            let (mut m, mut c) = full(mode, true);
            send(&mut m, SECOND, 2, 150);
            let held = fill_writer(&m, c.peer);
            c.filter(
                &mut m,
                if defer {
                    WhenToRefresh::Defer
                } else {
                    WhenToRefresh::Immediate
                },
                Some(2),
            );
            if defer {
                c.refresh(&mut m);
            }
            drop(held);
            c.compare(&mut m, 1, None, Some(2), "filter swaps slot");
            assert_eq!(distinct(&c.wire), BTreeSet::from([v4(2)]));
            c.filter(&mut m, WhenToRefresh::Immediate, None);
            c.compare(&mut m, 1, None, None, "clear filter");
            install(&mut m, 2, config(None));
            c.compare(&mut m, 2, None, None, "remove after filter");
        }
    }
}

#[test]
fn an_undone_limit_recovers_with_a_full_writer_and_a_refresh() {
    for mode in MODES {
        for prior in [None, Some(4)] {
            for staged in [true, false] {
                let mut m = setup(mode);
                install(&mut m, 1, config(prior));
                let mut c = Client::up(&mut m, mode, 1, 1, 0, false, None);
                send(&mut m, FIRST, 1, 100);
                prepare(&mut m, 2, config(Some(1))).unwrap();
                if staged {
                    stage(&mut m, 2).unwrap();
                } else {
                    apply(&mut m, 2, true).unwrap();
                }
                send(&mut m, FIRST, 2, 100);
                c.check(&mut m, 1, "trial");
                let held = fill_writer(&m, c.peer);
                send(&mut m, SECOND, 1, 150);
                send(&mut m, FIRST, 3, 100);
                if staged {
                    apply(&mut m, 2, false).unwrap();
                } else {
                    install(&mut m, 3, config(prior));
                }
                assert_eq!(ipv4_row(&m, c.peer).limit, prior);
                c.refresh(&mut m);
                drop(held);
                c.compare(&mut m, 3, None, None, "undo + refresh");
            }
        }
    }
}

fn removal(mode: Mode, rollback: bool) -> (RibManager, Client) {
    let mut m = setup(mode);
    let mut c = Client::up(&mut m, mode, 1, 1, 0, false, None);
    prepare(&mut m, 1, config(Some(1))).unwrap();
    if rollback {
        stage(&mut m, 1).unwrap();
    } else {
        apply(&mut m, 1, true).unwrap();
    }
    send(&mut m, FIRST, 1, 100);
    send(&mut m, FIRST, 2, 100);
    c.check(&mut m, 1, "held before removal");
    if rollback {
        apply(&mut m, 1, false).unwrap();
    } else {
        install(&mut m, 2, config(None));
    }
    assert_eq!(m.outbound_limit_recovery_for(c.peer), [Afi::Ipv4]);
    (m, c)
}

/// The count query, the BMP statistics and the gauges name what was sent.
fn counts_agree(m: &mut RibManager, c: &Client) {
    let sent = distinct(&c.wire).len();
    let (reply, mut count) = oneshot::channel();
    m.handle_query_advertised_count(c.peer, reply);
    assert_eq!(count.try_recv().unwrap(), sent, "{:?} count", c.mode);
    let (reply, mut stats) = oneshot::channel();
    m.handle_query_bmp_peer_stats(reply);
    let bmp: u64 = stats.try_recv().unwrap().adj_rib_out_post[&c.peer]
        .iter()
        .filter(|(family, _)| *family == (Afi::Ipv4, Safi::Unicast))
        .map(|(_, count)| count)
        .sum();
    assert_eq!(bmp, sent as u64, "{:?} BMP", c.mode);
    let row = m.neighbor_rib_snapshot(c.peer);
    let unicast = [((Afi::Ipv4, Safi::Unicast), sent as u64)];
    let families = &unicast[..usize::from(sent != 0)];
    assert_eq!(row.advertised_families, families, "{:?} row", c.mode);
    let label = c.peer.label();
    let gauge = |name| {
        let labels = [("peer", label.as_str()), ("family", "ipv4_unicast")];
        gauge_metric_value(&m.metrics, name, &labels)
    };
    for name in ["bgp_outbound_prefix_usage", "bgp_rib_adj_out_prefixes"] {
        assert_eq!(
            gauge(name),
            f64::from(u32::try_from(sent).unwrap()),
            "{:?} {name}",
            c.mode
        );
    }
    // The removed maximum has no series.
    assert_eq!(gauge("bgp_outbound_prefix_limit"), 0.0, "{:?}", c.mode);
}

fn waiting(mode: Mode, rollback: bool) {
    let (mut m, mut c) = removal(mode, rollback);
    let held = fill_writer(&m, c.peer);
    assert!(!m.drain_outbound_limit_recovery());
    // A replay the writer refuses puts the accounting back.
    assert!(matches!(
        m.send_route_refresh_response_inner(
            c.peer,
            Afi::Ipv4,
            Safi::Unicast,
            FamilyReplayKind::PrefixLimitRecovery,
        ),
        FamilyReplayOutcome::Failed(_)
    ));
    let row = ipv4_row(&m, c.peer);
    let listed = stored(&mut m, c.peer);
    c.read();
    counts_agree(&mut m, &c);
    let explained = |m: &mut RibManager, prefix| {
        let explained = explain_export(m, client(1), prefix);
        (explained.decision, explained.already_advertised)
    };
    let sent = explained(&mut m, v4(1));
    let unsent = explained(&mut m, v4(2));
    assert_eq!(unsent, (crate::update::ExplainDecision::Advertise, false));
    let before = c.wire.clone();
    assert_eq!((row.limit, row.headroom), (None, None));
    drop(held);
    c.compare(&mut m, 2, None, None, "after recovery");
    counts_agree(&mut m, &c);
    assert_eq!(explained(&mut m, v4(1)), sent, "{mode:?}");
    assert!(
        !m.outbound_prefix_limits.contains_key(&c.peer),
        "{mode:?}: the removed limit's accounting outlived its recovery"
    );
    assert_eq!(
        (row.usage, listed),
        (1, before),
        "{mode:?} rollback={rollback} unsent while full"
    );
}
#[test]
fn a_removed_limit_reports_what_a_grouped_client_was_sent() {
    waiting(Mode::Group, false);
}
#[test]
fn an_undone_limit_reports_what_a_per_client_best_client_was_sent() {
    waiting(Mode::Pcb, true);
}
#[test]
fn a_removed_limit_reports_what_an_ungrouped_client_was_sent() {
    for mode in [Mode::Private, Mode::Add, Mode::Orr] {
        waiting(mode, false);
        waiting(mode, true);
    }
}

/// The replay after a raised limit leaves out unchanged Add-Path rows, except
/// for a client that is behind: the withdrawals such a client is owed are the
/// rows it was sent that the replay does not name.
#[test]
fn a_raised_limit_keeps_the_rows_of_an_add_path_client_that_is_behind() {
    let mut m = setup(Mode::Add);
    install(&mut m, 1, config(Some(2)));
    let mut c = Client::up(&mut m, Mode::Add, 1, 1, 0, false, None);
    for n in 1..=3 {
        send(&mut m, FIRST, n, 100);
    }
    c.check(&mut m, 2, "full");
    let held = fill_writer(&m, c.peer);
    gone(&mut m, FIRST, 2);
    // An owed list over its cap leaves a client outside a group to a resync.
    m.drop_peer_owing(c.peer);
    m.mark_outbound_dirty(c.peer);
    install(&mut m, 2, config(Some(3)));
    drop(held);
    assert!(m.drain_outbound_limit_recovery());
    c.check(&mut m, 2, "after the recovery");
    assert_eq!(distinct(&c.wire), BTreeSet::from([v4(1), v4(3)]));
    c.compare(&mut m, 2, None, None, "after the resync");
}

#[test]
fn a_limit_edit_after_a_dirty_group_departure_fills_every_slot() {
    for mode in [Mode::Group, Mode::Pcb] {
        for proof in [true, false] {
            for rejoin in [true, false] {
                for cap in [Some(1), Some(2), None] {
                    let (mut m, mut c) = full(mode, false);
                    if !proof {
                        m.pending_group_admitted.set_test_daemon_limit(0);
                    }
                    let held = fill_writer(&m, c.peer);
                    gone(&mut m, FIRST, 1);
                    assert!(m.dirty_peers.contains(&c.peer));
                    let slow = |slow| RibUpdate::PeerSlowState {
                        peer: c.peer,
                        session_id: c.session_id,
                        slow,
                    };
                    m.handle_update(slow(true));
                    assert!(m.grouped_member_of(c.peer).is_none());
                    send(&mut m, SECOND, 2, 200);
                    send(&mut m, SECOND, 3, 100);
                    if rejoin {
                        m.handle_update(slow(false));
                    }
                    install(&mut m, 2, config(cap));
                    let mut sibling = Client::up(&mut m, mode, 5, 1, 0, false, None);
                    sibling.check(&mut m, 2, "sibling of dirty leaver");
                    sibling.down(&mut m);
                    drop(held);
                    c.compare(
                        &mut m,
                        if cap == Some(1) { 1 } else { 2 },
                        None,
                        None,
                        &format!("proof={proof} rejoin={rejoin} cap={cap:?}"),
                    );
                    gone(&mut m, SECOND, 3);
                    c.compare(&mut m, 1, None, None, "only replacement left");
                }
            }
        }
    }
}

#[test]
fn a_removed_ipv6_limit_reports_what_was_sent_while_ipv4_stays_limited() {
    let mut m = setup(Mode::Group);
    let peer = client(1);
    let mut rx = register_peer_with_families(&mut m, peer, &dual_stack_sendable());
    let src = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 22);
    install(&mut m, 1, limit_config(&[(peer, Some(1), Some(1))], &[]));
    for i in [1, 2] {
        send(&mut m, FIRST, i, 100);
        announce(
            &mut m,
            PeerId::from_addr(src.into()),
            source_v6_routes(src, &[u16::from(i)]),
        );
    }
    let mut wire = wire_prefixes(&mut rx);
    assert_eq!(wire, HashSet::from([v4(1), v6(1)]));
    let held = fill_writer(&m, peer);
    install(&mut m, 2, config(Some(1)));
    assert!(!m.drain_outbound_limit_recovery());
    let usage = family_row(&m, peer, "ipv6_unicast").usage;
    let listed = advertised_prefixes(&mut m, peer);
    let before = wire.clone();
    drop(held);
    drain_resync_ticks(&mut m);
    apply_to_wire(&mut rx, &mut wire);
    assert_eq!(wire, advertised_prefixes(&mut m, peer));
    assert_eq!(wire, HashSet::from([v4(1), v6(1), v6(2)]));
    assert_eq!(family_row(&m, peer, "ipv6_unicast").usage, 2);
    let mut reference = register_peer_with_families_after_routes(&mut m, client(2));
    let mut expected = wire_prefixes(&mut reference);
    assert!(expected.remove(&v4(2)));
    assert_eq!(wire, expected);
    assert_eq!((usage, listed), (1, before));
}

fn register_peer_with_families_after_routes(
    m: &mut RibManager,
    peer: PeerId,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (tx, rx) = mpsc::channel(16);
    m.handle_update(crate::manager::tests::lifecycle::session_peer_up(
        peer,
        1,
        tx,
        dual_stack_sendable(),
    ));
    rx
}

#[test]
fn a_limit_set_again_before_the_recovery_is_accepted() {
    for mode in MODES {
        let (mut m, mut c) = removal(mode, false);
        let held = fill_writer(&m, c.peer);
        assert!(!m.drain_outbound_limit_recovery());
        let prepared = prepare(&mut m, 3, config(Some(1)));
        drop(held);
        if prepared.is_ok() {
            apply(&mut m, 3, true).unwrap();
        }
        c.compare(
            &mut m,
            if prepared.is_ok() { 1 } else { 2 },
            None,
            None,
            "after reinstall",
        );
        assert!(
            prepared.is_ok(),
            "{mode:?}: one sent, preflight {prepared:?}"
        );
    }
}

/// Both families lose their limit, and only the IPv4 recovery has been
/// accepted when the limits come back.
#[test]
fn a_limit_set_again_after_one_family_recovered_holds_the_other() {
    let mut m = setup(Mode::Group);
    let peer = client(1);
    let mut rx = register_peer_with_families(&mut m, peer, &dual_stack_sendable());
    let src = Ipv6Addr::new(0x2001, 0xdb8, 0, 1, 0, 0, 0, 22);
    let both = |v4, v6| limit_config(&[(peer, v4, v6)], &[]);
    install(&mut m, 1, both(Some(1), Some(1)));
    for i in [1, 2] {
        send(&mut m, FIRST, i, 100);
        announce(
            &mut m,
            PeerId::from_addr(src.into()),
            source_v6_routes(src, &[u16::from(i)]),
        );
    }
    let mut wire = wire_prefixes(&mut rx);
    install(&mut m, 2, both(None, None));
    assert!(m.drain_outbound_limit_recovery());
    apply_to_wire(&mut rx, &mut wire);
    assert_eq!(wire, HashSet::from([v4(1), v4(2), v6(1)]));
    assert_eq!(wire, advertised_prefixes(&mut m, peer));
    assert_eq!(ipv4_row(&m, peer).usage, 2);
    assert_eq!(family_row(&m, peer, "ipv6_unicast").usage, 1);

    // The client holds both IPv4 prefixes, but one IPv6 prefix.
    assert!(prepare(&mut m, 3, both(Some(1), Some(1))).is_err());
    install(&mut m, 4, both(Some(2), Some(1)));
    drain_resync_ticks(&mut m);
    apply_to_wire(&mut rx, &mut wire);
    assert_eq!(wire, HashSet::from([v4(1), v4(2), v6(1)]));
    assert_eq!(wire, advertised_prefixes(&mut m, peer));
    let row = family_row(&m, peer, "ipv6_unicast");
    assert_eq!((row.usage, row.limit, row.blocking), (1, Some(1), true));
}

/// A removed limit withholds nothing: a route that arrives before the
/// recovery goes out at once, and a new limit counts it.
#[test]
fn a_route_sent_before_the_recovery_counts_against_a_new_limit() {
    for mode in MODES {
        let (mut m, mut c) = removal(mode, false);
        send(&mut m, FIRST, 3, 100);
        c.check(&mut m, 2, "new route");
        assert_eq!(distinct(&c.wire), BTreeSet::from([v4(1), v4(3)]));
        assert!(prepare(&mut m, 3, config(Some(1))).is_err());
        install(&mut m, 4, config(Some(2)));
        c.compare(&mut m, 2, None, None, "limit at what was sent");
        assert_eq!(distinct(&c.wire), BTreeSet::from([v4(1), v4(3)]));
        assert!(ipv4_row(&m, c.peer).blocking);
    }
}

#[test]
fn a_client_flap_before_the_recovery_starts_from_an_empty_table() {
    for mode in MODES {
        for again in [None, Some(1)] {
            let (mut m, c) = removal(mode, false);
            let held = fill_writer(&m, c.peer);
            assert!(!m.drain_outbound_limit_recovery());
            c.down(&mut m);
            drop(held);
            assert!(!m.outbound_prefix_limits.contains_key(&client(1)));
            assert!(!m.outbound_limit_recovery_pending());
            if again.is_some() {
                install(&mut m, 3, config(again));
            }
            let mut c = Client::up(&mut m, mode, 1, 2, 0, false, None);
            let usage = if again.is_some() { 1 } else { 2 };
            c.compare(&mut m, usage, None, None, "after the flap");
        }
    }
}

/// An export policy change moves the client to another group while its writer
/// is full. Usage keeps describing what it was sent, the listing either does
/// or refuses, and a limit set again at that count holds.
#[test]
fn an_export_policy_change_before_the_recovery_keeps_what_was_sent() {
    for mode in MODES {
        for again in [None, Some(1)] {
            let (mut m, mut c) = removal(mode, false);
            let held = fill_writer(&m, c.peer);
            let policy = Some(community_chain(12345));
            c.policy(&mut m, policy.clone());
            let row = ipv4_row(&m, c.peer);
            c.read();
            assert_eq!((row.usage, row.limit), (1, None), "{mode:?}");
            if let Some(listed) = listing(&mut m, c.peer) {
                assert_eq!(listed, c.wire, "{mode:?}");
            }
            if again.is_some() {
                install(&mut m, 3, config(again));
            }
            drop(held);
            let usage = if again.is_some() { 1 } else { 2 };
            c.compare(&mut m, usage, policy, None, "after the policy change");
        }
    }
}

/// What else happens to a client while its resync owes the withdrawal of a
/// route that its group no longer has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Meanwhile {
    Nothing,
    Refresh,
    LimitAgain,
    GroupLeft,
    GroupLeftAndJoined,
    PolicyChanged,
    FilterGate,
    PagedResync,
    Flap,
}

/// The client holds one route, and no record names its keys. The group lost
/// that route while the queue was full, so only the resync can withdraw it.
/// A recovery that announced the other route first, and dropped the record of
/// what was sent, would leave the client with two routes and a usage of one.
/// The recovery waits, and the wait ends whatever happens in between.
#[test]
fn a_recovery_waits_for_the_withdrawals_a_resync_owes() {
    for mode in [Mode::Group, Mode::Pcb] {
        for meanwhile in [
            Meanwhile::Nothing,
            Meanwhile::Refresh,
            Meanwhile::LimitAgain,
            Meanwhile::GroupLeft,
            Meanwhile::GroupLeftAndJoined,
            Meanwhile::PolicyChanged,
            Meanwhile::FilterGate,
            Meanwhile::PagedResync,
            Meanwhile::Flap,
        ] {
            let what = format!("{mode:?} {meanwhile:?}");
            let (mut m, mut c) = full(mode, false);
            m.pending_group_admitted.set_test_peer_limit(0);
            let held = fill_writer(&m, c.peer);
            gone(&mut m, FIRST, 1);
            assert!(m.dirty_peers.contains(&c.peer), "{what}");
            assert!(!m.pending_group_admitted.contains_key(&c.peer), "{what}");
            install(&mut m, 2, config(None));
            let family = (Afi::Ipv4, Safi::Unicast);
            let slow = |slow| RibUpdate::PeerSlowState {
                peer: client(1),
                session_id: 1,
                slow,
            };
            let mut policy = None;
            match meanwhile {
                Meanwhile::Nothing => {}
                Meanwhile::Refresh => c.refresh(&mut m),
                Meanwhile::LimitAgain => install(&mut m, 3, config(Some(1))),
                Meanwhile::GroupLeft => m.handle_update(slow(true)),
                Meanwhile::GroupLeftAndJoined => {
                    m.handle_update(slow(true));
                    m.handle_update(slow(false));
                }
                Meanwhile::PolicyChanged => {
                    policy = Some(community_chain(12345));
                    c.policy(&mut m, policy.clone());
                }
                Meanwhile::FilterGate => {
                    m.peer_orf_pending.insert(c.peer, HashSet::from([family]));
                }
                Meanwhile::PagedResync => m.initial_member_replays.min_routes = Some(1),
                Meanwhile::Flap => {
                    c.down(&mut m);
                    c = Client::up(&mut m, mode, 1, 2, 0, false, None);
                }
            }
            drop(held);
            let covered = |m: &RibManager, c: &mut Client, step| {
                c.read();
                let (usage, sent) = (ipv4_row(m, c.peer).usage, distinct(&c.wire).len());
                assert!(usage >= sent as u64, "{what} {step}: {usage} for {sent}");
            };
            covered(&m, &mut c, "at the start");
            m.drain_outbound_limit_recovery();
            covered(&m, &mut c, "after the recovery attempt");
            for _ in 0..4 {
                m.resync_dirty_peers_bounded();
                covered(&m, &mut c, "after a tick");
                m.advance_pending_initial_registration();
            }
            if meanwhile == Meanwhile::FilterGate {
                assert!(m.peer_has_outbound_limit_recovery(c.peer), "{what}");
                c.refresh(&mut m);
            }
            c.compare(&mut m, 1, policy, None, &what);
            assert_eq!(distinct(&c.wire), BTreeSet::from([v4(2)]), "{what}");
            assert_eq!(
                m.outbound_prefix_limits.contains_key(&c.peer),
                meanwhile == Meanwhile::LimitAgain,
                "{what}"
            );
        }
    }
}

/// The withheld route goes away. The client then holds the whole table at its
/// maximum. The group's count ends the blocking episode of a grouped client at
/// once. For a client on its own no message says so, and the episode stays open.
/// A complete resync withholds nothing and ends it, and so do a resend, a
/// refresh by the operator or the client, a BMP replay, a raise, and room under
/// the maximum after a resync behind a gate. A refresh that still withholds it
/// does not. The next withheld route opens a new episode.
#[test]
fn a_resync_ends_the_episode_of_a_withheld_route_that_went_away() {
    const ENDS: [&str; 8] = [
        "resync",
        "resend",
        "refresh-out",
        "enhanced refresh-out",
        "route refresh",
        "BMP replay",
        "raise",
        "gate",
    ];
    let family = (Afi::Ipv4, Safi::Unicast);
    for (mode, end) in MODES
        .into_iter()
        .flat_map(|mode| ENDS.map(|end| (mode, end)))
    {
        let case = format!("{mode:?}, {end}");
        let mut m = setup(mode);
        if end == "enhanced refresh-out" {
            m.handle_update(RibUpdate::SetPeerGracefulRestartContext {
                peer: client(1),
                session_id: 1,
                peer_restart_state: false,
                peer_gr_helper: false,
                peer_restart_time: 0,
                peer_gr_families: vec![],
                peer_enhanced_refresh: true,
                peer_llgr_families: vec![],
                local_llgr_stale_time: 0,
            });
        }
        if end == "BMP replay" {
            m.handle_update(RibUpdate::SetPeerExportEncoder {
                peer: client(1),
                session_id: 1,
                encoder: MockExactExportEncoder::accepting(1),
            });
        }
        let mut c = Client::up(&mut m, mode, 1, 1, 0, false, None);
        install(&mut m, 1, config(Some(1)));
        send(&mut m, FIRST, 1, 100);
        send(&mut m, FIRST, 2, 100);
        c.settle(&mut m);
        m.mark_outbound_dirty(c.peer);
        c.settle(&mut m);
        assert!(ipv4_row(&m, c.peer).blocking, "{case}: a route is withheld");
        c.refresh(&mut m);
        c.settle(&mut m);
        assert!(ipv4_row(&m, c.peer).blocking, "{case}: still withheld");

        send(&mut m, FIRST, 3, 100);
        gone(&mut m, FIRST, 3);
        assert!(ipv4_row(&m, c.peer).blocking, "{case}: one still withheld");
        gone(&mut m, FIRST, 2);
        assert!(!m.outbound_limit_recovery_pending(), "{case}");
        let grouped = m.grouped_member_of(c.peer).is_some();
        assert_eq!(ipv4_row(&m, c.peer).blocking, !grouped, "{case}");
        match end {
            "resend" => {
                let (reply, mut rx) = oneshot::channel();
                m.handle_update(RibUpdate::RefreshPeerOutbound {
                    peer: c.peer,
                    reply,
                    done: None,
                });
                rx.try_recv().unwrap().unwrap();
            }
            "refresh-out" | "enhanced refresh-out" => {
                let (reply, mut rx) = oneshot::channel();
                m.handle_update(RibUpdate::OperatorRefreshOutbound {
                    peer: c.peer,
                    reply,
                });
                rx.try_recv().unwrap().unwrap();
                let owed = m.pending_refresh.contains_key(&c.peer);
                assert_eq!(owed, end == "enhanced refresh-out", "{case}");
            }
            "route refresh" => c.refresh(&mut m),
            "BMP replay" => c.replay_to_bmp(&mut m, family),
            "raise" => install(&mut m, 2, config(Some(2))),
            "gate" => {
                m.peer_orf_pending.insert(c.peer, HashSet::from([family]));
                m.mark_outbound_dirty(c.peer);
                c.settle(&mut m);
                let row = ipv4_row(&m, c.peer);
                assert_eq!(row.blocking, !grouped, "{case}: not yet known");
                m.peer_orf_pending.remove(&c.peer);
                gone(&mut m, FIRST, 1);
            }
            _ => {
                m.mark_outbound_dirty(c.peer);
            }
        }
        c.settle(&mut m);
        assert!(!ipv4_row(&m, c.peer).blocking, "{case}");
        for n in 1..=4 {
            send(&mut m, FIRST, n, 100);
        }
        c.settle(&mut m);
        assert!(ipv4_row(&m, c.peer).blocking, "{case}: a new episode");
        c.check(&mut m, if end == "raise" { 2 } else { 1 }, &case);
    }
}
