//! The EVPN routes of a departed source leave in pages, after its unicast
//! routes.

use super::super::evpn::make_evpn_macip;
use super::super::timer_cutoffs::restart;
use super::*;
use crate::manager::source_departure::{
    DELIVERY_UNIT_BUDGET, QUIET_UNIT_RECEIVER_KEYS, WIDE_KEYS_PER_PAGE, set_quiet_row_cost,
    set_quiet_unit_costs,
};
use crate::route::EvpnRibRoute;
use rustbgpd_wire::EvpnRouteKey;

const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);

fn mac(source: Ipv4Addr, index: u32) -> EvpnRibRoute {
    let [a, b, c, d] = index.to_be_bytes();
    make_evpn_macip(source, [2, 0, a, b, c, d], None, false)
}

fn evpn_update(source: Ipv4Addr, session_id: u64, rows: Vec<EvpnRibRoute>) -> RibUpdate {
    let mut update = test_session_routes_received(peer_v4(source), session_id, vec![]);
    let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut update else {
        unreachable!()
    };
    *evpn_announced = rows;
    update
}

fn feed(manager: &mut RibManager, source: Ipv4Addr, rows: impl Iterator<Item = EvpnRibRoute>) {
    let rows: Vec<_> = rows.collect();
    for batch in rows.chunks(ROUTES_RECEIVED_CHUNK_SIZE) {
        manager.handle_update(evpn_update(source, 0, batch.to_vec()));
        drain_route_chunks(manager);
    }
}

fn evpn_join(
    manager: &mut RibManager,
    index: u8,
    encoded_len: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(Ipv4Addr::new(192, 0, 2, index + 1));
    manager.handle_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 1,
        encoder: ReusableExactExportEncoder::with_limits(
            u64::from(index) + 1,
            1,
            encoded_len,
            4_096,
        ),
    });
    let (outbound_tx, receiver) = mpsc::channel(1_024);
    let mut up = test_peer_up(peer, 1, outbound_tx);
    let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = evpn_sendable();
    manager.handle_update(up);
    receiver
}

/// A manager with both sources registered and `clients` EVPN receivers.
fn setup(
    clients: u8,
) -> (
    mpsc::Sender<RibUpdate>,
    RibManager,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.outbound_row_credit_override = None;
    for source in [SOURCE, OTHER] {
        register_test_peer(&mut manager, peer_v4(source), 0);
    }
    let receivers = (0..clients)
        .map(|index| evpn_join(&mut manager, index, 64))
        .collect();
    (tx, manager, receivers)
}

/// Announced routes with their source and withdrawn keys, in order.
#[derive(Default)]
struct Sent {
    announced: Vec<(EvpnRouteKey, PeerId)>,
    withdrawn: Vec<EvpnRouteKey>,
}

fn take(receiver: &mut mpsc::Receiver<OutboundRouteUpdate>, sent: &mut Sent) {
    while let Ok(update) = receiver.try_recv().map(delivered) {
        (sent.announced)
            .extend((update.evpn_announce.iter()).map(|route| (route.key(), route.peer)));
        sent.withdrawn.extend(update.evpn_withdraw);
    }
}

thread_local! {
    static SLOTS: Cell<usize> = const { Cell::new(0) };
    static PROBE_DURING_DEPARTURE: Cell<bool> = const { Cell::new(false) };
}

const PROBE: u32 = 0x00ff_ffff;

fn observe_probe(manager: &RibManager) {
    if manager.source_departure.is_some()
        && manager.loc_rib.get_evpn(&mac(OTHER, PROBE).key()).is_some()
    {
        PROBE_DURING_DEPARTURE.set(true);
    }
}

/// Poll the actor through the departure of a source whose `rows` another
/// source also has. Returns the most receiver-rows and slots of one poll.
async fn peaks(clients: u8, rows: u32) -> [usize; 2] {
    let (tx, mut manager, mut receivers) = setup(clients);
    for source in [SOURCE, OTHER] {
        feed(&mut manager, source, (0..rows).map(|row| mac(source, row)));
    }
    let mut before = Sent::default();
    for receiver in &mut receivers {
        take(receiver, &mut before);
    }
    manager.replacement_readiness_test_hook = Some(Arc::new(|stage| {
        if stage == "peer_down_collect_evpn" {
            SLOTS.set(SLOTS.get() + 1);
        }
    }));
    manager.actor_turn_check = Some(observe_probe);
    PROBE_DURING_DEPARTURE.set(false);
    SLOTS.set(0);
    take_receiver_rows();
    // The clock stands still, so no unit ends early.
    set_quiet_unit_costs(Some([Duration::ZERO; 2]));
    tx.try_send(down(SOURCE)).unwrap();
    let mut sender = Some(tx);
    let mut peak = [0; 2];
    let mut sent: Vec<_> = (0..clients).map(|_| Sent::default()).collect();
    let mut actor = Box::pin(manager.run_actor());
    let manager = poll_fn(|cx| {
        let result = actor.as_mut().poll(cx);
        peak[0] = peak[0].max(take_receiver_rows());
        peak[1] = peak[1].max(SLOTS.replace(0));
        for (receiver, sent) in receivers.iter_mut().zip(&mut sent) {
            take(receiver, sent);
        }
        if let Some(tx) = sender.take() {
            tx.try_send(evpn_update(OTHER, 0, vec![mac(OTHER, PROBE)]))
                .unwrap();
        }
        result
    })
    .await;
    set_quiet_unit_costs(None);
    assert_paced_fallbacks(&manager.metrics, &[]);
    let expected: BTreeSet<_> = (0..rows)
        .chain([PROBE])
        .map(|row| mac(OTHER, row).key())
        .collect();
    for sent in sent {
        assert_eq!(sent.withdrawn, []);
        assert!((sent.announced.iter()).all(|(_, peer)| *peer == peer_v4(OTHER)));
        assert_eq!(sent.announced.len(), expected.len(), "each key once");
        let keys: BTreeSet<_> = sent.announced.into_iter().map(|(key, _)| key).collect();
        assert_eq!(keys, expected);
    }
    assert!(
        PROBE_DURING_DEPARTURE.get(),
        "another source's UPDATE waited for the whole departure"
    );
    peak
}

#[tokio::test(start_paused = true)]
async fn evpn_departure_work_per_poll_does_not_grow_with_the_table() {
    for clients in [8, 32] {
        let small = peaks(clients, 8_192).await;
        let large = peaks(clients, 16_384).await;
        println!("{clients} clients: receiver-rows and slots of one poll {small:?}, {large:?}");
        assert_eq!(small, large);
        assert!(large[0] <= QUIET_UNIT_RECEIVER_KEYS, "{large:?}");
        assert!(large[1] <= QUIET_UNIT_RECEIVER_KEYS, "{large:?}");
    }
}

/// A unit stops between two clients once it has used its time. One client
/// can take longer than that: each unit still serves one.
#[tokio::test(start_paused = true)]
async fn evpn_departure_unit_stops_between_clients_and_always_serves_one() {
    const CLIENTS: u8 = 6;
    const PAGE: usize = 4;
    for (row_cost, served) in [(2 * DELIVERY_UNIT_BUDGET, 1), (DELIVERY_UNIT_BUDGET / 8, 2)] {
        for backup in [false, true] {
            let (_tx, mut manager, mut receivers) = setup(CLIENTS);
            manager.retention_page_rows = PAGE;
            let rows = 5 * u32::try_from(PAGE).unwrap();
            let sources: &[_] = if backup { &[SOURCE, OTHER] } else { &[SOURCE] };
            for &source in sources {
                feed(&mut manager, source, (0..rows).map(|row| mac(source, row)));
            }
            for key in (0..rows).map(|row| mac(SOURCE, row).key()) {
                let best = manager.loc_rib.get_evpn(&key).unwrap();
                assert_eq!(best.peer, peer_v4(SOURCE));
            }
            for receiver in &mut receivers {
                take(receiver, &mut Sent::default());
            }
            set_quiet_unit_costs(Some([Duration::ZERO; 2]));
            set_quiet_row_cost(row_cost);
            manager.handle_update(down(SOURCE));
            take_receiver_rows();
            let mut units = 0;
            while manager.source_departure.is_some() {
                manager.poll_source_departure_turn();
                assert!(take_receiver_rows() <= served * PAGE);
                units += 1;
                assert!(units < 1_000, "the departure does not advance");
            }
            set_quiet_row_cost(Duration::ZERO);
            set_quiet_unit_costs(None);
            assert!(units >= 5 * usize::from(CLIENTS) / served);
            for receiver in &mut receivers {
                let mut sent = Sent::default();
                take(receiver, &mut sent);
                let (announced, withdrawn) = if backup { (rows, 0) } else { (0, rows) };
                assert_eq!(sent.announced.len(), announced as usize);
                assert_eq!(sent.withdrawn.len(), withdrawn as usize);
                assert!((sent.announced.iter()).all(|(_, peer)| *peer == peer_v4(OTHER)));
            }
        }
    }
}

#[tokio::test(start_paused = true)]
async fn evpn_departure_withdraws_segment_and_service_routes_first() {
    let (_tx, mut manager, mut receivers) = setup(1);
    let mut special = BTreeSet::new();
    let mut rows = Vec::new();
    for row in 0..2_000 {
        rows.push(mac(SOURCE, row));
        if row % 500 != 0 {
            continue;
        }
        let service = make_evpn_imet(SOURCE, row);
        let rd = RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]);
        let [_, _, a, b] = row.to_be_bytes();
        let esi = EthernetSegmentIdentifier([3, 2, 0, 0, 0, 0, 0x44, 0, a, b]);
        let mut segment = service.clone();
        segment.route = EvpnRoute::Es(rustbgpd_wire::EvpnEs {
            rd,
            esi,
            originator_ip: IpAddr::V4(SOURCE),
        });
        let mut discovery = service.clone();
        discovery.route = EvpnRoute::EadPerEs(rustbgpd_wire::EvpnEadPerEs {
            rd,
            esi,
            ethernet_tag: EthernetTagId::MAX_ET,
            label: MplsLabel::new(0),
        });
        for route in [service, segment, discovery] {
            special.insert(route.key());
            rows.push(route);
        }
    }
    let total = rows.len();
    feed(&mut manager, SOURCE, rows.into_iter());
    take(&mut receivers[0], &mut Sent::default());
    manager.handle_update(down(SOURCE));
    drain_source_departure(&mut manager);
    let mut sent = Sent::default();
    take(&mut receivers[0], &mut sent);
    assert_eq!(sent.withdrawn.len(), total, "each key once");
    let first: BTreeSet<_> = sent.withdrawn[..special.len()].iter().copied().collect();
    assert_eq!(first, special);
}

/// EVPN and VPN input of other sources passes between the unicast pages as
/// between the EVPN pages.
#[tokio::test(start_paused = true)]
async fn every_departure_page_lets_evpn_and_vpn_input_of_other_sources_pass() {
    let shapes = [
        (DepartureInputShape::Announce, true),
        (DepartureInputShape::Withdraw, true),
        (DepartureInputShape::MixedPlain, true),
        (DepartureInputShape::FlowSpecAnnounce, false),
        (DepartureInputShape::FlowSpecWithdraw, false),
        (DepartureInputShape::MixedFlowSpec, false),
        (DepartureInputShape::MixedEvpn, false),
        (DepartureInputShape::EvpnAnnounce, true),
        (DepartureInputShape::Labeled, false),
        (DepartureInputShape::Vpn, true),
        (DepartureInputShape::BgpLs, false),
        (DepartureInputShape::Rtc, false),
        (DepartureInputShape::EndOfRib, false),
        (DepartureInputShape::SameSessionAnnounce, false),
        (DepartureInputShape::SameSessionWithdraw, false),
        (DepartureInputShape::OverlapAnnounce, false),
        (DepartureInputShape::OverlapWithdraw, false),
    ];
    let messages = shapes.map(|(shape, _)| departure_input_message(shape));
    let own = evpn_update(SOURCE, 0, vec![mac(SOURCE, 1)]);
    let (_tx, mut manager, _receivers) = setup(4);
    manager.retention_page_rows = 64;
    seed(&mut manager, Shape::Grouped, 257);
    feed(&mut manager, SOURCE, (0..600).map(|row| mac(SOURCE, row)));
    manager.handle_update(down(SOURCE));
    let mut turns = [0; 2];
    while let Some(work) = manager.source_departure.as_ref() {
        // EVPN winners go only once every unicast winner is gone.
        let evpn = manager.loc_rib.evpn_len() < 600;
        assert!(!evpn || manager.loc_rib.is_empty());
        turns[usize::from(evpn)] += 1;
        let passes = |update: &RibUpdate| {
            let shape = crate::manager::intake::RouteInput::inspect(update);
            work.independent(&manager.ribs, update, shape)
        };
        for ((shape, expected), update) in shapes.iter().zip(&messages) {
            // Between the phases the last unicast keys are out already.
            if evpn || !manager.loc_rib.is_empty() {
                assert_eq!(passes(update), *expected, "{shape:?} EVPN pages: {evpn}");
            }
        }
        assert!(!passes(&own));
        manager.poll_source_departure_turn();
    }
    assert!(turns[0] > 1 && turns[1] > 1, "{turns:?}");
    assert_paced_fallbacks(&manager.metrics, &[]);
}

/// A key whose page is still to come is settled by another source's UPDATE,
/// and its page adds nothing. One that is out already changes as ever.
#[tokio::test(start_paused = true)]
async fn evpn_input_between_two_pages_settles_a_shared_key_once() {
    for withdrawn in [false, true] {
        let (_tx, mut manager, mut receivers) = setup(3);
        manager.retention_page_rows = 4;
        let rows = 40;
        for source in [SOURCE, OTHER] {
            feed(&mut manager, source, (0..rows).map(|row| mac(source, row)));
        }
        for receiver in &mut receivers {
            take(receiver, &mut Sent::default());
        }
        manager.handle_update(down(SOURCE));
        while manager
            .loc_rib
            .iter_evpn()
            .all(|route| route.peer == peer_v4(SOURCE))
        {
            manager.poll_source_departure_turn();
        }
        let mut to_come = (0..rows).filter(|&row| {
            let best = manager.loc_rib.get_evpn(&mac(SOURCE, row).key());
            best.unwrap().peer == peer_v4(SOURCE)
        });
        let (waiting, untouched) = (to_come.next().unwrap(), to_come.next().unwrap());
        let out = (0..rows).find(|&row| {
            let best = manager.loc_rib.get_evpn(&mac(SOURCE, row).key());
            best.unwrap().peer == peer_v4(OTHER)
        });
        let out = out.expect("one page is out");
        for row in [waiting, out] {
            let mut route = mac(OTHER, row);
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Med(7));
            });
            let mut update = evpn_update(OTHER, 0, vec![route.clone()]);
            if withdrawn
                && let RibUpdate::RoutesReceived {
                    evpn_announced,
                    evpn_withdrawn,
                    ..
                } = &mut update
            {
                evpn_announced.clear();
                evpn_withdrawn.push(route.key());
            }
            manager.handle_update(update);
            assert!(manager.source_departure.is_some());
            drain_route_chunks(&mut manager);
        }
        while manager.source_departure.is_some() {
            manager.poll_source_departure_turn();
        }
        for receiver in &mut receivers {
            let mut sent = Sent::default();
            take(receiver, &mut sent);
            let count = |row: u32| {
                let key = mac(OTHER, row).key();
                let announced = sent.announced.iter().filter(|(k, _)| *k == key).count();
                (
                    announced,
                    sent.withdrawn.iter().filter(|&&k| k == key).count(),
                )
            };
            let (early, late) = if withdrawn {
                ((0, 1), (1, 1))
            } else {
                ((1, 0), (2, 0))
            };
            assert_eq!(count(waiting), early);
            assert_eq!(count(out), late);
            assert_eq!(count(untouched), (1, 0));
            assert!((sent.announced.iter()).all(|(_, peer)| *peer == peer_v4(OTHER)));
        }
    }
}

/// An EVPN or VPN UPDATE passes between the unicast pages of another source,
/// and so does its session's next UPDATE. The work ahead of them is the same
/// whatever the size of the table that leaves.
#[tokio::test(start_paused = true)]
async fn evpn_and_vpn_input_does_not_hold_later_input_for_the_unicast_pages() {
    for vpn in [false, true] {
        let turns = [4, 16].map(|pages| {
            let (tx, mut manager, _receivers) = setup(1);
            let mut output = join(&mut manager, 1, Shape::Private);
            let rows = pages * ROWS;
            seed(&mut manager, Shape::Private, rows);
            assert_initial(&mut output, Shape::Private, rows);
            tx.try_send(if vpn {
                RibUpdate::VpnRoutesReceived {
                    peer: peer_v4(OTHER),
                    session_id: 0,
                    announced: vec![make_vpn_rib_route(OTHER, 1, 100, 100)],
                    withdrawn: vec![],
                }
            } else {
                evpn_update(OTHER, 0, vec![mac(OTHER, PROBE)])
            })
            .unwrap();
            tx.try_send(announce(OTHER, probe_prefix())).unwrap();
            manager.handle_update(down(SOURCE));
            let mut turns = 0;
            while !probe_applied(&manager) {
                assert!(manager.source_departure.is_some());
                manager.poll_source_departure_turn();
                turns += 1;
            }
            let earlier = manager.loc_rib.evpn_len() + manager.loc_rib.vpn_len();
            assert_eq!(earlier, 1, "the session's first UPDATE comes first");
            let left = manager.loc_rib.len();
            assert!(left > rows as usize / 2, "{left} of {rows} prefixes left");
            drain_source_departure(&mut manager);
            assert_eq!(manager.loc_rib.len(), 1);
            assert_paced_fallbacks(&manager.metrics, &[]);
            turns
        });
        assert_eq!(turns[0], turns[1], "turns for 4 and 16 pages, VPN: {vpn}");
    }
}

/// An UPDATE that must wait for the whole departure, for a prefix the source
/// had or with a `FlowSpec` rule, does not hold a small unicast UPDATE of a
/// third peer, also not with VPN and EVPN routes queued between them.
#[tokio::test(start_paused = true)]
async fn queued_routes_of_other_families_do_not_hold_a_small_update_for_a_departure() {
    const THIRD: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 33);
    for flowspec in [false, true] {
        let turns = [16, 64].map(|pages| {
            let (tx, mut manager, _receivers) = setup(1);
            register_test_peer(&mut manager, peer_v4(THIRD), 0);
            let mut output = join(&mut manager, 1, Shape::Private);
            let rows = pages * ROWS;
            seed(&mut manager, Shape::Private, rows);
            assert_initial(&mut output, Shape::Private, rows);
            let mut held = test_routes_received(peer_v4(OTHER), Vec::new());
            let RibUpdate::RoutesReceived {
                announced,
                flowspec_announced,
                ..
            } = &mut held
            else {
                unreachable!()
            };
            if flowspec {
                flowspec_announced.push(make_flowspec_route(OTHER));
            } else {
                announced.push(make_route(prefix(0), OTHER));
            }
            let vpn = RibUpdate::VpnRoutesReceived {
                peer: peer_v4(OTHER),
                session_id: 0,
                announced: vec![make_vpn_rib_route(OTHER, 1, 100, 100)],
                withdrawn: vec![],
            };
            let evpn = evpn_update(OTHER, 0, vec![mac(OTHER, PROBE)]);
            for update in [held, vpn, evpn, announce(THIRD, probe_prefix())] {
                tx.try_send(update).unwrap();
            }
            manager.handle_update(down(SOURCE));
            let mut turns = 0;
            while manager.loc_rib.get(&Prefix::V4(probe_prefix())).is_none() {
                assert!(manager.source_departure.is_some());
                manager.poll_source_departure_turn();
                turns += 1;
            }
            assert_eq!(
                manager.parked.len(),
                3,
                "the other messages keep their order"
            );
            turns
        });
        assert_eq!(
            turns[0], turns[1],
            "for two table sizes, FlowSpec: {flowspec}"
        );
    }
}

/// A refresh answer is many small UPDATEs, not one large one. The first
/// withdrawal is the handshake: only then queue the replies and the marker.
/// Keep the preparation's reply open throughout, with no timeout to free it.
#[tokio::test(start_paused = true)]
async fn small_refresh_replies_do_not_delay_unrelated_unicast_until_departure_finishes() {
    const REPLIER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 99);
    let mut results = Vec::new();
    for (vpn, replies) in [(true, 0), (true, 64), (false, 64)] {
        let rows = 4 * ROWS;
        let (_, mut manager, mut receivers, _source) = fixture(Shape::Grouped, 8, rows);
        let (tx, rx) = mpsc::channel(128);
        manager.rx = rx;
        register_test_peer(&mut manager, peer_v4(REPLIER), 0);
        let (reply, mut prepared) = oneshot::channel();
        let policy = super::super::update_groups::community_chain(0xFDE8_2102);
        manager.begin_destination_prestage(
            peer_v4(Ipv4Addr::new(192, 0, 2, 1)),
            Some(&policy),
            reply,
        );
        assert!(manager.pending_destination_prestage.is_some());
        manager.handle_update(down(SOURCE));
        while receivers[0].is_empty() {
            assert!(manager.source_departure.is_some());
            manager.poll_source_departure_turn();
        }
        let mut stream = vec![delivered(receivers[0].try_recv().unwrap())];
        assert!(stream[0].unicast_withdrawals().next().is_some());
        assert!(manager.source_departure.is_some());
        let budget = crate::ingest_budget::IngestBudget::new();
        for i in 0..replies {
            let update = if vpn {
                RibUpdate::VpnRoutesReceived {
                    peer: peer_v4(REPLIER),
                    session_id: 0,
                    announced: vec![make_vpn_rib_route(REPLIER, i, 100, 100)],
                    withdrawn: vec![],
                }
            } else {
                evpn_update(REPLIER, 0, vec![mac(REPLIER, u32::from(i))])
            };
            tx.try_send(update.metered(&budget)).unwrap();
        }
        tx.try_send(announce(OTHER, probe_prefix())).unwrap();
        drop(tx);
        let end = Box::pin(manager.run_actor()).await;
        prepared.try_recv().unwrap().unwrap();
        assert_eq!(budget.unfinished(), 0);
        assert_eq!(
            end.loc_rib.vpn_len() + end.loc_rib.evpn_len(),
            usize::from(replies)
        );
        stream.extend(std::iter::from_fn(|| {
            receivers[0].try_recv().ok().map(delivered)
        }));
        results.push(assert_departed(&stream, Shape::Grouped, rows));
    }
    assert_eq!(
        results, [true; 3],
        "marker before last withdrawal: bare, VPN, EVPN"
    );
}

/// A query behind the departure sees the whole of it, although routes of
/// another source passed the query's own wait.
#[tokio::test(start_paused = true)]
async fn evpn_query_waits_for_the_last_page() {
    let (tx, mut manager, _receivers) = setup(1);
    let rows = 2_000;
    for source in [SOURCE, OTHER] {
        feed(&mut manager, source, (0..rows).map(|row| mac(source, row)));
        let mut route = make_evpn_imet(source, 0);
        route.route = EvpnRoute::Es(rustbgpd_wire::EvpnEs {
            rd: RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 100]),
            esi: EthernetSegmentIdentifier([3, 2, 0, 0, 0, 0, 0x44, 0, 0, 1]),
            originator_ip: IpAddr::V4(source),
        });
        feed(&mut manager, source, std::iter::once(route));
    }
    tx.try_send(down(SOURCE)).unwrap();
    let (reply, answer) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    drop(tx);
    let mut actor = Box::pin(manager.run_actor());
    let mut answer = Box::pin(answer);
    let manager = poll_fn(|cx| {
        let done = actor.as_mut().poll(cx);
        if done.is_pending() {
            // A reply never leaves while the departure is live.
            let _ = answer.as_mut().poll(cx);
        }
        done
    })
    .await;
    let left: Vec<_> = manager
        .loc_rib
        .iter_evpn()
        .map(|route| route.peer)
        .collect();
    assert_eq!(left.len(), rows as usize + 1);
    assert!(left.iter().all(|&peer| peer == peer_v4(OTHER)));
}

/// A client that was refused every route gets no withdrawal of them, and its
/// refusals end with the pages, not in one turn at the end.
#[tokio::test(start_paused = true)]
async fn evpn_departure_ends_refusals_only_after_their_page_is_out() {
    let (_tx, mut manager, mut receivers) = setup(1);
    let refused = peer_v4(Ipv4Addr::new(192, 0, 2, 51));
    receivers.push(evpn_join(&mut manager, 50, 5_000));
    let rows = 2_000;
    feed(&mut manager, SOURCE, (0..rows).map(|row| mac(SOURCE, row)));
    feed(&mut manager, OTHER, (0..100).map(|row| mac(OTHER, row)));
    assert_eq!(manager.peer_unexportable[&refused].len(), rows as usize);
    manager.handle_update(down(SOURCE));
    let mut last = rows as usize;
    while manager.source_departure.is_some() {
        manager.poll_source_departure_turn();
        let left = manager.peer_unexportable[&refused].len();
        assert!(last - left <= WIDE_KEYS_PER_PAGE);
        last = left;
        for key in &manager.peer_unexportable[&refused] {
            assert!(matches!(key, crate::update::ExactExportKey::Evpn(_)));
        }
        assert!(left >= manager.loc_rib.evpn_len());
    }
    assert_eq!(last, 100);
    let mut sent = Sent::default();
    take(&mut receivers[1], &mut sent);
    assert!(sent.announced.is_empty() && sent.withdrawn.is_empty());
    assert_paced_fallbacks(&manager.metrics, &[]);
}

#[tokio::test(start_paused = true)]
async fn evpn_routes_that_all_expire_leave_in_pages() {
    for fresh in [false, true] {
        let (_tx, mut manager, mut receivers) = setup(2);
        let rows = 600;
        feed(&mut manager, SOURCE, (0..rows).map(|row| mac(SOURCE, row)));
        let mut end = restart(SOURCE, 0, 2, 60);
        let RibUpdate::PeerGracefulRestart { gr_families, .. } = &mut end else {
            unreachable!()
        };
        *gr_families = evpn_sendable();
        manager.handle_update(end);
        assert!(manager.source_departure.is_none());
        if fresh {
            // One route is not stale, so the table does not go as a whole.
            let route = mac(SOURCE, rows);
            let rib = manager.ribs.get_mut(&peer_v4(SOURCE)).unwrap();
            assert!(!rib.insert_evpn(route));
        }
        for receiver in &mut receivers {
            take(receiver, &mut Sent::default());
        }
        tokio::time::advance(Duration::from_secs(2)).await;
        manager.sweep_gr_stale(peer_v4(SOURCE));
        assert_eq!(manager.source_departure.is_some(), !fresh);
        drain_source_departure(&mut manager);
        assert_eq!(manager.loc_rib.evpn_len(), 0);
        for receiver in &mut receivers {
            let mut sent = Sent::default();
            take(receiver, &mut sent);
            assert_eq!(sent.announced, []);
            assert_eq!(sent.withdrawn.len(), rows as usize);
        }
    }
}

/// A new session replaces the old one before its end arrives: the old
/// routes leave in pages, and the new session registers behind them.
#[tokio::test(start_paused = true)]
async fn evpn_routes_of_a_replaced_session_leave_before_the_new_one_registers() {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_deferred_test_peer(&mut manager, &tx, peer_v4(SOURCE), 0);
    let mut receiver = evpn_join(&mut manager, 0, 64);
    let rows = 600;
    feed(&mut manager, SOURCE, (0..rows).map(|row| mac(SOURCE, row)));
    take(&mut receiver, &mut Sent::default());
    manager.handle_update(registering_peer_up(peer_v4(SOURCE), 2));
    assert!(manager.source_departure.is_some());
    assert!(!manager.outbound_peers.contains_key(&peer_v4(SOURCE)));
    drain_source_departure(&mut manager);
    assert_eq!(manager.loc_rib.evpn_len(), 0);
    assert_eq!(manager.current_session_id(peer_v4(SOURCE)), Some(2));
    assert!(manager.outbound_peers.contains_key(&peer_v4(SOURCE)));
    manager.handle_update(evpn_update(SOURCE, 2, vec![mac(SOURCE, 5)]));
    drain_route_chunks(&mut manager);
    let mut sent = Sent::default();
    take(&mut receiver, &mut sent);
    assert_eq!(sent.withdrawn.len(), rows as usize);
    assert_eq!(sent.announced, [(mac(SOURCE, 5).key(), peer_v4(SOURCE))]);
}

/// The family's End-of-RIB waits for the job, and each one-turn departure
/// counts why.
#[tokio::test(start_paused = true)]
async fn evpn_departure_holds_its_marker_and_counts_each_fallback_once() {
    for (rows, other_family, cause) in [
        (600, false, None),
        (WIDE_KEYS_PER_PAGE, false, Some("small_departure")),
        (600, true, Some("ineligible_shape")),
    ] {
        let (_tx, mut manager, _receivers) = setup(1);
        let rows = u32::try_from(rows).unwrap();
        feed(&mut manager, SOURCE, (0..rows).map(|row| mac(SOURCE, row)));
        if other_family {
            manager.handle_update(RibUpdate::BgpLsRoutesReceived {
                peer: peer_v4(SOURCE),
                session_id: 0,
                announced: vec![make_bgpls_route(SOURCE, 1, 100)],
                withdrawn: vec![],
            });
        }
        manager.handle_update(down(SOURCE));
        assert_eq!(manager.source_departure.is_some(), cause.is_none());
        if let Some(work) = &manager.source_departure {
            assert!(work.holds_family(EVPN));
        }
        drain_source_departure(&mut manager);
        assert_eq!(manager.loc_rib.evpn_len(), 0);
        let expected: Vec<_> = (cause.iter())
            .map(|&cause| ("source_departure", cause, 1.0))
            .collect();
        assert_paced_fallbacks(&manager.metrics, &expected);
    }
}
