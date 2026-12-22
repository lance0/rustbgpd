//! Unopened unicast refresh requests stay in the primary queue, even when
//! a small UPDATE passes them. A replay itself is never split.

use super::*;
use crate::manager::parked_primaries::take_count_visits;
use rustbgpd_wire::RouteRefreshSubtype::{BoRR, EoRR};
use std::sync::atomic::{AtomicBool, Ordering};

const TABLE: u32 = 10_000;
const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);

fn client(index: u8) -> PeerId {
    peer_v4(Ipv4Addr::new(192, 0, 2, index))
}

fn refresh(peer: PeerId) -> RibUpdate {
    RibUpdate::RouteRefreshRequest {
        peer,
        session_id: 1,
        afi: FAMILY.0,
        safi: FAMILY.1,
        queued: Arc::new(AtomicBool::new(true)),
    }
}

fn seed(m: &mut RibManager, count: u32) {
    m.handle_update(rows(source(0), 0, count));
    drain_route_chunks(m);
    assert_eq!(m.loc_rib.len(), count as usize);
}

fn register(m: &mut RibManager, index: u8) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (out, rx) = mpsc::channel(64);
    let mut up = test_peer_up(client(index), 1, out);
    let RibUpdate::PeerUp {
        per_client_best, ..
    } = &mut up
    else {
        unreachable!()
    };
    *per_client_best = true; // one answer per turn, not a single-best cohort
    m.handle_update(up);
    rx
}

fn answer(update: &OutboundRouteUpdate) {
    // The basic session consumes the EoR; the enhanced session brackets
    // the same envelope instead.
    assert_eq!(update.end_of_rib, [FAMILY]);
    assert_eq!(
        update.refresh_markers,
        [(FAMILY.0, FAMILY.1, BoRR), (FAMILY.0, FAMILY.1, EoRR)]
    );
}

#[tokio::test(start_paused = true)]
async fn queued_answers_alternate_with_continuous_input() {
    let (tx, mut m, log) = fleet(1, 0);
    let mut writers: Vec<_> = (1..=4).map(|i| register(&mut m, i)).collect();
    seed(&mut m, TABLE);
    for rx in &mut writers {
        while rx.try_recv().is_ok() {}
    }
    let queue = (1..=4)
        .map(|i| refresh(client(i)))
        .chain((1..=8).map(|i| rows(OTHER, TABLE + i * 10, i)))
        .collect();
    let (_, order) = Box::pin(run(tx, m, &log, queue)).await;
    for (index, rx) in writers.iter_mut().enumerate() {
        let i = u32::try_from(index + 1).unwrap();
        assert_eq!(position(&order, i), 2 * index, "{order:?}");
        assert_eq!(order[2 * index + 1], "route_refresh");
        let mut replays = 0;
        let mut deltas = 0;
        while let Ok(update) = rx.try_recv().map(delivered) {
            if update.refresh_markers.is_empty() {
                deltas += update.announce.len();
            } else {
                answer(&update);
                assert_eq!(deltas, index * (index + 1) / 2 + index + 1);
                assert_eq!(update.announce.len(), TABLE as usize + deltas);
                replays += 1;
            }
        }
        assert_eq!((replays, deltas), (1, 36));
    }
}

#[tokio::test(start_paused = true)]
async fn ipv6_refresh_replays_the_overtaking_row_before_the_next_update() {
    let (tx, mut m, log) = fleet(1, 0);
    let (out, mut rx) = mpsc::channel(64);
    let mut up = test_peer_up(client(1), 1, out);
    let family = (Afi::Ipv6, Safi::Unicast);
    let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = vec![family];
    m.handle_update(up);
    let prefix6 = |i: u32| Ipv6Prefix::new(((0x2001_0db8_u128 << 96) | u128::from(i)).into(), 128);
    let rows6 = |from, range: std::ops::Range<u32>| {
        let peer = peer_v4(from);
        let next_hop = "2001:db8::1".parse().unwrap();
        test_routes_received(
            peer,
            range
                .map(|i| {
                    let mut route = make_v6_route(prefix6(i), next_hop);
                    route.peer = peer;
                    route
                })
                .collect(),
        )
    };
    m.handle_update(rows6(source(0), 0..TABLE));
    drain_route_chunks(&mut m);
    while rx.try_recv().is_ok() {}
    let mut request = refresh(client(1));
    let RibUpdate::RouteRefreshRequest { afi, .. } = &mut request else {
        unreachable!()
    };
    *afi = family.0;
    let queue = vec![
        request,
        rows6(OTHER, TABLE..TABLE + 1),
        rows6(OTHER, TABLE + 1..TABLE + 3),
    ];
    let (_, order) = Box::pin(run(tx, m, &log, queue)).await;
    assert_eq!(position(&order, 1), 0);
    assert_eq!(order[1], "route_refresh");
    assert_eq!(position(&order, 2), 2);
    let mut replies = std::iter::from_fn(|| rx.try_recv().ok().map(delivered))
        .filter(|update| !update.refresh_markers.is_empty());
    let reply = replies.next().unwrap();
    assert!(replies.next().is_none());
    assert_eq!(reply.end_of_rib, [family]);
    assert_eq!(
        reply.refresh_markers,
        [(family.0, family.1, BoRR), (family.0, family.1, EoRR)]
    );
    assert_eq!(reply.announce.len(), TABLE as usize + 1);
    assert!(
        reply
            .announce
            .iter()
            .any(|row| row.prefix == Prefix::V6(prefix6(TABLE)))
    );
}

#[tokio::test(start_paused = true)]
async fn read_ahead_counts_the_refresh_run_once_for_successive_candidates() {
    let (tx, mut m, _) = fleet(1, 0);
    seed(&mut m, TABLE);
    for i in 1..=150 {
        tx.try_send(refresh(client(i))).unwrap();
    }
    for i in 1..=150 {
        tx.try_send(rows(OTHER, TABLE + i, 1)).unwrap();
    }
    take_count_visits();
    for i in 1..=150 {
        assert!(matches!(
            m.take_overtake(RibInboundOvertakeSeam::Receive),
            Overtake::Admit(_)
        ));
        assert_eq!(m.parked.indexed_rows(), 0);
        assert!(matches!(
            m.take_overtake(RibInboundOvertakeSeam::Drain),
            Overtake::Keep
        ));
        assert!(
            matches!(m.parked.take(), Some(RibUpdate::RouteRefreshRequest { peer, .. }) if peer == client(i))
        );
        m.parked.admitted(false);
    }
    assert_eq!(take_count_visits(), 150);
    assert_eq!(m.primary_backlog(), 0);
}

#[tokio::test(start_paused = true)]
async fn small_table_stops_lookahead_at_the_request_before_hashing_routes() {
    let (tx, mut m, _) = fleet(17, 0);
    tx.try_send(rows(source(0), 0, 572)).unwrap();
    tx.try_send(refresh(client(1))).unwrap();
    for i in 1..=16 {
        tx.try_send(rows(source(i), u32::from(i) * 1_000, 572))
            .unwrap();
    }
    tx.try_send(rows(OTHER, 900_000, 1)).unwrap();
    let result = m.take_overtake(RibInboundOvertakeSeam::Receive);
    assert_eq!((m.parked.indexed_rows(), m.parked.len()), (0, 2));
    assert!(matches!(result, Overtake::Keep));
    assert_eq!(m.rx.len(), 17);
}

#[tokio::test(start_paused = true)]
async fn a_returned_request_still_fences_a_cached_candidate_on_departure() {
    let (tx, mut m, _) = fleet(1, 0);
    seed(&mut m, TABLE);
    tx.try_send(refresh(client(1))).unwrap();
    tx.try_send(rows(OTHER, TABLE, 1)).unwrap();
    let departure = RibInboundOvertakeSeam::Departure;
    assert!(matches!(m.take_overtake(departure), Overtake::Keep));
    assert!(m.parked.candidate(&m.ribs, None).is_some());
    let held = m.parked.take_classified().unwrap();
    m.parked.put_classified(held);
    assert!(matches!(m.take_overtake(departure), Overtake::Keep));
    assert!(matches!(
        m.take_overtake(RibInboundOvertakeSeam::Receive),
        Overtake::Admit(_)
    ));
}

#[tokio::test(start_paused = true)]
async fn size_session_and_prefix_fences_apply_across_a_refresh() {
    let (tx, mut m, log) = fleet(2, 0);
    seed(&mut m, TABLE - 1);
    let (_, order) = Box::pin(run(
        tx,
        m,
        &log,
        vec![refresh(client(1)), rows(OTHER, TABLE, 1)],
    ))
    .await;
    assert_eq!(position(&order, 1), 1);

    let (tx, mut m, log) = fleet(2, 0);
    seed(&mut m, TABLE);
    let queue = vec![
        refresh(client(1)),
        rows(source(1), TABLE, 17),
        rows(OTHER, TABLE, 1),          // overlaps the earlier UPDATE
        rows(source(0), TABLE + 50, 2), // disjoint, so it can pass both
    ];
    let (_, order) = Box::pin(run(tx, m, &log, queue)).await;
    assert_eq!(
        order,
        [
            format!("routes:{}:2", source(0)),
            "route_refresh".to_owned(),
            format!("routes:{}:17", source(1)),
            other(1)
        ]
    );

    let (tx, mut m, log) = fleet(1, 0);
    seed(&mut m, TABLE);
    let (_, order) = Box::pin(run(
        tx,
        m,
        &log,
        vec![refresh(peer_v4(OTHER)), rows(OTHER, TABLE, 1)],
    ))
    .await;
    assert_eq!(position(&order, 1), 1);
}

#[tokio::test(start_paused = true)]
async fn a_request_and_a_unicast_end_marker_never_pass_together() {
    for marker_first in [true, false] {
        let (tx, mut m, _) = fleet(1, 0);
        seed(&mut m, TABLE);
        let mut pair = [
            refresh(client(1)),
            RibUpdate::EndOfRib {
                peer: client(1),
                session_id: 1,
                afi: FAMILY.0,
                safi: FAMILY.1,
            },
        ];
        if marker_first {
            pair.reverse();
        }
        for message in pair {
            tx.try_send(message).unwrap();
        }
        tx.try_send(rows(OTHER, TABLE, 1)).unwrap();
        assert!(matches!(
            m.take_overtake(RibInboundOvertakeSeam::Drain),
            Overtake::Keep
        ));
        assert_eq!(m.parked.len(), 2);
        assert_eq!(m.rx.len(), 1);
    }
}

#[tokio::test(start_paused = true)]
async fn session_and_policy_work_cannot_be_crossed_together_with_a_request() {
    let peer = peer_v4(source(1));
    let mut collision = registering_peer_up(peer, 2);
    let RibUpdate::PeerUp { supersedes, .. } = &mut collision else {
        unreachable!()
    };
    *supersedes = std::num::NonZeroU64::new(1);
    let barriers = [
        RibUpdate::EndOfRib {
            peer: client(1),
            session_id: 1,
            afi: FAMILY.0,
            safi: FAMILY.1,
        },
        down(source(1)),
        registering_peer_up(peer, 1),
        collision,
        RibUpdate::PeerOrfUpdate {
            peer,
            session_id: 2,
            afi: FAMILY.0,
            safi: FAMILY.1,
            when: WhenToRefresh::Immediate,
            groups: vec![vec![]],
            reply: oneshot::channel().0,
        },
        RibUpdate::RtcRoutesReceived {
            peer,
            session_id: 2,
            announced: vec![make_rtc_rib_route(source(1), 100, 100)],
            withdrawn: vec![],
        },
        RibUpdate::ReplacePeerExportPolicy {
            peer,
            expected_registration: None,
            export_policy: None,
            reply: oneshot::channel().0,
        },
    ];
    let (tx, mut m, log) = fleet(2, 0);
    seed(&mut m, TABLE);
    let mut queue = Vec::new();
    let expected = barriers.len() * 3;
    for (i, barrier) in barriers.into_iter().enumerate() {
        let n = u32::try_from(i + 1).unwrap();
        queue.extend([refresh(client(1)), barrier, rows(OTHER, TABLE + n * 10, n)]);
    }
    let (_, order) = Box::pin(run(tx, m, &log, queue)).await;
    assert_eq!(order.len(), expected);
    for (i, turn) in order.as_chunks::<3>().0.iter().enumerate() {
        assert_eq!(turn[0], "route_refresh", "{order:?}");
        assert!(turn.contains(&other(u32::try_from(i + 1).unwrap())));
    }
}

#[tokio::test(start_paused = true)]
async fn selection_hold_and_departure_pages_do_not_let_an_update_pass_a_request() {
    let (tx, mut m, log) = fleet(1, 0);
    seed(&mut m, TABLE);
    tx.try_send(refresh(client(1))).unwrap();
    tx.try_send(rows(OTHER, TABLE, 1)).unwrap();
    assert!(!matches!(
        m.take_overtake(RibInboundOvertakeSeam::Departure),
        Overtake::Admit(_)
    ));
    let m = m.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: client(2).into(),
            families: vec![FAMILY],
        }],
    });
    let (_, order) = Box::pin(run(tx, m, &log, vec![])).await;
    assert_eq!(position(&order, 1), 1);
}

#[tokio::test(start_paused = true)]
async fn only_dispatch_releases_the_flag_and_a_full_writer_still_gets_its_answer() {
    let (tx, mut m, _) = fleet(1, 0);
    let peer = client(1);
    let mut rx = register(&mut m, 1);
    seed(&mut m, TABLE);
    while rx.try_recv().is_ok() {}
    let flag = Arc::new(AtomicBool::new(false));
    let request = || {
        if !flag.swap(true, Ordering::AcqRel) {
            tx.try_send(RibUpdate::RouteRefreshRequest {
                peer,
                session_id: 1,
                afi: FAMILY.0,
                safi: FAMILY.1,
                queued: flag.clone(),
            })
            .unwrap();
        }
    };
    request();
    tx.try_send(rows(OTHER, TABLE, 1)).unwrap();
    assert!(m.drain_ready_updates().await);
    assert!(flag.load(Ordering::Acquire));
    request();
    assert_eq!(m.primary_backlog(), 1);
    while m.drain_ready_updates().await {}
    assert!(!flag.load(Ordering::Acquire));
    let delta = rx.try_recv().map(delivered).unwrap();
    assert_eq!(delta.announce.len(), 1);
    answer(&rx.try_recv().map(delivered).unwrap());
    assert!(rx.is_empty());
    let sender = m.outbound_peers[&peer].clone();
    let full = sender.try_reserve_many(sender.capacity()).unwrap();
    request();
    while m.drain_ready_updates().await {}
    assert!(rx.is_empty());
    drop(full);
    drain_resync_ticks(&mut m);
    answer(&rx.try_recv().map(delivered).unwrap());
    assert!(rx.is_empty());
}

/// Rotate winners and withdraw them between replays. The bracket can move
/// relative to a delta, but it must close and the receiver must converge.
async fn receiver(mut rng: u32, strict: bool) -> BTreeMap<Prefix, PeerId> {
    let (tx, mut m, _) = fleet(2, 0);
    m.parked.strict_fifo = strict;
    let mut rx = register(&mut m, 1);
    seed(&mut m, TABLE);
    while rx.try_recv().is_ok() {}
    let mut view = BTreeMap::new();
    for _ in 0..4 {
        tx.try_send(refresh(client(1))).unwrap();
        for _ in 0..5 {
            rng = rng.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
            let key = prefix(TABLE + (rng >> 16) % 5);
            let from = if rng & 1 == 0 { OTHER } else { source(1) };
            let mut op = test_routes_received(peer_v4(from), vec![]);
            let RibUpdate::RoutesReceived {
                announced,
                withdrawn,
                ..
            } = &mut op
            else {
                unreachable!()
            };
            if rng & 6 == 0 {
                withdrawn.push((Prefix::V4(key), 0));
            } else {
                announced.push(make_route_with_lp(
                    key,
                    from,
                    if from == OTHER { 200 } else { 100 },
                ));
            }
            tx.try_send(op).unwrap();
        }
        // Deliver before requesting again: a writer still holding the first
        // whole-table latch would legitimately defer the next answer.
        while m.drain_ready_updates().await {}
        let mut answers = 0;
        while let Ok(update) = rx.try_recv().map(delivered) {
            for (prefix, _) in update.unicast_withdrawals() {
                view.remove(prefix);
            }
            view.extend(update.announce.iter().map(|r| (r.prefix, r.peer)));
            if !update.refresh_markers.is_empty() || !update.end_of_rib.is_empty() {
                answer(&update);
                answers += 1;
            }
        }
        assert_eq!(answers, 1);
    }
    assert_eq!(overtakes(&m).is_empty(), strict);
    view
}

#[tokio::test(start_paused = true)]
async fn reordering_preserves_the_receiver_table_and_marker_sequence() {
    for seed in [17, 23, 42, 91] {
        let fifo = Box::pin(receiver(seed, true)).await;
        let lane = Box::pin(receiver(seed, false)).await;
        assert_eq!(lane, fifo, "seed {seed}");
    }
}
