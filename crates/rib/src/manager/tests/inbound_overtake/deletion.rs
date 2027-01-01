//! A deleted neighbor's cleanup, queued behind its session end, holds back
//! no other neighbor's small UPDATE while its routes are withdrawn.

use super::*;
use crate::manager::tests::inbound_overtake_oracle::{
    sequences, source_series, superseded_cleanup,
};
use crate::{PeerEndpoint, PeerId};

const RECEIVERS: u16 = 32;

/// `peer`'s final cleanup, as the peer manager queues it behind the session
/// end.
pub(in crate::manager::tests) fn cleanup(peer: PeerId) -> [RibUpdate; 2] {
    [
        RibUpdate::PeerDeleted {
            peer,
            label: None,
            keep_series: false,
        },
        RibUpdate::ReleasePeer { peer },
    ]
}

pub(in crate::manager::tests) fn handle(at: Ipv4Addr) -> PeerId {
    PeerId::allocate(PeerEndpoint::new(at.into(), None, None))
}

/// [`rows`] from the neighbor with handle `peer` at `source(0)`.
fn rows_of(peer: PeerId, base: u32, count: u32) -> RibUpdate {
    let mut update = rows(source(0), base, count);
    let RibUpdate::RoutesReceived {
        peer: from,
        announced,
        ..
    } = &mut update
    else {
        unreachable!()
    };
    *from = peer;
    for route in announced {
        route.peer = peer;
    }
    update
}

/// A fleet and a neighbor in it that announced `keys` prefixes.
fn with_neighbor(
    keys: u32,
    strict: bool,
) -> (mpsc::Sender<RibUpdate>, RibManager, Log, Vec<Log>, PeerId) {
    // Nothing else carries the neighbor's label.
    let (tx, mut manager, log, wires) = wired_fleet(0, RECEIVERS);
    manager.parked.strict_fifo = strict;
    register_test_peer(&mut manager, peer_v4(source(1)), 0);
    let peer = handle(source(0));
    register_test_peer(&mut manager, peer, 0);
    manager.handle_update(rows_of(peer, 0, keys));
    drain_route_chunks(&mut manager);
    (tx, manager, log, wires, peer)
}

fn end(peer: PeerId) -> RibUpdate {
    RibUpdate::PeerDown {
        peer,
        session_id: 0,
    }
}

#[derive(Clone, Copy, Debug)]
enum Queued {
    /// Only the session end: the neighbor was disabled.
    Disable,
    /// The cleanup arrives once the departure runs.
    AfterEnd,
    /// The session end and the cleanup are queued together.
    WithEnd,
    /// As `AfterEnd`, with a third neighbor's UPDATE between: it announces
    /// prefixes the departure still owes.
    BehindShared,
    /// That UPDATE comes before the cleanup, so it is the head that waits for
    /// the departure.
    BehindSharedHead,
}

/// Departure pages opened before another neighbor's second UPDATE.
async fn pages(keys: u32, queued: Queued) -> usize {
    let (tx, mut manager, log, _, peer) = with_neighbor(keys, false);
    let mut queue = Vec::new();
    if let Queued::WithEnd = queued {
        // Read ahead with the session end, before the departure is live.
        queue.extend([rows(source(1), 800_000, MEMBER_ROWS), end(peer)]);
    } else {
        manager.handle_update(end(peer));
        assert!(manager.source_departure.is_some());
    }
    if let Queued::BehindSharedHead = queued {
        queue.push(rows(source(1), keys - 16, 16));
    }
    if !matches!(queued, Queued::Disable) {
        queue.extend(cleanup(peer));
    }
    if let Queued::BehindShared = queued {
        queue.push(rows(source(1), keys - 16, 16));
    }
    // Two: the first may pass before the departure has started.
    queue.extend([rows(OTHER, 900_000, 1), rows(OTHER, 900_001, 1)]);
    let (_, order) = Box::pin(run(tx, manager, &log, queue)).await;
    assert_eq!(
        order.iter().filter(|seen| **seen == other(1)).count(),
        2,
        "{order:?}"
    );
    PAGES_BEFORE_OTHER.get()
}

/// The wait does not grow with the deleted neighbor's table, as for a
/// disabled one.
#[tokio::test(start_paused = true)]
async fn an_update_behind_a_deletion_waits_a_flat_number_of_pages() {
    let mut waits = Vec::new();
    for queued in [
        Queued::Disable,
        Queued::AfterEnd,
        Queued::WithEnd,
        Queued::BehindShared,
        Queued::BehindSharedHead,
    ] {
        for keys in [8_192, 32_768] {
            let before = Box::pin(pages(keys, queued)).await;
            eprintln!("{queued:?}, {keys} routes: {before} departure pages before the UPDATEs");
            waits.push((queued, keys, before));
        }
    }
    assert!(waits.iter().all(|(.., before)| *before <= 6), "{waits:?}");
}

/// Run `queue` behind a neighbor that announced 3,000 prefixes and then ended
/// its session, in arrival order and with the lane: both leave the same routes
/// and send a receiver the same sequence for every prefix. Returns whether the
/// lane let an update pass.
async fn passed(
    case: &str,
    close: fn(&mut RibManager),
    ends: impl Fn(PeerId) -> RibUpdate,
    queue: impl Fn(PeerId) -> Vec<RibUpdate>,
) -> bool {
    let mut seen = Vec::new();
    for strict in [true, false] {
        let (tx, mut manager, log, wires, peer) = with_neighbor(3_000, strict);
        close(&mut manager);
        manager.handle_update(ends(peer));
        let (manager, _) = Box::pin(run(tx, manager, &log, queue(peer))).await;
        assert!(!peer.is_live(), "{case}: the handle is released");
        let routes: BTreeMap<_, _> = manager
            .loc_rib
            .iter()
            .map(|route| (route.prefix, route.next_hop))
            .collect();
        let passed = overtakes(&manager).iter().any(|(_, count)| *count > 0.0);
        seen.push((routes, sequences(&wires[0]), passed));
    }
    let [
        (fifo_routes, fifo_wire, strict_passed),
        (routes, wire, passed),
    ] = seen.try_into().unwrap();
    assert!(!strict_passed, "{case}");
    assert_eq!(routes, fifo_routes, "{case}");
    assert_eq!(wire, fifo_wire, "{case}");
    // Each deleted route was withdrawn, so the comparison covers its order.
    let withdrawn = |events: &&Vec<String>| events.iter().any(|event| event.starts_with('W'));
    assert!(
        fifo_wire.values().filter(withdrawn).count() >= 3_000,
        "{case}"
    );
    passed
}

/// `cleanup`, then `behind`.
fn after_cleanup(peer: PeerId, behind: impl IntoIterator<Item = RibUpdate>) -> Vec<RibUpdate> {
    cleanup(peer).into_iter().chain(behind).collect()
}

fn restarting(peer: PeerId) -> RibUpdate {
    let mut update = gr_with_llgr(
        peer,
        120,
        vec![(Afi::Ipv4, Safi::Unicast)],
        vec![(Afi::Ipv4, Safi::Unicast)],
        3_600,
    );
    let RibUpdate::PeerGracefulRestart { session_id, .. } = &mut update else {
        unreachable!()
    };
    *session_id = 0;
    update
}

#[tokio::test(start_paused = true)]
async fn an_update_passes_only_the_departing_neighbors_cleanup() {
    let open: fn(&mut RibManager) = |_| {};
    let with_own_route: fn(&mut RibManager) = |manager| {
        manager.handle_update(rows(source(1), 900_000, 1));
        drain_route_chunks(manager);
    };
    let unrelated = || rows(OTHER, 900_000, 1);
    let did = Box::pin(passed("unrelated", open, end, |peer| {
        after_cleanup(peer, [unrelated()])
    }))
    .await;
    assert!(did, "unrelated");

    // The deletion itself retires the routes a graceful restart kept. Its
    // release is passed while it runs.
    let did = Box::pin(passed("retained", open, restarting, |peer| {
        after_cleanup(peer, [unrelated()])
    }))
    .await;
    assert!(did, "retained");

    // Added again at the same address: the new neighbor's own messages keep
    // their order, and another neighbor's UPDATE passes them as well.
    let again = |behind: fn(PeerId) -> RibUpdate| {
        move |peer: PeerId| {
            let new = handle(source(0));
            after_cleanup(
                peer,
                [
                    registering_peer_up(new, 0),
                    rows_of(new, 950_000, 1),
                    behind(new),
                ],
            )
        }
    };
    let did = Box::pin(passed(
        "added again",
        open,
        end,
        again(|_| rows(OTHER, 900_000, 1)),
    ))
    .await;
    assert!(did, "added again");
    let own = again(|new| rows_of(new, 950_001, 1));
    let did = Box::pin(passed("own messages", open, end, own)).await;
    assert!(!did, "own messages");

    // The deleted session's own late UPDATE.
    let did = Box::pin(passed("late message", open, end, |peer| {
        after_cleanup(peer, [rows_of(peer, 960_000, 1)])
    }))
    .await;
    assert!(!did, "late message");
    // Prefixes it announced: passing is allowed once the departure has
    // withdrawn them all, and `passed` compares what a receiver saw.
    Box::pin(passed("shared prefixes", open, end, |peer| {
        after_cleanup(peer, [rows(OTHER, 0, 16)])
    }))
    .await;

    // The same, with the shared one at the head until the departure ends.
    let did = Box::pin(passed("shared head", open, end, |peer| {
        let mut queue = vec![rows(source(1), 0, 16)];
        queue.extend(after_cleanup(peer, [unrelated()]));
        queue
    }))
    .await;
    assert!(did, "shared head");

    // A neighbor that is deleted without a session end queued ahead is passed
    // under the same table checks as a session end.
    let did = Box::pin(passed("another cleanup", open, end, |peer| {
        after_cleanup(
            peer,
            cleanup(peer_v4(source(1))).into_iter().chain([unrelated()]),
        )
    }))
    .await;
    assert!(did, "another cleanup");
    let did = Box::pin(passed(
        "another cleanup, its prefix",
        with_own_route,
        end,
        |peer| {
            after_cleanup(
                peer,
                cleanup(peer_v4(source(1))).into_iter().chain([unrelated()]),
            )
        },
    ))
    .await;
    assert!(!did, "another cleanup, its prefix");
}

/// What closes the lane for a session end closes it for a deletion.
#[tokio::test(start_paused = true)]
async fn a_condition_or_prefix_limit_keeps_a_deletion_in_arrival_order() {
    type Close = fn(&mut RibManager);
    let gates: [(&str, Close); 2] = [
        ("condition on a prefix of the deleted neighbor", |manager| {
            manager.install_conditional_advertisements(vec![crate::ConditionalAdvertisement {
                name: Arc::from("backup"),
                advertise_policy: PolicyChain::new(vec![]),
                advertise_if: crate::ConditionalAdvertiseIf::Absent,
                condition_prefixes: vec![rustbgpd_policy::sets::PrefixSetEntry::exact(Prefix::V4(
                    prefix(0),
                ))],
                condition_policy: None,
                settle_time: Duration::ZERO,
                retiring: false,
            }]);
        }),
        ("outbound prefix limit", |manager| {
            use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
            let receiver = peer_v4(Ipv4Addr::from(0xc000_0202));
            let config = limit_config(&[(receiver, Some(8_000), None)], &[]);
            prepare(manager, 1, config).expect("preflight passes");
            apply(manager, 1, true).expect("activation passes");
        }),
    ];
    for (case, close) in gates {
        let did = Box::pin(passed(case, close, end, |peer| {
            after_cleanup(peer, [rows(OTHER, 900_000, 1)])
        }))
        .await;
        assert!(!did, "{case}");
    }
}

/// A small table is withdrawn in one turn, without a departure. The cleanup is
/// passed after that too; what is left is the same as in arrival order.
#[tokio::test(start_paused = true)]
async fn a_cleanup_whose_session_end_needed_no_departure_keeps_the_result() {
    let mut seen = Vec::new();
    for strict in [true, false] {
        let (tx, manager, log, wires, peer) = with_neighbor(4, strict);
        let mut queue = vec![rows(source(1), 800_000, MEMBER_ROWS), end(peer)];
        queue.extend(cleanup(peer));
        // One shares a prefix with the deleted table. The others differ in
        // width, and one passes at each seam.
        queue.push(rows(source(1), 0, 1));
        queue.extend((1..=4).map(|width| rows(OTHER, 900_000 + width * 100, width)));
        let (manager, order) = Box::pin(run(tx, manager, &log, queue)).await;
        let at = |kind: &str| order.iter().position(|seen| seen == kind).unwrap();
        let between = at("peer_down")..at("peer_lifecycle");
        let passed = (1..=4).any(|width| between.contains(&position(&order, width)));
        assert_eq!(passed, !strict, "{order:?}");
        assert_eq!(PAGES.get(), 0, "no departure");
        assert!(!peer.is_live(), "the handle is released");
        let routes: BTreeMap<_, _> = manager
            .loc_rib
            .iter()
            .map(|route| (route.prefix, route.next_hop))
            .collect();
        seen.push((routes, sequences(&wires[0])));
    }
    assert_eq!(seen[0], seen[1]);
}

/// The neighbor that took a deleted one's address keeps its gauges when an
/// UPDATE passes the late cleanup of the old handle.
#[tokio::test(start_paused = true)]
async fn a_late_cleanup_leaves_the_gauges_of_the_neighbor_that_took_over() {
    let (tx, mut manager, log, _, old) = with_neighbor(3_000, false);
    old.supersede();
    let new = handle(source(0));
    manager.handle_update(end(old));
    assert!(manager.source_departure.is_some());
    let mut queue = vec![registering_peer_up(new, 0), rows_of(new, 950_000, 7)];
    queue.extend(superseded_cleanup(old));
    queue.push(rows(OTHER, 900_000, 1));
    let (manager, _) = Box::pin(run(tx, manager, &log, queue)).await;
    assert!(overtakes(&manager).iter().any(|(_, count)| *count > 0.0));
    assert!(!old.is_live());
    let series = source_series(&manager);
    let held = series.iter().find(|(name, _)| {
        name.starts_with("bgp_rib_prefixes ")
            && name.contains("ipv4_unicast")
            && name.contains(&format!("{:?}", source(0).to_string()))
    });
    assert_eq!(held.map(|(_, held)| held.to_string()).as_deref(), Some("7"));
}
