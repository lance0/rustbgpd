//! Equivalence oracle for the overtake lane: a randomized queue of session
//! bring-up, teardown, context, route, End-of-RIB, refresh and policy
//! messages leaves the same Loc-RIB, the same Adj-RIB-In sizes and the same
//! table on every receiver as strict FIFO processing of the same queue.
//!
//! It also checks what each stable receiver was sent for each prefix, in
//! order. Two runs of one queue need not send identical streams even in
//! strict arrival order, because one distribution window coalesces the
//! messages it happens to hold and the lane changes which messages share a
//! window. The reference is therefore the stream of strict arrival order
//! with one message per window, which shows every state a prefix passes
//! through. Each run's stream for a prefix must be that reference with some
//! intermediate states left out: the same order, the same end, and no state
//! the reference never shows. A repeat of the state just sent, such as a
//! route refresh answer, is not a state change and is left out of both.
//! End-of-RIB markers are events too: each run must send a receiver the same
//! markers in the same order. Which rows a paced replay has sent by the time
//! its marker leaves depends on how its pages interleave with other input
//! even in strict arrival order, so the table at a marker is pinned by the
//! deterministic family-unlock test instead.
//!
//! A second set of queues also deletes sources: their final cleanup follows
//! the session end, sometimes with a late message of the old session, and the
//! address is added again under a new handle at once. Some sources enter
//! Graceful Restart first, so the deletion itself removes the routes, or are
//! deleted only after a new speaker took over their label. There the final
//! per-source series must agree too. New receivers also join in bursts, each
//! as the first members of a group, so that UPDATEs pass while the group's
//! first table is built. What such a receiver is sent before its table is
//! complete depends on the pages, so only its final table is compared.
//!
//! A third set of queues is mostly End-of-RIB markers of restarted sources,
//! whose stale routes still win many prefixes, and small UPDATEs that compete
//! with them. An UPDATE that passes a marker it depends on leaves the same
//! tables, but the receivers do not see the sweep's withdrawal. Each run has
//! one message per window, so the streams must be equal, not just coalesce.

use super::exportability::ReusableExactExportEncoder;
use super::inbound_overtake::deletion::{cleanup, handle};
use super::inbound_overtake::{Log, collect, overtakes, prefix, source, wired_fleet};
use super::lifecycle::{test_peer_up, test_session_routes_received};
use super::*;

const SOURCES: u8 = 6;
const RECEIVERS: u16 = 4;
/// Prefixes of a table whose removal is retired in several pages.
const WIDE: u32 = 2_100;
/// Prefixes any source may announce, so sources compete for them.
const SHARED: u32 = 24;
const MESSAGES: usize = 96;
/// Queue lengths at which a burst of new receivers joins a group of its own.
const COLD_JOINS: [usize; 2] = [32, 64];
const JOINERS: u16 = 3;
/// Fixed seeds; each runs once under strict FIFO and once with the lane.
const SEEDS: [u64; 32] = [
    1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26,
    27, 28, 29, 30, 31, 32,
];

struct Rng(u64);

impl Rng {
    /// splitmix64.
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, bound: u32) -> u32 {
        u32::try_from(self.next() % u64::from(bound)).unwrap()
    }
}

fn receiver(index: u16) -> PeerId {
    peer_v4(Ipv4Addr::from(0xc000_0201 + u32::from(index)))
}

/// The queue for `seed`. A receiver that rejoins gets a new writer, whose
/// wire log replaces the old one in `wires`. With `deletes`, sources run on
/// allocated handles, some session ends are followed by a deletion, and new
/// receivers join, whose logs are added to `wires`.
#[expect(clippy::too_many_lines, reason = "one arm per generated message kind")]
fn queue(seed: u64, deletes: bool, wires: &mut Vec<Log>, stable: &mut Vec<bool>) -> Vec<RibUpdate> {
    let mut rng = Rng(seed);
    // The session each source's next message names, and whether it is up.
    let mut sessions: Vec<(u64, bool)> = vec![(0, !deletes); usize::from(SOURCES)];
    let identity = |at| if deletes { handle(at) } else { peer_v4(at) };
    let mut peers: Vec<_> = (0..SOURCES).map(|at| identity(source(at))).collect();
    // Replaced handles whose cleanup is still to be queued, and where.
    let mut replaced: Vec<(usize, PeerId)> = Vec::new();
    let mut receiver_sessions = vec![1_u64; usize::from(RECEIVERS)];
    let mut queue = Vec::new();
    let mut cold_joins = COLD_JOINS.into_iter().enumerate().peekable();
    while queue.len() < MESSAGES {
        let queued = queue.len();
        if let Some((burst, _)) = cold_joins.next_if(|(_, due)| deletes && *due <= queued) {
            // A table that takes several pages to read, if a source is up.
            if let Some(at) = (0..SOURCES).find(|at| sessions[usize::from(*at)].1) {
                let peer = peers[usize::from(at)];
                let base = 10_000 * (u32::from(at) + 1) + 1_000;
                let routes = (base..base + WIDE)
                    .map(|index| Route {
                        peer,
                        ..make_route(prefix(index), source(at))
                    })
                    .collect();
                let session = sessions[usize::from(at)].0;
                queue.push(test_session_routes_received(peer, session, routes));
            }
            for joiner in 0..JOINERS {
                let peer = receiver(u16::try_from(wires.len()).unwrap());
                let (outbound_tx, outbound_rx) = mpsc::channel(256);
                let mut up = test_peer_up(peer, 1, outbound_tx);
                let RibUpdate::PeerUp {
                    is_ebgp,
                    route_reflector_client,
                    ..
                } = &mut up
                else {
                    unreachable!()
                };
                // Each burst founds another group.
                *is_ebgp = burst == 0;
                *route_reflector_client = burst != 0;
                queue.extend(reconnect_registration(peer, 1, up));
                wires.push(collect(outbound_rx));
                stable.push(false);
                // Fence the founder's registration so the contested updates
                // exercise the running build, not just the queue before it.
                if joiner == 0 {
                    queue.push(RibUpdate::QueryLocRibCount {
                        reply: oneshot::channel().0,
                    });
                }
                queue.push(RibUpdate::EndOfRib {
                    peer,
                    session_id: 1,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                });
            }
            for at in 0..SOURCES {
                let (session, up) = sessions[usize::from(at)];
                if up {
                    let peer = peers[usize::from(at)];
                    let routes = vec![Route {
                        peer,
                        ..make_route(prefix(rng.below(SHARED)), source(at))
                    }];
                    queue.push(test_session_routes_received(peer, session, routes));
                }
            }
        }
        for (_, old) in replaced.extract_if(.., |(due, _)| *due <= queued) {
            queue.extend(superseded_cleanup(old));
        }
        let at = u8::try_from(rng.below(u32::from(SOURCES))).unwrap();
        let from = source(at);
        let peer = peers[usize::from(at)];
        let make_route = |prefix, from| Route {
            peer,
            ..make_route(prefix, from)
        };
        let (session, up) = sessions[usize::from(at)];
        let own = 10_000 * (u32::from(at) + 1);
        match rng.below(100) {
            // A small announcement, mostly of contested prefixes.
            0..=34 if up => {
                let routes = (0..=rng.below(3))
                    .map(|_| make_route(prefix(rng.below(SHARED)), from))
                    .collect();
                queue.push(test_session_routes_received(peer, session, routes));
            }
            // A small withdrawal.
            35..=44 if up => {
                let mut update = test_session_routes_received(peer, session, Vec::new());
                let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                    unreachable!()
                };
                withdrawn
                    .extend((0..=rng.below(2)).map(|_| (Prefix::V4(prefix(rng.below(SHARED))), 0)));
                queue.push(update);
            }
            // A table-sized announcement that also contests a few prefixes.
            45..=59 if up => {
                // Routes of a family that no unicast path depends on.
                if queue.len() % 2 == 0 {
                    let mut route = make_vpn_rib_route(from, 1, 100, 100);
                    route.peer = peer;
                    queue.push(RibUpdate::VpnRoutesReceived {
                        peer,
                        session_id: session,
                        announced: vec![route],
                        withdrawn: vec![],
                    });
                }
                let base = own + rng.below(4) * 100;
                // Wide enough for a deletion to retire the table in pages.
                let (base, width) = if deletes && rng.below(4) == 0 {
                    (own + 1_000, WIDE)
                } else {
                    (base, 40)
                };
                let routes = (base..base + width)
                    .chain((0..rng.below(3)).map(|_| rng.below(SHARED)))
                    .map(|index| make_route(prefix(index), from))
                    .collect();
                queue.push(test_session_routes_received(peer, session, routes));
            }
            // A message that names a session already replaced.
            60..=62 if up && session > 0 => {
                let routes = vec![make_route(prefix(rng.below(SHARED)), from)];
                queue.push(test_session_routes_received(peer, session - 1, routes));
            }
            63..=71 if up => {
                let deletion = if deletes { rng.below(4) } else { 0 };
                queue.push(if deletion < 2 {
                    RibUpdate::PeerDown {
                        peer,
                        session_id: session,
                    }
                } else {
                    restarting(peer, session)
                });
                sessions[usize::from(at)].1 = false;
                if deletion != 0 {
                    peers[usize::from(at)] = handle(from);
                    if deletion == 3 {
                        peer.supersede();
                        let due = queue.len() + usize::try_from(rng.below(12)).unwrap();
                        replaced.push((due, peer));
                    } else {
                        queue.extend(cleanup(peer));
                    }
                    if rng.below(2) == 0 {
                        let routes = vec![make_route(prefix(rng.below(SHARED)), from)];
                        queue.push(test_session_routes_received(peer, session, routes));
                    }
                    // Small UPDATEs of the others: one of them often shares
                    // a prefix with the deleted table.
                    for other in (0..SOURCES).filter(|other| *other != at) {
                        let (session, up) = sessions[usize::from(other)];
                        if up {
                            let shared = [rng.below(SHARED), own + 1_000 + rng.below(WIDE)];
                            let routes = shared[..=rng.below(2) as usize]
                                .iter()
                                .map(|&index| Route {
                                    peer: peers[usize::from(other)],
                                    ..super::make_route(prefix(index), source(other))
                                })
                                .collect();
                            let peer = peers[usize::from(other)];
                            queue.push(test_session_routes_received(peer, session, routes));
                        }
                    }
                }
            }
            63..=79 if !up => {
                sessions[usize::from(at)] = (session + 1, true);
                queue.push(registering_peer_up(peer, session + 1));
            }
            80..=84 if up => queue.push(RibUpdate::SetPeerRsControl {
                peer,
                session_id: session,
                rs_control_asn: None,
            }),
            85..=88 if up => queue.push(RibUpdate::EndOfRib {
                peer,
                session_id: session,
                afi: Afi::Ipv4,
                safi: Safi::Unicast,
            }),
            89..=99 => {
                let index = u16::try_from(rng.below(u32::from(RECEIVERS))).unwrap();
                let peer = receiver(index);
                let session = receiver_sessions[usize::from(index)];
                match rng.below(4) {
                    // A family unlock on the live session: its table (none
                    // here) and an End-of-RIB marker in mid-stream.
                    3 => queue.push(RibUpdate::PeerFamilySendable {
                        peer,
                        session_id: session,
                        family: (Afi::Ipv6, Safi::Unicast),
                        add_path_send_limit: None,
                    }),
                    0 => queue.push(RibUpdate::RouteRefreshRequest {
                        queued: Arc::default(),
                        session_id: session,
                        peer,
                        afi: Afi::Ipv4,
                        safi: Safi::Unicast,
                    }),
                    1 => queue.push(RibUpdate::ReplacePeerExportPolicy {
                        expected_registration: None,
                        peer,
                        export_policy: None,
                        reply: oneshot::channel().0,
                    }),
                    _ => {
                        // The receiver flaps and rejoins on a new writer.
                        stable[usize::from(index)] = false;
                        queue.push(RibUpdate::PeerDown {
                            peer,
                            session_id: session,
                        });
                        receiver_sessions[usize::from(index)] = session + 1;
                        queue.push(RibUpdate::SetPeerExportEncoder {
                            peer,
                            session_id: session + 1,
                            encoder: ReusableExactExportEncoder::new(u64::from(index) + 1, 1),
                        });
                        let (outbound_tx, outbound_rx) = mpsc::channel(256);
                        queue.push(test_peer_up(peer, session + 1, outbound_tx));
                        wires[usize::from(index)] = collect(outbound_rx);
                    }
                }
            }
            _ => {}
        }
    }
    queue.extend(
        replaced
            .into_iter()
            .flat_map(|(_, old)| superseded_cleanup(old)),
    );
    queue
}

/// The cleanup of a handle whose address a new neighbor took over: that one
/// owns the label's series now.
pub(super) fn superseded_cleanup(peer: PeerId) -> [RibUpdate; 2] {
    let [mut deleted, release] = cleanup(peer);
    if let RibUpdate::PeerDeleted { keep_series, .. } = &mut deleted {
        *keep_series = true;
    }
    [deleted, release]
}

/// `peer`'s session ends and its routes are retained.
fn restarting(peer: PeerId, session_id: u64) -> RibUpdate {
    RibUpdate::PeerGracefulRestart {
        session_id,
        peer,
        restart_time: 300,
        stale_routes_time: 360,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    }
}

/// The series that carry a source's label, with each gauge's value. Another
/// kind reads as zero: how often it counted depends on the coalescing.
pub(super) fn source_series(manager: &RibManager) -> BTreeMap<String, f64> {
    let labels: Vec<_> = (0..SOURCES).map(|at| source(at).to_string()).collect();
    let mut series = BTreeMap::new();
    for family in manager.metrics.registry().gather() {
        for metric in family.get_metric() {
            let of_source = (metric.get_label().iter())
                .any(|label| labels.iter().any(|source| source == label.value()));
            if of_source {
                let name = format!("{} {:?}", family.name(), metric.get_label());
                series.insert(name, metric.get_gauge().get_value());
            }
        }
    }
    series
}

/// The table a receiver holds after its writer's UPDATE stream.
fn table(wire: &Log) -> BTreeMap<String, String> {
    let mut table = BTreeMap::new();
    for event in wire.lock().unwrap().iter() {
        if event.starts_with("E ") {
            continue;
        }
        if let Some(key) = event.strip_prefix("W ") {
            table.remove(key);
        } else {
            let (key, from) = event.strip_prefix("A ").unwrap().rsplit_once(' ').unwrap();
            table.insert(key.to_owned(), from.to_owned());
        }
    }
    table
}

/// What a receiver was sent for each prefix, in order: `A <source>` or `W`,
/// with a repeat of the state just sent left out. A route refresh answer
/// repeats the receiver's current state for every prefix it holds, and an
/// answer deferred behind a live whole-table update goes out on a later
/// resync tick, after however many queued messages the actor has applied by
/// then. That depends on when the receiver's writer ran, so a repeat is not
/// part of the order a run must keep.
pub(super) fn sequences(wire: &Log) -> BTreeMap<String, Vec<String>> {
    let mut sequences: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for event in wire.lock().unwrap().iter() {
        if event.starts_with("E ") {
            continue;
        }
        let (key, state) = if let Some(key) = event.strip_prefix("W ") {
            (key, "W".to_owned())
        } else {
            let (key, from) = event.strip_prefix("A ").unwrap().rsplit_once(' ').unwrap();
            (key, format!("A {from}"))
        };
        let states = sequences.entry(key.to_owned()).or_default();
        if states.last() != Some(&state) {
            states.push(state);
        }
    }
    sequences
}

/// The End-of-RIB markers a receiver was sent, in order.
fn markers(wire: &Log) -> Vec<String> {
    wire.lock()
        .unwrap()
        .iter()
        .filter_map(|event| event.strip_prefix("E ").map(str::to_owned))
        .collect()
}

/// Whether `stream` is `reference` with intermediate states left out. A
/// prefix that comes and goes within one window is not sent at all.
fn coalesces(stream: &[String], reference: &[String]) -> bool {
    let mut rest = reference.iter();
    let end = stream.last().map_or("W", String::as_str);
    stream.iter().all(|state| rest.any(|seen| seen == state))
        && reference.last().is_some_and(|last| last == end)
}

/// One stable receiver's per-prefix sequences and its End-of-RIB markers.
type Streams = (BTreeMap<String, Vec<String>>, Vec<String>);

#[derive(Clone, Copy, Debug, PartialEq)]
enum Mode {
    /// Strict arrival order, one message per distribution window.
    Reference,
    /// Strict arrival order.
    Fifo,
    Lane,
}

thread_local! {
    static PACED_DEPARTURE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// Overtakes seen at the last turn of a running first-group build.
    static BUILD_BASE: std::cell::Cell<Option<f64>> = const { std::cell::Cell::new(None) };
    static PASSED_IN_BUILD: std::cell::Cell<f64> = const { std::cell::Cell::new(0.0) };
}

fn overtaken(manager: &RibManager) -> f64 {
    overtakes(manager).iter().map(|(_, count)| count).sum()
}

fn note_paced_work(manager: &RibManager) {
    if manager.source_departure.is_some() {
        PACED_DEPARTURE.set(true);
    }
    let building = (manager.first_group_build.is_some()).then(|| overtaken(manager));
    if let (Some(base), Some(now)) = (BUILD_BASE.replace(building), building) {
        PASSED_IN_BUILD.set(PASSED_IN_BUILD.get() + now - base);
    }
}

#[derive(Debug, PartialEq)]
struct Outcome {
    loc_rib: BTreeMap<Prefix, IpAddr>,
    adj_rib_in: BTreeMap<String, usize>,
    receivers: Vec<BTreeMap<String, String>>,
    series: BTreeMap<String, f64>,
}

/// The outcome, each stable receiver's per-prefix streams and the overtakes.
/// `capped` gives receiver 0 an outbound prefix limit.
async fn outcome(
    seed: u64,
    mode: Mode,
    capped: bool,
    deletes: bool,
) -> (Outcome, Vec<Streams>, f64) {
    // With `deletes` the queue brings the sources up, on handles of their own:
    // no other peer may carry their labels.
    let registered = if deletes { 0 } else { SOURCES };
    let (tx, mut manager, _log, mut wires) = wired_fleet(registered, RECEIVERS);
    manager.parked.strict_fifo = mode != Mode::Lane;
    if mode == Mode::Reference {
        manager.distribution_window_limits.messages = 1;
    }
    if capped {
        use super::outbound_prefix_limits::{apply, limit_config, prepare};
        prepare(
            &mut manager,
            1,
            limit_config(&[(receiver(0), Some(8), None)], &[]),
        )
        .expect("preflight passes");
        apply(&mut manager, 1, true).expect("activation passes");
    }
    manager.actor_turn_check = Some(note_paced_work);
    if deletes {
        manager.first_group_build_min_routes = 1;
        manager.initial_dump_defer_min_routes = 0;
        manager.initial_member_replays.min_routes = Some(1);
    }
    BUILD_BASE.set(None);
    let mut stable = vec![true; usize::from(RECEIVERS)];
    // Meter alternate sources, leaving the others on the direct input path.
    // Queue everything before the actor starts: each epoch's first two small
    // messages use free places, then even a one-row withdrawal pays. Size the
    // fleet for the whole history; this tests ordering, not transport waits.
    let fleet = crate::ingest_budget::FleetIngest::with_rows(MESSAGES * WIDE as usize);
    let mut epochs = BTreeMap::new();
    for update in queue(seed, deletes, &mut wires, &mut stable) {
        let update = match &update {
            RibUpdate::RoutesReceived {
                peer, session_id, ..
            }
            | RibUpdate::VpnRoutesReceived {
                peer, session_id, ..
            } if matches!(peer.addr(), IpAddr::V4(addr) if addr.octets()[3].is_multiple_of(2)) => {
                let epoch = epochs
                    .entry((*peer, *session_id))
                    .or_insert_with(crate::ingest_budget::IngestBudget::new);
                super::inbound_overtake::meter(&fleet, epoch, update)
            }
            _ => update,
        };
        tx.try_send(update).unwrap();
    }
    let actor = tokio::spawn(manager.run_actor());
    // Paced work, deferred registrations and resync ticks all settle.
    tokio::time::sleep(Duration::from_secs(120)).await;
    drop(tx);
    let manager = actor.await.unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    let passed = overtaken(&manager);
    if deletes {
        // No cleanup of an earlier neighbor took a source's gauges away.
        let series = source_series(&manager);
        for (peer, rib) in manager.ribs.iter().filter(|(_, rib)| !rib.is_empty()) {
            let label = format!("{:?}", peer.to_string());
            let gauge = series.iter().find(|(name, _)| {
                name.starts_with("bgp_rib_prefixes ")
                    && name.contains("ipv4_unicast")
                    && name.contains(&label)
            });
            let held = gauge.map(|(_, held)| held.to_string());
            let table = Some(rib.len().to_string());
            assert_eq!(held, table, "seed {seed}, {mode:?}: {peer}");
        }
    }
    let outcome = Outcome {
        loc_rib: manager
            .loc_rib
            .iter()
            .map(|route| (route.prefix, route.next_hop))
            .collect(),
        adj_rib_in: manager
            .ribs
            .iter()
            .filter(|(_, rib)| !rib.is_empty())
            .map(|(peer, rib)| (peer.to_string(), rib.len()))
            .collect(),
        receivers: wires.iter().map(table).collect(),
        series: if deletes {
            source_series(&manager)
        } else {
            BTreeMap::new()
        },
    };
    let streams = wires
        .iter()
        .zip(&stable)
        .filter(|(_, stable)| **stable)
        .map(|(wire, _)| (sequences(wire), markers(wire)))
        .collect();
    (outcome, streams, passed)
}

#[tokio::test(start_paused = true)]
async fn the_lane_leaves_the_tables_strict_fifo_leaves() {
    Box::pin(compare(false)).await;
}

#[tokio::test(start_paused = true)]
async fn the_lane_leaves_what_strict_fifo_leaves_when_sources_are_deleted() {
    Box::pin(compare(true)).await;
}

async fn compare(deletes: bool) {
    let mut passed = 0.0;
    let mut compared = 0;
    let mut marked = 0;
    for seed in SEEDS {
        // Every eighth seed caps a receiver, which closes the lane.
        let capped = seed % 8 == 0;
        let (mut reference, shown, _) =
            Box::pin(outcome(seed, Mode::Reference, capped, deletes)).await;
        let (mut fifo, fifo_streams, none) =
            Box::pin(outcome(seed, Mode::Fifo, capped, deletes)).await;
        assert!(none == 0.0, "seed {seed}: strict FIFO overtook");
        let (mut lane, lane_streams, count) =
            Box::pin(outcome(seed, Mode::Lane, capped, deletes)).await;
        if capped {
            // Which prefixes of one batch take the capped slots follows
            // table order, which differs between two managers.
            for outcome in [&mut reference, &mut fifo, &mut lane] {
                assert!(outcome.receivers[0].len() <= 8, "seed {seed}: over the cap");
                outcome.receivers[0].clear();
            }
        }
        assert_eq!(
            lane, fifo,
            "seed {seed}: {count} overtakes changed the outcome"
        );
        assert_eq!(fifo, reference, "seed {seed}: the reference run diverged");
        assert!(
            fifo.receivers[1..].iter().any(|table| !table.is_empty()),
            "seed {seed}: no receiver holds a route"
        );
        if capped {
            assert!(
                count == 0.0,
                "seed {seed}: {count} overtakes with a capped receiver"
            );
            continue;
        }
        for (name, streams) in [("FIFO", &fifo_streams), ("lane", &lane_streams)] {
            assert_eq!(streams.len(), shown.len(), "seed {seed}");
            for (at, ((stream, marks), (reference, shown_marks))) in
                streams.iter().zip(&shown).enumerate()
            {
                assert_eq!(
                    marks, shown_marks,
                    "seed {seed}: {name} stable receiver {at} was sent different End-of-RIB markers"
                );
                marked += marks.len();
                assert!(
                    stream.keys().all(|key| reference.contains_key(key)),
                    "seed {seed}: {name} stable receiver {at} was sent another prefix"
                );
                for (key, shown) in reference {
                    let sent = stream.get(key).map_or(&[][..], Vec::as_slice);
                    assert!(
                        coalesces(sent, shown),
                        "seed {seed}: {name} stable receiver {at}, {key}: sent {sent:?}, \
                         arrival order shows {shown:?}"
                    );
                    compared += 1;
                }
            }
        }
        passed += count;
    }
    eprintln!(
        "overtakes across {} seeds: {passed}; {compared} per-receiver prefix streams and \
         {marked} End-of-RIB markers compared",
        SEEDS.len()
    );
    assert!(passed >= 64.0, "the oracle exercised {passed} overtakes");
    assert!(compared > 1_000, "{compared} streams compared");
    assert!(marked > 100, "{marked} End-of-RIB markers compared");
    assert!(PACED_DEPARTURE.get(), "no seed paced a source departure");
    if deletes {
        let passed = PASSED_IN_BUILD.get();
        eprintln!("{passed} of them during a first-group build");
        assert!(passed >= 16.0, "{passed} overtakes during a build");
    }
}

/// Sources `0..RESTARTED` came back with stale routes and owe a marker.
const RESTARTED: u8 = 3;

/// Each receiver's per-prefix streams, the Loc-RIB and the overtakes.
async fn marker_outcome(seed: u64, strict: bool) -> (Vec<Streams>, Vec<String>, f64) {
    let mut rng = Rng(seed);
    let (tx, mut manager, _log, wires) = wired_fleet(SOURCES, RECEIVERS);
    manager.parked.strict_fifo = strict;
    manager.distribution_window_limits.messages = 1;
    for at in 0..RESTARTED {
        let peer = peer_v4(source(at));
        // Few enough that a sweep often leaves a prefix with no route.
        let routes = (0..6)
            .map(|_| make_route(prefix(rng.below(SHARED)), source(at)))
            .collect();
        manager.handle_update(test_session_routes_received(peer, 0, routes));
        drain_route_chunks(&mut manager);
        if at == 0 {
            let family = vec![(Afi::Ipv4, Safi::Unicast)];
            manager.handle_update(gr_with_llgr(peer, 300, family.clone(), family, 3_600));
            manager.sweep_gr_stale(peer);
        } else {
            manager.handle_update(restarting(peer, 0));
        }
        manager.handle_update(registering_peer_up(peer, 1));
    }
    for _ in 0..48 {
        let fresh = RESTARTED + u8::try_from(rng.below(3)).unwrap();
        let back = u8::try_from(rng.below(u32::from(RESTARTED))).unwrap();
        let (at, session_id) = match rng.below(10) {
            0..=1 => {
                tx.try_send(RibUpdate::EndOfRib {
                    peer: peer_v4(source(back)),
                    session_id: 1,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                })
                .unwrap();
                continue;
            }
            2 => (back, 1),
            _ => (fresh, 0),
        };
        let shared = prefix(rng.below(SHARED));
        let withdraws = rng.below(3) == 0;
        let routes = (!withdraws).then(|| make_route(shared, source(at)));
        let mut update = test_session_routes_received(
            peer_v4(source(at)),
            session_id,
            routes.into_iter().collect(),
        );
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update
            && withdraws
        {
            withdrawn.push((Prefix::V4(shared), 0));
        }
        tx.try_send(update).unwrap();
    }
    drop(tx);
    let manager = Box::pin(manager.run_actor()).await;
    // Let the writers' collectors drain.
    tokio::time::sleep(Duration::from_secs(1)).await;
    let mut loc_rib: Vec<_> = (manager.loc_rib.iter())
        .map(|route| format!("{:?} {} {}", route.prefix, route.next_hop, route.is_stale))
        .collect();
    loc_rib.sort();
    let streams = (wires.iter())
        .map(|wire| (sequences(wire), markers(wire)))
        .collect();
    (streams, loc_rib, overtaken(&manager))
}

#[tokio::test(start_paused = true)]
async fn the_lane_shows_receivers_every_sweep_strict_fifo_shows() {
    let mut passed = 0.0;
    for seed in 1..=64 {
        let (shown, fifo, none) = Box::pin(marker_outcome(seed, true)).await;
        assert!(none == 0.0, "seed {seed}: strict FIFO overtook");
        let (streams, lane, count) = Box::pin(marker_outcome(seed, false)).await;
        assert_eq!(lane, fifo, "seed {seed}: {count} overtakes");
        assert_eq!(streams, shown, "seed {seed}: {count} overtakes");
        passed += count;
    }
    assert!(passed >= 256.0, "the oracle exercised {passed} overtakes");
}
