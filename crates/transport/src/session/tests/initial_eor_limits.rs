//! Per-family Add-Path limits from a real OPEN to the wire: the exact
//! limits a session's `PeerUp` hands the RIB, and where each initial
//! End-of-RIB lands in the bytes it sends.
//!
//! Each session is a real `PeerSession` established through its FSM. Its
//! RIB messages go to a relay the test forwards to a real `RibManager`,
//! except in the run-loop case, which sends them there itself.
//! `RESULT` lines and panics report what was sent; `FIXTURE` ones report a
//! setup that did not do what the case needs. The wire needs real time, so
//! a quiet wait only ends the stream (it spans three 1 s resync ticks).
use std::collections::{BTreeSet, HashMap};

use rustbgpd_wire::{AddPathFamily, PathsLimitFamily};

use super::*;

type Family = (Afi, Safi);

const V4: Family = (Afi::Ipv4, Safi::Unicast);
const V6: Family = (Afi::Ipv6, Safi::Unicast);
const VPN: Family = (Afi::Ipv4, Safi::MplsVpn);
const LABELED: Family = (Afi::Ipv4, Safi::LabeledUnicast);
const EVPN: Family = (Afi::L2Vpn, Safi::Evpn);
const UNICAST: &[Family] = &[V4, V6];
const FAMILIES: &[Family] = &[V4, V6, VPN, LABELED, EVPN];
const PREFIXES: u8 = 4;
const SOURCES: u8 = 3;
const QUIET: Duration = Duration::from_secs(3);

fn label(family: Family) -> &'static str {
    match family {
        V4 => "v4",
        V6 => "v6",
        VPN => "vpn",
        LABELED => "labeled",
        _ => "evpn",
    }
}

/// One negotiated shape: our `send_max` (0 is unlimited), the peer's
/// Paths-Limit tuples, and whether IPv6 unicast has an export next hop.
struct Shape {
    name: &'static str,
    families: &'static [Family],
    send_max: u32,
    tuples: &'static [(Family, u16)],
    v6_next_hop: bool,
    /// The receiver is a route-server client, so it is sent each source's
    /// next hop, not the socket's loopback address.
    route_server: bool,
}

const BASE: Shape = Shape {
    name: "",
    families: UNICAST,
    send_max: 0,
    tuples: &[],
    v6_next_hop: true,
    route_server: false,
};

fn config(shape: &Shape) -> TransportConfig {
    let mut peer = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer.connect_retry_secs = 30;
    peer.families = shape.families.to_vec();
    peer.add_path_send = true;
    peer.add_path_send_max = shape.send_max;
    let mut config = TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());
    config.route_server_client = shape.route_server;
    config.local_ipv6_nexthop = shape
        .v6_next_hop
        .then(|| "2001:db8:0:1::1".parse().unwrap());
    config
}

fn session(
    shape: &Shape,
    rib_capacity: usize,
    identity: SessionIdentity,
) -> (PeerSession, mpsc::Receiver<RibUpdate>) {
    let (_commands, cmd_rx) = mpsc::channel(8);
    let (relay_tx, relay_rx) = mpsc::channel(rib_capacity);
    let session = PeerSession::new_with_identity_and_lifecycle(
        config(shape),
        BgpMetrics::new(),
        cmd_rx,
        relay_tx,
        None,
        None,
        None,
        None,
        None,
        None,
        None,
        false,
        identity,
    );
    (session, relay_rx)
}

/// The peer's OPEN. It can receive Add-Path for every family but EVPN.
fn open(shape: &Shape) -> rustbgpd_wire::OpenMessage {
    let mut capabilities: Vec<_> = shape
        .families
        .iter()
        .map(|&(afi, safi)| Capability::MultiProtocol { afi, safi })
        .collect();
    capabilities.push(Capability::FourOctetAs { asn: 65002 });
    capabilities.push(Capability::AddPath(
        shape
            .families
            .iter()
            .filter(|family| **family != EVPN)
            .map(|&(afi, safi)| AddPathFamily {
                afi,
                safi,
                send_receive: AddPathMode::Receive,
            })
            .collect(),
    ));
    if !shape.tuples.is_empty() {
        capabilities.push(Capability::PathsLimit(
            shape
                .tuples
                .iter()
                .map(|&((afi, safi), receive_limit)| PathsLimitFamily {
                    afi,
                    safi,
                    receive_limit,
                })
                .collect(),
        ));
    }
    rustbgpd_wire::OpenMessage {
        version: 4,
        my_as: 65002,
        hold_time: 90,
        bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
        capabilities,
    }
}

/// Bring `session` to Established from the peer's real OPEN.
async fn establish(session: &mut PeerSession, shape: &Shape) -> TcpStream {
    let (client, wire) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    session.drive_fsm(Event::OpenReceived(open(shape))).await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(
        session.fsm.state(),
        SessionState::Established,
        "FIXTURE [{}]: not Established",
        shape.name
    );
    wire
}

/// The on/off scalar, sendable families, and exact limits, with each list
/// sorted for printing.
#[derive(Debug, PartialEq)]
struct Handoff {
    seed: u32,
    sendable: Vec<&'static str>,
    exact: Vec<(&'static str, u32)>,
}

impl Handoff {
    fn of(seed: u32, sendable: &[Family], exact: &[(Family, u32)]) -> Self {
        let mut sendable: Vec<_> = sendable.iter().map(|f| label(*f)).collect();
        sendable.sort_unstable();
        let mut exact: Vec<_> = exact.iter().map(|&(f, max)| (label(f), max)).collect();
        exact.sort_unstable();
        Self {
            seed,
            sendable,
            exact,
        }
    }
}

/// Read every message the session handed the RIB, in order. The last one
/// is its only `PeerUp`, so nothing about the limits can follow it.
fn handoff(name: &str, updates: &[RibUpdate]) -> Handoff {
    let ups = updates
        .iter()
        .filter(|update| matches!(update, RibUpdate::PeerUp { .. }))
        .count();
    let Some(RibUpdate::PeerUp {
        add_path_send_families,
        sendable_families,
        ..
    }) = updates.last()
    else {
        panic!("RESULT [{name}]: PeerUp is not the last message");
    };
    assert_eq!(ups, 1, "RESULT [{name}]: more than one PeerUp");
    let seed = add_path_send_families
        .iter()
        .map(|(_, limit)| *limit)
        .min()
        .unwrap_or(0);
    let handoff = Handoff::of(seed, sendable_families, add_path_send_families);
    println!(
        "RESULT: [{name}] PeerUp is message {0} of {0}: {handoff:?}",
        updates.len()
    );
    handoff
}

#[tokio::test]
async fn peer_up_is_last_and_carries_each_sendable_familys_exact_limit() {
    const ALL: u32 = u32::MAX;
    let shape = |name, send_max, tuples| Shape {
        name,
        send_max,
        tuples,
        ..BASE
    };
    let shapes: [(Shape, Handoff); 9] = [
        (
            shape("SEED-1-3", 0, &[(V4, 1), (V6, 3)]),
            Handoff::of(1, UNICAST, &[(V4, 1), (V6, 3)]),
        ),
        (
            shape("SEED-ONE-TUPLE", 0, &[(V4, 1)]),
            Handoff::of(1, UNICAST, &[(V4, 1), (V6, ALL)]),
        ),
        (
            shape("SEED-ONE-TUPLE-MAX-2", 2, &[(V4, 1)]),
            Handoff::of(1, UNICAST, &[(V4, 1), (V6, 2)]),
        ),
        (
            shape("SEED-MAX-1", 1, &[(V4, 1), (V6, 3)]),
            Handoff::of(1, UNICAST, &[(V4, 1), (V6, 1)]),
        ),
        (
            shape("SEED-NO-TUPLES", 3, &[]),
            Handoff::of(3, UNICAST, &[(V4, 3), (V6, 3)]),
        ),
        // The withheld family's lower limit does not reach the scalar.
        (
            Shape {
                v6_next_hop: false,
                ..shape("SEED-WITHHELD", 0, &[(V4, 3), (V6, 1)])
            },
            Handoff::of(3, &[V4], &[(V4, 3)]),
        ),
        // A zero tuple is ignored, and `send_max` can be below or above the
        // peer's limit.
        (
            shape("SEED-ZERO", 2, &[(V4, 0), (V6, 5)]),
            Handoff::of(2, UNICAST, &[(V4, 2), (V6, 2)]),
        ),
        (
            shape("SEED-ABOVE", 5, &[(V4, 0), (V6, 2)]),
            Handoff::of(2, UNICAST, &[(V4, 5), (V6, 2)]),
        ),
        // One tuple among four Add-Path families; EVPN never negotiates it.
        (
            Shape {
                families: FAMILIES,
                ..shape("SEED-FAMILIES", 4, &[(VPN, 2)])
            },
            Handoff::of(2, FAMILIES, &[(V4, 4), (V6, 4), (VPN, 2), (LABELED, 4)]),
        ),
    ];
    for (shape, expected) in shapes {
        let (mut peer, mut relay) = session(&shape, 64, SessionIdentity::default());
        let _wire = establish(&mut peer, &shape).await;
        let updates: Vec<_> = std::iter::from_fn(|| relay.try_recv().ok()).collect();
        assert_eq!(
            handoff(shape.name, &updates),
            expected,
            "RESULT [{}]: unexpected limits",
            shape.name
        );
    }
}

/// A negotiated limit map alone does not enable Add-Path send.
#[tokio::test]
async fn limits_need_local_add_path_send() {
    let shape = Shape {
        name: "SEND-OFF",
        send_max: 3,
        tuples: &[],
        ..BASE
    };
    for (send, seed, exact) in [(true, 2, &[(V4, 2), (V6, 3)][..]), (false, 0, &[])] {
        let (mut peer, mut relay) = session(&shape, 64, SessionIdentity::default());
        peer.config.peer.add_path_send = send;
        let mut negotiated = negotiated_session(65002, false);
        negotiated.negotiated_families = UNICAST.to_vec();
        for (family, limit) in [(V4, 2), (V6, 3)] {
            negotiated
                .add_path_families
                .insert(family, AddPathMode::Send);
            negotiated
                .effective_add_path_send_limits
                .insert(family, limit);
        }
        peer.execute_actions(vec![Action::SessionEstablished(Box::new(negotiated))])
            .await;
        let updates: Vec<_> = std::iter::from_fn(|| relay.try_recv().ok()).collect();
        assert_eq!(
            handoff(shape.name, &updates),
            Handoff::of(seed, UNICAST, exact),
            "RESULT [SEND-OFF]: send={send}"
        );
    }
}

/// With the RIB channel full after any message, the RIB is never handed
/// `PeerUp` without its limits, and nothing follows it.
#[tokio::test]
async fn a_full_rib_channel_never_separates_peer_up_from_its_limits() {
    let shape = Shape {
        name: "SPLIT",
        send_max: 0,
        tuples: &[(V4, 1), (V6, 3)],
        ..BASE
    };
    let (mut peer, mut relay) = session(&shape, 64, SessionIdentity::default());
    let _wire = establish(&mut peer, &shape).await;
    let total = std::iter::from_fn(|| relay.try_recv().ok()).count();

    for capacity in 1..=total {
        let (mut peer, mut relay) = session(&shape, capacity, SessionIdentity::default());
        let _wire = establish(&mut peer, &shape).await;
        let mut seen: Vec<_> = std::iter::from_fn(|| relay.try_recv().ok()).collect();
        assert_eq!(seen.len(), capacity, "FIXTURE [SPLIT]: not full");
        assert_eq!(
            (
                peer.rib_backlog.len(),
                matches!(peer.rib_backlog.back(), Some((RibUpdate::PeerUp { .. }, _))),
            ),
            (total - capacity, capacity < total),
            "RESULT [SPLIT]: capacity {capacity}: PeerUp does not wait whole and last"
        );
        tokio::join!(peer.flush_rib_backlog(), async {
            while seen.len() < total {
                seen.push(relay.recv().await.unwrap());
            }
        });
        assert!(peer.rib_backlog.is_empty() && relay.try_recv().is_err());
        assert_eq!(
            handoff(shape.name, &seen),
            Handoff::of(1, UNICAST, &[(V4, 1), (V6, 3)]),
            "RESULT [SPLIT]: capacity {capacity}"
        );
    }
}

/// RFC 4271 section 6.8: a held collision candidate hands the RIB nothing
/// until it is promoted, and then its `PeerUp` with its own limits.
#[tokio::test]
async fn a_promoted_candidate_carries_its_own_limits() {
    let shape = Shape {
        name: "PROMOTE",
        send_max: 0,
        tuples: &[(V4, 1), (V6, 3)],
        ..BASE
    };
    let (mut peer, mut relay) = session(&shape, 64, SessionIdentity::inbound_candidate(2));
    let (local, _remote) = connected_stream_pair().await;
    peer.test_install_stream(local);
    peer.drive_fsm(Event::ManualStart).await;
    for message in [Message::Open(open(&shape)), Message::Keepalive] {
        peer.read_buf
            .buf
            .extend_from_slice(&rustbgpd_wire::encode_message(&message).unwrap());
    }
    peer.process_read_buffer().await;
    assert!(
        peer.collision_verdict_pending() && relay.try_recv().is_err(),
        "FIXTURE [PROMOTE]: the candidate is not held"
    );
    let (reply, done) = oneshot::channel();
    assert_eq!(
        peer.handle_command(PeerCommand::ActivateMaxPrefixMetrics {
            notification_idle_failures: 0,
            reply,
        })
        .await,
        ControlFlow::Continue(())
    );
    done.await.unwrap();
    let updates: Vec<_> = std::iter::from_fn(|| relay.try_recv().ok()).collect();
    assert_eq!(
        handoff(shape.name, &updates),
        Handoff::of(1, UNICAST, &[(V4, 1), (V6, 3)])
    );
}

/// Decoded UPDATE frames, applied in wire order.
#[derive(Default)]
struct Wire {
    name: &'static str,
    frames: usize,
    updates: Vec<UpdateMessage>,
    table: HashMap<(Family, String), BTreeSet<u32>>,
    /// (family, frame number, fewest paths on any of its prefixes then).
    markers: Vec<(Family, usize, usize)>,
    most_paths: HashMap<Family, usize>,
}

impl Wire {
    fn paths(&self, family: Family) -> Vec<usize> {
        let mut counts: Vec<_> = self
            .table
            .iter()
            .filter(|((of, _), _)| *of == family)
            .map(|(_, ids)| ids.len())
            .collect();
        counts.resize(usize::from(PREFIXES).max(counts.len()), 0);
        counts
    }

    /// Apply one UPDATE. Returns false for the closing sentinel.
    fn record(&mut self, update: &UpdateMessage) -> bool {
        let parsed = update
            .parse(true, true, &[V4, V6, VPN, LABELED])
            .unwrap_or_else(|error| panic!("FIXTURE [{}]: {error}", self.name));
        let body = |entries: &[Ipv4NlriEntry]| -> Vec<(Family, String, u32)> {
            entries
                .iter()
                .map(|e| (V4, e.prefix.to_string(), e.path_id))
                .collect()
        };
        let mut announced = body(&parsed.announced);
        let mut withdrawn = body(&parsed.withdrawn);
        let mut marker =
            (parsed.attributes.is_empty() && announced.is_empty() && withdrawn.is_empty())
                .then_some(V4);
        for attribute in &parsed.attributes {
            match attribute {
                PathAttribute::MpReachNlri(mp) => {
                    let family = (mp.afi, mp.safi);
                    announced.extend(
                        mp.announced
                            .iter()
                            .map(|e| (family, e.prefix.to_string(), e.path_id)),
                    );
                    announced.extend(
                        mp.vpn_announced
                            .iter()
                            .map(|e| (family, format!("{:?}", e.nlri.key()), e.path_id)),
                    );
                    announced.extend(
                        mp.labeled_announced
                            .iter()
                            .map(|e| (family, format!("{:?}", e.nlri.key()), e.path_id)),
                    );
                    announced.extend(
                        mp.evpn_announced
                            .iter()
                            .map(|route| (family, format!("{:?}", route.key()), 0)),
                    );
                }
                PathAttribute::MpUnreachNlri(mp) => {
                    assert!(
                        mp.vpn_withdrawn.is_empty()
                            && mp.labeled_withdrawn.is_empty()
                            && mp.evpn_withdrawn.is_empty(),
                        "FIXTURE [{}]: no case withdraws these families",
                        self.name
                    );
                    let family = (mp.afi, mp.safi);
                    if mp.withdrawn.is_empty() && parsed.attributes.len() == 1 {
                        marker = Some(family);
                    }
                    withdrawn.extend(
                        mp.withdrawn
                            .iter()
                            .map(|e| (family, e.prefix.to_string(), e.path_id)),
                    );
                }
                _ => {}
            }
        }
        let sentinel = sentinel().to_string();
        if announced.iter().any(|(_, prefix, _)| *prefix == sentinel) {
            return false;
        }
        self.frames += 1;
        self.updates.push(update.clone());
        for (family, prefix, path_id) in &withdrawn {
            if let Some(ids) = self.table.get_mut(&(*family, prefix.clone())) {
                ids.remove(path_id);
            }
        }
        for (family, prefix, path_id) in &announced {
            self.table
                .entry((*family, prefix.clone()))
                .or_default()
                .insert(*path_id);
        }
        for ((family, _), ids) in &self.table {
            let most = self.most_paths.entry(*family).or_default();
            *most = ids.len().max(*most);
        }
        if let Some(family) = marker {
            let fewest = self.paths(family).into_iter().min().unwrap_or(0);
            self.markers.push((family, self.frames, fewest));
        }
        let print = |rows: &[(Family, String, u32)]| {
            let mut rows: Vec<_> = rows.iter().map(|(_, p, id)| format!("{p}#{id}")).collect();
            rows.sort_unstable();
            rows
        };
        println!(
            "RESULT: [{}] frame {}: announce={:?} withdraw={:?} end_of_rib={:?}",
            self.name,
            self.frames,
            print(&announced),
            print(&withdrawn),
            marker.map(label)
        );
        true
    }

    fn has_marker(&self, family: Family) -> bool {
        self.markers.iter().any(|marker| marker.0 == family)
    }

    /// Print the facts and panic on any difference from the correct result.
    fn judge(&self, expect: &[(Family, usize)]) {
        let mut wrong = Vec::new();
        for &(family, want) in expect {
            let of: Vec<_> = self.markers.iter().filter(|m| m.0 == family).collect();
            assert!(
                !of.is_empty(),
                "FIXTURE [{}]: no {} End-of-RIB was sent",
                self.name,
                label(family)
            );
            let (_, at, fewest) = *of[0];
            let finals = self.paths(family);
            let most = self.most_paths.get(&family).copied().unwrap_or(0);
            let complete = finals.iter().all(|&paths| paths == want);
            let early = fewest < want && complete;
            let repeat = of.len() > 1;
            let over = most > want;
            println!(
                "RESULT: [{}] {}: allowed={want} end_of_rib_count={} first_at_frame={at} \
                 fewest_paths_at_first={fewest} final_paths={finals:?} most_paths_ever={most} \
                 early={early} repeat={repeat} over_limit={over}",
                self.name,
                label(family),
                of.len()
            );
            for (bad, what) in [
                (early, "M1-early"),
                (repeat, "M1-repeat"),
                (over, "OVER-LIMIT"),
                (!complete, "MISSING-OR-EXTRA-PATHS"),
            ] {
                if bad {
                    wrong.push(format!("{what} {}", label(family)));
                }
            }
        }
        assert!(wrong.is_empty(), "RESULT [{}]: {wrong:?}", self.name);
    }
}

fn imet(source: Ipv4Addr, tag: u8) -> rustbgpd_rib::EvpnRibRoute {
    rustbgpd_rib::EvpnRibRoute {
        route: EvpnRoute::Imet(rustbgpd_wire::EvpnImet {
            rd: "65000:100".parse().unwrap(),
            ethernet_tag: rustbgpd_wire::EthernetTagId(u32::from(tag)),
            originator_ip: "192.0.2.10".parse().unwrap(),
        }),
        peer: PeerId::from_addr(IpAddr::V4(source)),
        peer_router_id: source,
        ..make_smet_route(2)
    }
}

/// A real RIB holding three sources for every key of every family.
async fn seeded_rib(name: &str, metrics: &BgpMetrics) -> mpsc::Sender<RibUpdate> {
    let (tx, rx) = mpsc::channel(64);
    let (_query_tx, query_rx) = mpsc::channel(8);
    tokio::spawn(rustbgpd_rib::RibManager::new(rx, query_rx, None, None, metrics.clone()).run());
    for host in 1..=SOURCES {
        let source = Ipv4Addr::new(10, 0, 1, host);
        let mut announced = Vec::new();
        for n in 0..PREFIXES {
            let route = make_sourced_route(
                source,
                Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, n), 32),
                65_010 + u32::from(host),
            );
            let mut v6 = route.clone();
            v6.prefix = Prefix::V6(Ipv6Prefix::new(
                Ipv6Addr::new(0x2001, 0xdb8, 0x700, u16::from(n), 0, 0, 0, 0),
                64,
            ));
            v6.next_hop = IpAddr::V6(Ipv6Addr::new(
                0x2001,
                0xdb8,
                0xff,
                0,
                0,
                0,
                0,
                u16::from(host),
            ));
            v6.attributes = AttrSet::new(
                route
                    .attributes
                    .iter()
                    .filter(|attribute| !matches!(attribute, PathAttribute::NextHop(_)))
                    .cloned()
                    .collect(),
            );
            announced.extend([route, v6]);
        }
        let peer = PeerId::from_addr(IpAddr::V4(source));
        register_test_source(&tx, peer, 0).await;
        let prefix = |n| Ipv4Addr::new(10, 0, n, 0);
        tx.send(RibUpdate::VpnRoutesReceived {
            peer,
            session_id: 0,
            announced: (0..PREFIXES)
                .map(|n| {
                    let mut route = make_vpn_rib_route(100);
                    route.nlri.prefix = VpnPrefix::v4(prefix(n), 24).unwrap();
                    (route.peer, route.peer_router_id) = (peer, source);
                    route
                })
                .collect(),
            withdrawn: vec![],
        })
        .await
        .unwrap();
        tx.send(RibUpdate::LabeledRoutesReceived {
            peer,
            session_id: 0,
            announced: (0..PREFIXES)
                .map(|n| {
                    let mut route = make_labeled_rib_route(100);
                    route.nlri.prefix = Prefix::V4(Ipv4Prefix::new(prefix(n), 24));
                    (route.peer, route.peer_router_id) = (peer, source);
                    route
                })
                .collect(),
            withdrawn: vec![],
        })
        .await
        .unwrap();
        tx.send(RibUpdate::RoutesReceived {
            peer,
            session_id: 0,
            announced,
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: (0..PREFIXES).map(|n| imet(source, n)).collect(),
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
    }
    assert_eq!(
        barrier(&tx).await,
        FAMILIES.len() * usize::from(PREFIXES),
        "FIXTURE [{name}]: wrong Loc-RIB size"
    );
    tx
}

/// Wait until the RIB has handled everything sent to it so far; the answer is
/// its Loc-RIB size.
pub(super) async fn barrier(rib: &mpsc::Sender<RibUpdate>) -> usize {
    let (reply, count) = oneshot::channel();
    rib.send(RibUpdate::QueryLocRibCount { reply })
        .await
        .unwrap();
    count.await.expect("FIXTURE: the RIB actor stopped")
}

fn credit_refusals(metrics: &BgpMetrics) -> f64 {
    counter_samples(metrics, "bgp_outbound_commit_refusals_total")
        .into_iter()
        .filter(|(labels, _)| labels.get("reason").map(String::as_str) == Some("outbound_credit"))
        .map(|(_, value)| value)
        .sum()
}

async fn read_update(name: &str, stream: &mut TcpStream) -> UpdateMessage {
    loop {
        let message = tokio::time::timeout(Duration::from_secs(5), read_single_bgp_message(stream))
            .await
            .unwrap_or_else(|_| panic!("FIXTURE [{name}]: wire read timed out"));
        if let Message::Update(update) = message {
            return update;
        }
    }
}

/// The prefix of the route that closes each case.
fn sentinel() -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 128), 25)
}

/// Relay one real session to a real RIB and decode everything it writes.
/// With `held`, the session writes nothing until the RIB has handled all
/// of its messages. Otherwise its first table and markers are read off the
/// wire first.
async fn wire_case(shape: &Shape, held: bool) -> Wire {
    let name = shape.name;
    let metrics = BgpMetrics::new();
    let rib = seeded_rib(name, &metrics).await;
    let (mut peer, mut relay) = session(shape, 64, SessionIdentity::default());
    let mut stream = establish(&mut peer, shape).await;
    let updates: Vec<_> = std::iter::from_fn(|| relay.try_recv().ok()).collect();
    handoff(name, &updates);
    let mut wire = Wire {
        name,
        ..Wire::default()
    };
    for update in updates {
        assert!(rib.try_send(update).is_ok(), "FIXTURE [{name}]: RIB full");
    }
    barrier(&rib).await;
    if held {
        assert!(
            !peer.outbound_rx.is_empty(),
            "FIXTURE [{name}]: no table is waiting to be written"
        );
    } else {
        while let Ok(update) = peer.outbound_rx.try_recv() {
            peer.test_drain_outbound(update).await;
        }
        while !shape.families.iter().all(|family| wire.has_marker(*family)) {
            let update = read_update(name, &mut stream).await;
            wire.record(&update);
        }
        println!("RESULT: [{name}] -- first table read off the wire --");
    }
    while let Ok(update) = tokio::time::timeout(QUIET, peer.outbound_rx.recv()).await {
        let update = update.unwrap_or_else(|| panic!("FIXTURE [{name}]: outbound closed"));
        peer.test_drain_outbound(update).await;
    }
    let refusals = credit_refusals(&metrics);
    println!("RESULT: [{name}] refusals: {refusals}");
    assert!(
        refusals == 0.0,
        "RESULT [{name}]: a second table was refused"
    );
    let mut last = empty_outbound_update();
    last.exact_export_snapshot = Some(peer.publish_export_profile());
    last.announce = vec![make_sourced_route(
        Ipv4Addr::new(10, 0, 1, 1),
        sentinel(),
        64_999,
    )]
    .into();
    last.next_hop_override = vec![None].into();
    peer.test_drain_outbound(last).await;
    loop {
        let update = read_update(name, &mut stream).await;
        if !wire.record(&update) {
            return wire;
        }
    }
}

#[tokio::test]
async fn wire_main_first_table_is_written_before_anything_else() {
    let shape = Shape {
        name: "WIRE-MAIN",
        send_max: 0,
        tuples: &[(V4, 1), (V6, 3)],
        ..BASE
    };
    wire_case(&shape, false).await.judge(&[(V4, 1), (V6, 3)]);
}

#[tokio::test]
async fn wire_held_every_message_handled_before_the_session_writes() {
    let shape = Shape {
        name: "WIRE-HELD",
        send_max: 0,
        tuples: &[(V4, 1), (V6, 3)],
        ..BASE
    };
    wire_case(&shape, true).await.judge(&[(V4, 1), (V6, 3)]);
}

#[tokio::test]
async fn wire_withheld_family_has_the_lower_limit() {
    let shape = Shape {
        name: "WIRE-NONSEND",
        send_max: 0,
        tuples: &[(V4, 3), (V6, 1)],
        v6_next_hop: false,
        ..BASE
    };
    wire_case(&shape, false).await.judge(&[(V4, 3), (V6, 0)]);
}

/// Losing the local IPv6 next hop stops announcements, not Add-Path encoding.
/// Read the old announcement and the new withdrawal before either End-of-RIB.
#[tokio::test]
async fn withheld_ipv6_withdrawal_names_the_helpers_actual_path() {
    let (rib, rx) = mpsc::channel(64);
    let (_queries, query_rx) = mpsc::channel(8);
    let helper = PeerId::from_ipv4(Ipv4Addr::new(10, 0, 0, 2));
    let manager = rustbgpd_rib::RibManager::new(rx, query_rx, None, None, BgpMetrics::new())
        .with_eor_grace(rustbgpd_rib::EorGraceConfig {
            peers: vec![rustbgpd_rib::EorGracePeerConfig {
                peer: helper.into(),
                deadline: tokio::time::Instant::now() + Duration::from_secs(120),
                families: UNICAST.to_vec(),
            }],
            replay_owners: vec![],
        });
    tokio::spawn(manager.run());

    let mut route = make_v6_unicast_route("2001:db8::1".parse().unwrap());
    let prefix = Prefix::V6(Ipv6Prefix::new("2001:db8::9".parse().unwrap(), 128));
    route.prefix = prefix;
    route.peer = PeerId::LOCAL;
    route.origin_type = rustbgpd_rib::RouteOrigin::Local;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::Communities(vec![rustbgpd_wire::COMMUNITY_BLACKHOLE]),
    ]);
    let (reply, injected) = oneshot::channel();
    rib.send(RibUpdate::InjectRoute { route, reply })
        .await
        .unwrap();
    injected.await.unwrap().unwrap();

    let mut sent = None;
    for id in [1, 2] {
        let shape = Shape {
            name: "GR-WITHHELD",
            v6_next_hop: id == 1,
            ..BASE
        };
        let (mut peer, mut relay) = session(&shape, 64, SessionIdentity::primary(id));
        peer.config.peer.graceful_restart = true;
        peer.fsm = Session::new(peer.config.peer.clone());
        let (local, mut wire) = connected_stream_pair().await;
        peer.test_install_stream(local);
        let mut hello = open(&shape);
        hello.capabilities.push(Capability::GracefulRestart {
            restart_state: false,
            notification: false,
            restart_time: 120,
            families: vec![],
        });
        peer.drive_fsm(Event::ManualStart).await;
        peer.drive_fsm(Event::OpenReceived(hello)).await;
        peer.drive_fsm(Event::KeepaliveReceived).await;
        assert_eq!(peer.fsm.state(), SessionState::Established);
        assert_eq!(peer.ipv6_unicast_withheld, id == 2);
        while let Ok(update) = relay.try_recv() {
            rib.send(update).await.unwrap();
        }
        let update = tokio::time::timeout(Duration::from_secs(5), peer.outbound_rx.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(update.end_of_rib, []);
        peer.test_drain_outbound(update).await;
        let message = read_update(shape.name, &mut wire).await;
        let parsed = message.parse(true, true, UNICAST).unwrap();
        if id == 1 {
            let row = parsed
                .attributes
                .iter()
                .find_map(|attr| match attr {
                    PathAttribute::MpReachNlri(mp) => mp.announced.first(),
                    _ => None,
                })
                .unwrap();
            assert_eq!(row.prefix, prefix);
            assert_ne!(row.path_id, 0);
            sent = Some(*row);
            peer.handle_tcp_disconnect();
            peer.drive_fsm(Event::TcpConnectionFails).await;
            while let Ok(update) = relay.try_recv() {
                rib.send(update).await.unwrap();
            }
            let (reply, removed) = oneshot::channel();
            rib.send(RibUpdate::WithdrawInjected {
                prefix,
                path_id: 0,
                allow_missing: false,
                owner: String::new(),
                override_owner: false,
                reply,
            })
            .await
            .unwrap();
            assert!(removed.await.unwrap().unwrap().removed);
        } else {
            let [PathAttribute::MpUnreachNlri(mp)] = parsed.attributes.as_slice() else {
                panic!("expected a withdrawal, got {parsed:?}");
            };
            assert_eq!(mp.withdrawn, [sent.unwrap()]);
        }
    }
}

#[tokio::test]
async fn wire_control_equal_limits() {
    let shape = Shape {
        name: "WIRE-EQUAL",
        send_max: 0,
        tuples: &[(V4, 3), (V6, 3)],
        ..BASE
    };
    wire_case(&shape, false).await.judge(&[(V4, 3), (V6, 3)]);
}

/// Unicast, VPN, labeled unicast and EVPN on one session: two families have
/// a peer limit, the other Add-Path ones use `send_max`, and EVPN sends one
/// path.
#[tokio::test]
async fn wire_every_family_uses_its_own_limit() {
    let shape = Shape {
        name: "WIRE-FAMILIES",
        families: FAMILIES,
        send_max: 3,
        tuples: &[(V4, 1), (VPN, 2)],
        ..BASE
    };
    wire_case(&shape, false)
        .await
        .judge(&[(V4, 1), (V6, 3), (VPN, 2), (LABELED, 3), (EVPN, 1)]);
}

/// The real run loop on a real socket, with the session's messages going
/// straight to the RIB.
#[tokio::test]
async fn wire_real_session_loop_sends_the_exact_table_then_each_marker() {
    for tuples in [&[(V4, 1), (V6, 3)], &[(V4, 3), (V6, 1)]] {
        let shape = Shape {
            name: "WIRE-LOOP",
            send_max: 0,
            tuples,
            ..BASE
        };
        let metrics = BgpMetrics::new();
        let rib = seeded_rib(shape.name, &metrics).await;
        let (local, mut remote) = connected_stream_pair().await;
        let (commands, cmd_rx) = mpsc::channel(8);
        let mut peer = PeerSession::new_inbound_with_identity_and_lifecycle(
            config(&shape),
            metrics.clone(),
            cmd_rx,
            rib.clone(),
            None,
            None,
            local,
            None,
            None,
            None,
            None,
            None,
            false,
            SessionIdentity::primary(1),
            None,
            None,
            crate::TcpAoRotationGeneration::STARTUP,
        );
        let task = tokio::spawn(async move { peer.run().await });
        commands.send(PeerCommand::Start).await.unwrap();
        for message in [Message::Open(open(&shape)), Message::Keepalive] {
            let bytes = rustbgpd_wire::encode_message(&message).unwrap();
            remote.write_all(&bytes).await.unwrap();
        }
        let mut wire = Wire {
            name: shape.name,
            ..Wire::default()
        };
        while !UNICAST.iter().all(|family| wire.has_marker(*family)) {
            let update = read_update(shape.name, &mut remote).await;
            wire.record(&update);
        }
        // Three resync ticks with nothing to change, then a route to end on.
        tokio::time::sleep(QUIET).await;
        let source = Ipv4Addr::new(10, 0, 1, 1);
        rib.send(RibUpdate::RoutesReceived {
            peer: PeerId::from_addr(IpAddr::V4(source)),
            session_id: 0,
            announced: vec![make_sourced_route(source, sentinel(), 65_011)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        loop {
            let update = read_update(shape.name, &mut remote).await;
            if !wire.record(&update) {
                break;
            }
        }
        assert!(
            credit_refusals(&metrics) == 0.0,
            "RESULT [WIRE-LOOP]: a second table was refused"
        );
        wire.judge(&tuples.map(|(family, limit)| (family, usize::from(limit))));
        commands.send(PeerCommand::Shutdown).await.unwrap();
        task.await.unwrap().unwrap();
    }
}

/// A Graceful Restart receiver: a real session that decodes the server's
/// bytes, and the real RIB that holds what it receives.
struct Receiver {
    rib: mpsc::Sender<RibUpdate>,
    relay_tx: mpsc::Sender<RibUpdate>,
    relay: mpsc::Receiver<RibUpdate>,
}

impl Receiver {
    const SERVER: PeerId = PeerId::from_ipv4(Ipv4Addr::new(10, 0, 0, 1));

    fn start() -> Self {
        let (rib, rx) = mpsc::channel(64);
        let (_query_tx, query_rx) = mpsc::channel(8);
        tokio::spawn(
            rustbgpd_rib::RibManager::new(rx, query_rx, None, None, BgpMetrics::new()).run(),
        );
        let (relay_tx, relay) = mpsc::channel(64);
        Self {
            rib,
            relay_tx,
            relay,
        }
    }

    /// Connect to the server. After its restart its OPEN has the R and F
    /// bits, so this receiver keeps its stale routes until End-of-RIB.
    async fn connect(&mut self, id: u64, restarted: bool) -> (PeerSession, TcpStream) {
        let mut peer = PeerConfig::new(65002, 65001, Ipv4Addr::new(10, 0, 0, 2));
        peer.families = UNICAST.to_vec();
        peer.add_path_receive = true;
        peer.graceful_restart = true;
        peer.gr_restart_time = 120;
        peer.local_role = Some(rustbgpd_wire::BgpRole::RouteServerClient);
        let (_commands, cmd_rx) = mpsc::channel(8);
        let mut session = PeerSession::new_with_identity_and_lifecycle(
            TransportConfig::new(peer, "10.0.0.1:179".parse().unwrap()),
            BgpMetrics::new(),
            cmd_rx,
            self.relay_tx.clone(),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            false,
            SessionIdentity::primary(id),
        );
        let (local, remote) = connected_stream_pair().await;
        session.test_install_stream(local);
        let mut capabilities: Vec<_> = UNICAST
            .iter()
            .map(|&(afi, safi)| Capability::MultiProtocol { afi, safi })
            .collect();
        capabilities.extend([
            Capability::FourOctetAs { asn: 65001 },
            Capability::AddPath(
                UNICAST
                    .iter()
                    .map(|&(afi, safi)| AddPathFamily {
                        afi,
                        safi,
                        send_receive: AddPathMode::Send,
                    })
                    .collect(),
            ),
            Capability::GracefulRestart {
                restart_state: restarted,
                notification: false,
                restart_time: 120,
                families: UNICAST
                    .iter()
                    .map(|&(afi, safi)| rustbgpd_wire::GracefulRestartFamily {
                        afi,
                        safi,
                        forwarding_preserved: true,
                    })
                    .collect(),
            },
        ]);
        session.drive_fsm(Event::ManualStart).await;
        session
            .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
                version: 4,
                my_as: 65001,
                hold_time: 90,
                bgp_identifier: Ipv4Addr::new(10, 0, 0, 1),
                capabilities,
            }))
            .await;
        session.drive_fsm(Event::KeepaliveReceived).await;
        assert_eq!(session.fsm.state(), SessionState::Established);
        (session, remote)
    }

    /// Forward what the session handed over before querying the same FIFO.
    async fn received(&mut self) -> Vec<rustbgpd_rib::Route> {
        while let Ok(update) = self.relay.try_recv() {
            self.rib.send(update).await.unwrap();
        }
        let (reply, page) = oneshot::channel();
        self.rib
            .send(RibUpdate::QueryRoutesPage {
                accept_releasing: false,
                live: false,
                scope: rustbgpd_rib::RouteQueryScope::Received {
                    peer: Some(Self::SERVER),
                },
                filter: None,
                after: None,
                expected_version: None,
                page_size: 100,
                reply,
            })
            .await
            .unwrap();
        page.await.unwrap().unwrap().routes
    }

    /// Paths held per family, and how many of them are stale.
    async fn held(&mut self) -> ([usize; 2], usize) {
        let routes = self.received().await;
        let v4 = routes
            .iter()
            .filter(|route| matches!(route.prefix, Prefix::V4(_)))
            .count();
        let stale = routes.iter().filter(|route| route.is_stale).count();
        ([v4, routes.len() - v4], stale)
    }
}

async fn capped_replay_peer() -> (Receiver, PeerSession, TcpStream) {
    let mut receiver = Receiver::start();
    let (mut first, _wire) = receiver.connect(1, false).await;
    first.process_update(replay_path(1, 2, 65001)).await;
    assert_eq!(receiver.held().await, ([1, 0], 0));
    first.handle_tcp_disconnect();
    first.drive_fsm(Event::TcpConnectionFails).await;
    let (mut second, wire) = receiver.connect(2, true).await;
    assert_eq!(receiver.held().await, ([1, 0], 1));
    second.config.max_prefix_action = crate::config::MaxPrefixAction::Block;
    (receiver, second, wire)
}

fn replay_path(index: u8, path_id: u32, asn: u32) -> UpdateMessage {
    UpdateMessage::build(
        &[Ipv4NlriEntry {
            prefix: v4_prefix(index),
            path_id,
        }],
        &[],
        &[
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![asn])],
            }),
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 1)),
        ],
        true,
        true,
        Ipv4UnicastMode::Body,
    )
}

#[tokio::test]
async fn gr_replay_path_block_withdraws_beyond_rejected_inventory() {
    for asn in [65001, 65002] {
        let (mut receiver, mut session, _wire) = capped_replay_peer().await;
        session.config.max_prefixes_received_ipv4 = Some(10);
        session.config.peer.paths_limit_receive_max = 1;
        session.install_import_policy(Some(PolicyChain::new(vec![Policy {
            entries: vec![],
            default_action: PolicyAction::Deny,
        }])));
        // Policy rejection and AS loop (treat-as-withdraw) have separate admission sites.
        session.process_update(replay_path(1, 1, asn)).await;
        assert_eq!(receiver.held().await, ([1, 0], 1));
        session.process_update(replay_path(1, 2, asn)).await;
        assert_eq!(session.rejected_paths.len(), 1);
        assert!(
            session
                .rejected_paths
                .contains(&(Prefix::V4(v4_prefix(1)), 1))
        );
        assert!(session.received_eor_families.is_empty());
        assert_eq!(receiver.held().await, ([0, 0], 0), "AS {asn}");
    }
}

/// The blocked path leaves immediately. Only the path the peer hasn't
/// repeated yet waits for End-of-RIB, and the accepted path survives both.
#[tokio::test]
async fn blocking_one_replayed_path_leaves_its_stale_sibling_until_end_of_rib() {
    let mut receiver = Receiver::start();
    let (mut first, _wire) = receiver.connect(1, false).await;
    for id in 1..=3 {
        first.process_update(replay_path(1, id, 65001)).await;
    }
    assert_eq!(receiver.held().await, ([3, 0], 0));
    first.handle_tcp_disconnect();
    first.drive_fsm(Event::TcpConnectionFails).await;

    let (mut second, _wire) = receiver.connect(2, true).await;
    assert_eq!(receiver.held().await, ([3, 0], 3));
    second.config.max_prefix_action = crate::config::MaxPrefixAction::Block;
    second.config.peer.paths_limit_receive_max = 1;
    second.process_update(replay_path(1, 1, 65001)).await;
    assert_eq!(receiver.held().await, ([3, 0], 2));
    second.process_update(replay_path(1, 2, 65001)).await;
    let routes = receiver.received().await;
    assert_eq!(routes.len(), 2);
    for (id, stale) in [(1, false), (3, true)] {
        assert!(
            routes.iter().any(|route| {
                route.prefix == Prefix::V4(v4_prefix(1))
                    && route.path_id == id
                    && route.is_stale == stale
            }),
            "expected path {id} with stale={stale}"
        );
    }
    second
        .process_update(UpdateMessage::build(
            &[],
            &[],
            &[],
            true,
            true,
            Ipv4UnicastMode::Body,
        ))
        .await;
    assert_eq!(receiver.held().await, ([1, 0], 0));
    second
        .process_update(ipv4_withdraw(v4_prefix(1), 1, true))
        .await;
    assert_eq!(receiver.held().await, ([0, 0], 0));
}

#[tokio::test]
async fn gr_replay_prefix_block_retires_the_old_route_when_replay_order_changes() {
    for received in [false, true] {
        let (mut receiver, mut session, _wire) = capped_replay_peer().await;
        if received {
            session.config.max_prefixes_received_ipv4 = Some(1);
        } else {
            session.config.max_prefixes_ipv4 = Some(1);
        }
        session.process_update(replay_path(2, 1, 65001)).await;
        assert_eq!(receiver.held().await, ([2, 0], 1));
        session.process_update(replay_path(1, 2, 65001)).await;
        assert!(session.received_eor_families.is_empty());
        assert_eq!(receiver.held().await, ([1, 0], 0), "received={received}");
    }
}

/// The server restarts, and the receiver holds every path as stale. It
/// replays the new session's bytes frame by frame: each family's End-of-RIB
/// comes after all of its paths were sent again, so it removes none.
#[tokio::test]
async fn wire_a_restart_receiver_holds_every_path_through_end_of_rib() {
    let shape = Shape {
        name: "WIRE-RESTART",
        route_server: true,
        send_max: 0,
        tuples: &[(V4, 1), (V6, 3)],
        ..BASE
    };
    let all = [usize::from(PREFIXES), 3 * usize::from(PREFIXES)];
    let mut receiver = Receiver::start();
    for (id, restarted) in [(1, false), (2, true)] {
        let wire = wire_case(&shape, false).await;
        let (mut session, _remote) = receiver.connect(id, restarted).await;
        if restarted {
            assert_eq!(
                receiver.held().await,
                (all, all[0] + all[1]),
                "FIXTURE [WIRE-RESTART]: the paths are not retained as stale"
            );
        }
        for (frame, update) in wire.updates.into_iter().enumerate() {
            let bytes = rustbgpd_wire::encode_message(&Message::Update(update)).unwrap();
            session.read_buf.buf.extend_from_slice(&bytes);
            session.process_read_buffer().await;
            let held = receiver.held().await;
            println!(
                "RESULT: [WIRE-RESTART] session {id} frame {}: {held:?}",
                frame + 1
            );
            assert!(
                !restarted || held.0 == all,
                "RESULT [WIRE-RESTART]: the receiver dropped paths: {held:?}"
            );
        }
        assert_eq!(receiver.held().await, (all, 0), "RESULT [WIRE-RESTART]");
        session.handle_tcp_disconnect();
        session.drive_fsm(Event::TcpConnectionFails).await;
    }
}
