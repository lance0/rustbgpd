//! Cross-message distribution windows: already-queued unicast-only
//! `RoutesReceived` messages share one outbound pass (RFC 4271 Appendix F.1).
//!
//! Each oracle scenario runs three ways: grouped with the input queued, the
//! per-peer path (`test_force_ungrouped`) with the same queued input, and
//! grouped with a FIFO barrier after every message so no window forms. The
//! grouped and per-peer sides must agree, and the coalesced run must reach
//! the same final advertised state as the one-pass-per-message reference.

use crate::PeerId;
use crate::test_support::peer_v4;
use rustbgpd_wire::{Afi, Safi};

use super::exportability::MockExactExportEncoder;
use super::update_groups_oracle::{
    NormMsg, Oracle, SESSION, Streams, deny_prefix_chain, fold, ibgp_route, pcb_peer_up, pfx,
    ranked, rs_route,
};
use super::*;
use crate::manager::distribution::DistributionWindowLimits;
use crate::update::ExactExportKey;

const A: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
const B: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
const C: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);
const CLUSTER: Option<Ipv4Addr> = Some(Ipv4Addr::new(192, 0, 2, 1));

/// A distinct /24 per `(a, b)`: `10.(210 + b).a.0/24`. ([`pfx`] masks its
/// second argument away, so `pfx(a, 1)` and `pfx(a, 2)` are one prefix.)
fn window_pfx(a: u8, b: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(10, 210 + b, a, 0), 24)
}

/// Window limits with every bound out of reach.
fn unbounded() -> DistributionWindowLimits {
    DistributionWindowLimits {
        messages: usize::MAX,
        routes: usize::MAX,
        affected_prefixes: usize::MAX,
        elapsed: Duration::MAX,
    }
}

/// Take the wall-clock bound out of play so a test's window shape never
/// depends on how long the host takes to run it. Only the elapsed-bound
/// case of [`each_window_bound_splits_queued_input`] exercises that bound,
/// with a zero limit that always fires.
pub(super) fn untimed_window(manager: &mut RibManager) {
    manager.distribution_window_limits.elapsed = Duration::MAX;
}

fn routes(from: Ipv4Addr, announced: Vec<Route>, withdrawn: Vec<Ipv4Prefix>) -> RibUpdate {
    RibUpdate::RoutesReceived {
        session_id: SESSION,
        peer: peer_v4(from),
        announced,
        withdrawn: withdrawn
            .into_iter()
            .map(|prefix| (Prefix::V4(prefix), 0))
            .collect(),
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

/// Grouped-queued, per-peer-queued and grouped-sequential streams.
async fn run_three<S>(cluster_id: Option<Ipv4Addr>, scenario: S) -> (Streams, Streams, Streams)
where
    S: AsyncFn(&mut Oracle),
{
    let mut queued = Oracle::spawn_configured(false, cluster_id, untimed_window);
    scenario(&mut queued).await;
    let queued = queued.finish().await;
    let mut ungrouped = Oracle::spawn_configured(true, cluster_id, untimed_window);
    scenario(&mut ungrouped).await;
    let ungrouped = ungrouped.finish().await;
    let mut sequential = Oracle::spawn_configured(false, cluster_id, untimed_window).sequential();
    scenario(&mut sequential).await;
    let sequential = sequential.finish().await;
    (queued, ungrouped, sequential)
}

/// A member's route-bearing messages (setup `EoR` markers excluded).
fn route_messages(streams: &Streams, member: Ipv4Addr) -> Vec<&NormMsg> {
    streams[&peer_v4(member)]
        .iter()
        .filter(|msg| !msg.announce.is_empty() || msg.unicast_withdrawals().next().is_some())
        .collect()
}

fn route_message_count(streams: &Streams) -> usize {
    streams
        .keys()
        .map(|peer| match peer.addr() {
            IpAddr::V4(peer) => route_messages(streams, peer).len(),
            IpAddr::V6(_) => unreachable!("oracle members are IPv4"),
        })
        .sum()
}

fn announced(msg: &NormMsg) -> BTreeSet<Prefix> {
    msg.announce.iter().map(|entry| entry.0).collect()
}

fn assert_coalesced_equivalence(queued: &Streams, ungrouped: &Streams, sequential: &Streams) {
    assert_eq!(
        fold(queued),
        fold(ungrouped),
        "grouped and per-peer paths must agree on coalesced input"
    );
    assert_eq!(
        fold(queued),
        fold(sequential),
        "a coalesced window must reach the one-pass-per-message final state"
    );
    assert!(
        route_message_count(queued) < route_message_count(sequential),
        "queued input must share distribution passes"
    );
}

/// Announce, withdraw and re-announce of one prefix across queued messages
/// collapses to its final state: each member sees ONE route message with
/// the final attributes and no transient withdrawal.
#[tokio::test]
async fn queued_announce_withdraw_announce_distributes_final_state_once() {
    let scenario = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(B, false, true, None, 64).await;
        o.peer_up(C, false, true, None, 64).await;
        o.queue(vec![
            routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![]),
            routes(A, vec![], vec![pfx(1, 0)]),
            routes(A, vec![ibgp_route(pfx(1, 0), A, 150, vec![])], vec![]),
            routes(A, vec![ibgp_route(pfx(2, 0), A, 100, vec![])], vec![]),
        ])
        .await;
    };
    let (queued, ungrouped, sequential) = run_three(CLUSTER, scenario).await;
    assert_eq!(queued, ungrouped, "grouped and per-peer streams must match");
    assert_coalesced_equivalence(&queued, &ungrouped, &sequential);
    for member in [B, C] {
        let messages = route_messages(&queued, member);
        assert_eq!(messages.len(), 1, "one window, one message to {member}");
        assert!(
            messages[0].unicast_withdrawals().next().is_none(),
            "no transient withdrawal"
        );
        assert_eq!(
            announced(messages[0]),
            BTreeSet::from([Prefix::V4(pfx(1, 0)), Prefix::V4(pfx(2, 0))])
        );
        let p1 = messages[0]
            .announce
            .iter()
            .find(|entry| entry.0 == Prefix::V4(pfx(1, 0)))
            .unwrap();
        assert!(p1.4.contains(&PathAttribute::LocalPref(150)));
        assert_eq!(route_messages(&sequential, member).len(), 4);
    }
}

/// Several sources displace each other's best inside one window on a
/// per-client-best group: a promotion (source flip) and a flip back.
#[tokio::test]
async fn queued_source_flips_on_per_client_best_group_match_oracle() {
    let scenario = async |o: &mut Oracle| {
        pcb_peer_up(o, A, None, 64).await;
        pcb_peer_up(o, B, None, 64).await;
        pcb_peer_up(o, C, None, 64).await;
        o.queue(vec![
            routes(A, vec![ranked(pfx(1, 0), A, 1)], vec![]),
            routes(B, vec![ranked(pfx(1, 0), B, 2)], vec![]),
            routes(C, vec![ranked(pfx(2, 0), C, 2)], vec![]),
            // Promotion: A's best withdraws, B's runner-up takes over.
            routes(A, vec![], vec![pfx(1, 0)]),
            // B displaces C on p2.
            routes(B, vec![ranked(pfx(2, 0), B, 1)], vec![]),
            // Flip back to A on p1.
            routes(A, vec![ranked(pfx(1, 0), A, 1)], vec![]),
        ])
        .await;
    };
    let (queued, ungrouped, sequential) = run_three(None, scenario).await;
    assert_coalesced_equivalence(&queued, &ungrouped, &sequential);
}

/// A window mixing untagged routes with an RFC 7947 control-tagged route
/// and a tag-only transition is one tagged pass for the rs-control members:
/// the steered-away targets never receive the tagged route.
#[tokio::test]
async fn queued_tagged_rs_control_window_matches_oracle() {
    // Oracle eBGP members all have ASN 65010; `0:65010` means "do not
    // announce to 65010".
    const RS_AS: u32 = 65000;
    let steer = 65_010;
    let scenario = async |o: &mut Oracle| {
        o.set_rs_control(A, RS_AS).await;
        o.peer_up(A, true, false, None, 64).await;
        o.set_rs_control(B, RS_AS).await;
        o.peer_up(B, true, false, None, 64).await;
        o.peer_up(C, true, false, None, 64).await;
        o.queue(vec![
            routes(C, vec![rs_route(pfx(1, 0), C, vec![65010], vec![])], vec![]),
            routes(
                C,
                vec![rs_route(pfx(2, 0), C, vec![65010], vec![steer])],
                vec![],
            ),
            routes(C, vec![rs_route(pfx(3, 0), C, vec![65010], vec![])], vec![]),
            // Tag-only transitions: p2 loses its tag, p1 gains one.
            routes(C, vec![rs_route(pfx(2, 0), C, vec![65010], vec![])], vec![]),
            routes(
                C,
                vec![rs_route(pfx(1, 0), C, vec![65010], vec![steer])],
                vec![],
            ),
        ])
        .await;
    };
    let (queued, ungrouped, sequential) = run_three(None, scenario).await;
    assert_eq!(queued, ungrouped, "grouped and per-peer streams must match");
    assert_coalesced_equivalence(&queued, &ungrouped, &sequential);
    let folded = fold(&queued);
    for member in [A, B] {
        let table = &folded[&peer_v4(member)];
        assert!(!table.contains_key(&(Prefix::V4(pfx(1, 0)), 0)));
        assert!(table.contains_key(&(Prefix::V4(pfx(2, 0)), 0)));
        assert!(table.contains_key(&(Prefix::V4(pfx(3, 0)), 0)));
    }
}

/// Any other update queued behind the window's route messages settles the
/// window first: a bystander sees the window's routes in their own message
/// before the barrier's effect, and later routes in a later message.
#[tokio::test]
async fn barrier_update_settles_window_before_it_applies() {
    type Barrier = fn() -> RibUpdate;
    let barriers: [(&str, Barrier); 5] = [
        ("end_of_rib", || RibUpdate::EndOfRib {
            peer: peer_v4(A),
            session_id: SESSION,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        }),
        ("route_refresh", || RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer: peer_v4(B),
            session_id: SESSION,
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        }),
        ("peer_down", || RibUpdate::PeerDown {
            peer: peer_v4(A),
            session_id: SESSION,
        }),
        ("export_policy", || RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer: peer_v4(B),
            export_policy: Some(deny_prefix_chain(pfx(2, 0))),
            reply: oneshot::channel().0,
        }),
        ("primary_query", || RibUpdate::QueryBestRoutes {
            deadline: full_snapshot_query_deadline(),
            reply: oneshot::channel().0,
        }),
    ];
    for (label, barrier) in barriers {
        let mut o = Oracle::spawn_configured(false, CLUSTER, untimed_window);
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(B, false, true, None, 64).await;
        o.peer_up(C, false, true, None, 64).await;
        o.drain_peer_available(C).await;
        // A small UPDATE may pass another session's end or unicast
        // End-of-RIB unless that session holds one of its prefixes, so behind
        // those B announces a better route for a prefix A holds. Behind every
        // other barrier any prefix keeps FIFO.
        let behind = if matches!(label, "end_of_rib" | "peer_down") {
            pfx(1, 0)
        } else {
            pfx(3, 0)
        };
        o.queue(vec![
            routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![]),
            routes(A, vec![ibgp_route(pfx(2, 0), A, 100, vec![])], vec![]),
            barrier(),
            routes(B, vec![ibgp_route(behind, B, 200, vec![])], vec![]),
        ])
        .await;
        let messages = o.drain_peer_available(C).await;
        let routed = messages
            .iter()
            .filter(|msg| !msg.announce.is_empty() || msg.unicast_withdrawals().next().is_some())
            .collect::<Vec<_>>();
        assert_eq!(
            announced(routed[0]),
            BTreeSet::from([Prefix::V4(pfx(1, 0)), Prefix::V4(pfx(2, 0))]),
            "{label}: the window settles before the barrier"
        );
        let last = routed.last().unwrap();
        assert_eq!(
            announced(last),
            BTreeSet::from([Prefix::V4(behind)]),
            "{label}: input behind the barrier opens a new window"
        );
        if label == "peer_down" {
            assert_eq!(routed.len(), 3, "{label}: announce, withdraw, announce");
            assert_eq!(
                routed[1]
                    .unicast_withdrawals()
                    .map(|w| w.0)
                    .collect::<BTreeSet<_>>(),
                BTreeSet::from([Prefix::V4(pfx(1, 0)), Prefix::V4(pfx(2, 0))])
            );
        } else {
            assert_eq!(routed.len(), 2, "{label}: exactly two windows");
        }
        let _ = o.finish().await;
    }
}

/// A route message that is not unicast-only settles the open window before it
/// applies. EVPN and `FlowSpec` ride in the same `RoutesReceived` envelope as
/// unicast, so `admits_unicast` is what keeps them out of the window; the
/// typed families are barriers by their envelope variant.
#[expect(
    clippy::too_many_lines,
    reason = "one barrier fixture per route family keeps the comparison together"
)]
#[tokio::test]
async fn non_unicast_route_input_settles_the_window_before_it_applies() {
    type Barrier = fn() -> RibUpdate;
    let barriers: [(&str, Barrier); 11] = [
        ("evpn_announce", || {
            let mut update = routes(A, vec![], vec![]);
            let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut update else {
                unreachable!()
            };
            evpn_announced.push(make_evpn_imet(A, 1));
            update
        }),
        ("evpn_withdraw", || {
            let mut update = routes(A, vec![], vec![]);
            let RibUpdate::RoutesReceived { evpn_withdrawn, .. } = &mut update else {
                unreachable!()
            };
            evpn_withdrawn.push(make_evpn_imet(A, 2).key());
            update
        }),
        ("flowspec_announce", || {
            let mut update = routes(A, vec![], vec![]);
            let RibUpdate::RoutesReceived {
                flowspec_announced, ..
            } = &mut update
            else {
                unreachable!()
            };
            flowspec_announced.push(make_flowspec_route(A));
            update
        }),
        ("flowspec_withdraw", || {
            let mut update = routes(A, vec![], vec![]);
            let RibUpdate::RoutesReceived {
                flowspec_withdrawn, ..
            } = &mut update
            else {
                unreachable!()
            };
            flowspec_withdrawn.push(make_flowspec_route(A).selection_key());
            update
        }),
        ("mixed_evpn_flowspec", || {
            let mut update = routes(A, vec![], vec![]);
            let RibUpdate::RoutesReceived {
                evpn_announced,
                flowspec_announced,
                ..
            } = &mut update
            else {
                unreachable!()
            };
            evpn_announced.push(make_evpn_imet(A, 1));
            flowspec_announced.push(make_flowspec_route(A));
            update
        }),
        ("wire_evpn_flowspec", || {
            let mut update = routes(A, vec![], vec![]);
            let RibUpdate::RoutesReceived {
                evpn_announced,
                flowspec_announced,
                ..
            } = &mut update
            else {
                unreachable!()
            };
            evpn_announced.push(make_evpn_imet(A, 1));
            flowspec_announced.push(make_flowspec_route(A));
            RibUpdate::WireRoutesReceived(crate::update::WireRoutesReceived::new(update, 0))
        }),
        ("labeled", || RibUpdate::LabeledRoutesReceived {
            peer: peer_v4(A),
            session_id: SESSION,
            announced: vec![make_labeled_rib_route(A, 7, 100, 100)],
            withdrawn: vec![],
        }),
        ("vpn", || RibUpdate::VpnRoutesReceived {
            peer: peer_v4(A),
            session_id: SESSION,
            announced: vec![make_vpn_rib_route(A, 7, 100, 100)],
            withdrawn: vec![],
        }),
        ("bgpls", || RibUpdate::BgpLsRoutesReceived {
            peer: peer_v4(A),
            session_id: SESSION,
            announced: vec![make_bgpls_route(A, 1, 100)],
            withdrawn: vec![],
        }),
        ("rtc", || RibUpdate::RtcRoutesReceived {
            peer: peer_v4(A),
            session_id: SESSION,
            announced: vec![make_rtc_rib_route(A, 1, 100)],
            withdrawn: vec![],
        }),
        ("mixed_plain_flowspec", || {
            let mut update = routes(A, vec![ibgp_route(pfx(9, 0), A, 100, vec![])], vec![]);
            let RibUpdate::RoutesReceived {
                flowspec_announced, ..
            } = &mut update
            else {
                unreachable!()
            };
            flowspec_announced.push(make_flowspec_route(A));
            update
        }),
    ];
    for (label, barrier) in barriers {
        let mut o = Oracle::spawn_configured(false, CLUSTER, untimed_window);
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(B, false, true, None, 64).await;
        o.peer_up(C, false, true, None, 64).await;
        o.drain_peer_available(C).await;
        o.queue(vec![
            routes(A, vec![ibgp_route(pfx(1, 0), A, 100, vec![])], vec![]),
            routes(A, vec![ibgp_route(pfx(2, 0), A, 100, vec![])], vec![]),
            barrier(),
            routes(B, vec![ibgp_route(pfx(3, 0), B, 100, vec![])], vec![]),
        ])
        .await;
        let messages = o.drain_peer_available(C).await;
        let routed = messages
            .iter()
            .filter(|msg| !msg.announce.is_empty() || msg.unicast_withdrawals().next().is_some())
            .collect::<Vec<_>>();
        assert_eq!(
            announced(routed[0]),
            BTreeSet::from([Prefix::V4(pfx(1, 0)), Prefix::V4(pfx(2, 0))]),
            "{label}: the window settles before non-unicast route input: {messages:?}"
        );
        assert!(
            routed
                .iter()
                .skip(1)
                .any(|message| announced(message).contains(&Prefix::V4(pfx(3, 0)))),
            "{label}: input behind the barrier opens a new window: {messages:?}"
        );
        if label != "mixed_plain_flowspec" {
            assert_eq!(
                routed.len(),
                2,
                "{label}: exactly two windows: {messages:?}"
            );
            assert_eq!(
                announced(routed[1]),
                BTreeSet::from([Prefix::V4(pfx(3, 0))]),
                "{label}: input behind the barrier opens a new window"
            );
        }
        let _ = o.finish().await;
    }
}

/// Synchronous actor turns: finish the queued route batch chunk by chunk and
/// admit the next primary update only when none remains.
pub(super) fn drain_primary(manager: &mut RibManager) {
    loop {
        if manager.process_next_route_chunk() {
            continue;
        }
        let Some(update) = manager.try_recv_primary() else {
            return;
        };
        manager.handle_update(update);
    }
}

fn source() -> Ipv4Addr {
    Ipv4Addr::new(198, 51, 100, 7)
}

fn source_routes(announced: Vec<Route>, withdrawn: Vec<Ipv4Prefix>) -> RibUpdate {
    let RibUpdate::RoutesReceived {
        peer,
        announced,
        withdrawn,
        flowspec_announced,
        flowspec_withdrawn,
        evpn_announced,
        evpn_withdrawn,
        ..
    } = routes(source(), announced, withdrawn)
    else {
        unreachable!()
    };
    RibUpdate::RoutesReceived {
        peer,
        session_id: 0,
        announced,
        withdrawn,
        flowspec_announced,
        flowspec_withdrawn,
        evpn_announced,
        evpn_withdrawn,
        validated_with: None,
    }
}

fn member_up(peer: PeerId, session_id: u64) -> (RibUpdate, mpsc::Receiver<OutboundRouteUpdate>) {
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    let update = RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id,
        peer_asn: 65_010,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: None,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    };
    (update, outbound_rx)
}

fn route_envelopes(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Vec<OutboundRouteUpdate> {
    let mut envelopes = Vec::new();
    while let Ok(update) = rx.try_recv() {
        if !update.announce.is_empty() || update.unicast_withdrawals().next().is_some() {
            envelopes.push(update);
        }
    }
    envelopes
}

/// Two grouped members, `target` rejecting `p` through its exact encoder.
struct RejectionFixture {
    tx: mpsc::Sender<RibUpdate>,
    manager: RibManager,
    target: PeerId,
    /// `[target, other]` outbound receivers.
    receivers: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    p: Ipv4Prefix,
    q: Ipv4Prefix,
    key_p: ExactExportKey,
}

fn rejection_fixture() -> RejectionFixture {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_test_peer(&mut manager, peer_v4(source()), 0);
    untimed_window(&mut manager);
    let target = peer_v4(Ipv4Addr::new(10, 0, 7, 1));
    let other = peer_v4(Ipv4Addr::new(10, 0, 7, 2));
    let p = pfx(7, 0);
    let key_p = ExactExportKey::Unicast(Prefix::V4(p), 0);
    let rejecting = MockExactExportEncoder::accepting(1);
    rejecting.set_profile(1, [key_p.clone()]);
    let mut receivers = Vec::new();
    for (peer, encoder) in [
        (target, rejecting),
        (other, MockExactExportEncoder::accepting(1)),
    ] {
        manager.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id: 1,
            encoder,
        });
        let (up, mut out) = member_up(peer, 1);
        manager.handle_update(up);
        let _ = route_envelopes(&mut out);
        receivers.push(out);
    }
    RejectionFixture {
        tx,
        manager,
        target,
        receivers,
        p,
        q: pfx(8, 0),
        key_p,
    }
}

/// Exact-export rejections retire only after the window's single pass: the
/// rejected target never receives a withdrawal for a route it never held,
/// and a rejection whose route is live again at the end of the window stays.
#[tokio::test]
async fn exact_export_rejection_retires_after_window_distribution() {
    let RejectionFixture {
        tx,
        mut manager,
        target,
        mut receivers,
        p,
        q,
        key_p,
    } = rejection_fixture();
    let route = |prefix| make_route(prefix, source());

    tx.try_send(source_routes(vec![route(p)], vec![])).unwrap();
    drain_primary(&mut manager);
    assert!(route_envelopes(&mut receivers[0]).is_empty());
    assert_eq!(route_envelopes(&mut receivers[1]).len(), 1);
    assert_eq!(
        manager.peer_unexportable[&target],
        HashSet::from([key_p.clone()])
    );

    // Withdraw the rejected route and announce another in one window.
    tx.try_send(source_routes(vec![], vec![p])).unwrap();
    tx.try_send(source_routes(vec![route(q)], vec![])).unwrap();
    drain_primary(&mut manager);
    let to_target = route_envelopes(&mut receivers[0]);
    assert_eq!(to_target.len(), 1, "one window, one envelope");
    assert!(
        to_target[0].unicast_withdrawals().next().is_none(),
        "no withdrawal for a route the target never received"
    );
    assert_eq!(to_target[0].announce[0].prefix, Prefix::V4(q));
    let to_other = route_envelopes(&mut receivers[1]);
    assert_eq!(to_other.len(), 1);
    assert_eq!(
        to_other[0]
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>(),
        vec![(Prefix::V4(p), 0)]
    );
    assert!(!manager.peer_unexportable.contains_key(&target));

    // Announce, withdraw and re-announce the rejected route in one window:
    // it is live when the window settles, so the rejection survives.
    tx.try_send(source_routes(vec![route(p)], vec![])).unwrap();
    tx.try_send(source_routes(vec![], vec![p])).unwrap();
    tx.try_send(source_routes(vec![route(p)], vec![])).unwrap();
    drain_primary(&mut manager);
    assert!(route_envelopes(&mut receivers[0]).is_empty());
    assert_eq!(route_envelopes(&mut receivers[1]).len(), 1);
    assert_eq!(manager.peer_unexportable[&target], HashSet::from([key_p]));
}

/// Deliver `messages` through the synchronous actor turns with `limits` and
/// return the route envelopes one member received (one per window).
fn windows_for(
    limits: DistributionWindowLimits,
    messages: Vec<RibUpdate>,
) -> Vec<OutboundRouteUpdate> {
    let (tx, rx) = mpsc::channel(64);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_test_peer(&mut manager, peer_v4(source()), 0);
    manager.distribution_window_limits = limits;
    let (up, mut out) = member_up(peer_v4(Ipv4Addr::new(10, 0, 8, 1)), 1);
    manager.handle_update(up);
    let _ = route_envelopes(&mut out);
    for message in messages {
        tx.try_send(message).unwrap();
    }
    drain_primary(&mut manager);
    route_envelopes(&mut out)
}

/// Distinct prefixes announced per window.
fn prefixes_per_window(limits: DistributionWindowLimits, messages: Vec<RibUpdate>) -> Vec<usize> {
    windows_for(limits, messages)
        .iter()
        .map(|update| update.announce.len())
        .collect()
}

/// The MED of the last churn message each window absorbed (message `i`
/// carries MED `i`), which pins exactly where every window closed.
fn churn_window_ends(limits: DistributionWindowLimits, count: u32) -> Vec<u32> {
    windows_for(limits, churn_messages(count))
        .iter()
        .map(|update| {
            assert_eq!(update.announce.len(), 1);
            update.announce[0]
                .attributes
                .iter()
                .find_map(|attribute| match attribute {
                    PathAttribute::Med(med) => Some(*med),
                    _ => None,
                })
                .expect("churn routes carry a MED")
        })
        .collect()
}

fn distinct_messages(count: u8, prefixes_each: u8) -> Vec<RibUpdate> {
    (0..count)
        .map(|message| {
            source_routes(
                (0..prefixes_each)
                    .map(|index| make_route(window_pfx(message, index), source()))
                    .collect(),
                vec![],
            )
        })
        .collect()
}

fn churn_messages(count: u32) -> Vec<RibUpdate> {
    (0..count)
        .map(|med| {
            let mut route = make_route(pfx(30, 0), source());
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Med(med));
            });
            source_routes(vec![route], vec![])
        })
        .collect()
}

/// Every bound closes the window on its own. Each case enables only the
/// bound under test (all others unreachable, including the wall-clock one),
/// so the window shape proves which bound fired.
#[tokio::test]
async fn each_window_bound_splits_queued_input() {
    let defaults = DistributionWindowLimits::default();
    assert_eq!(
        (
            defaults.messages,
            defaults.routes,
            defaults.affected_prefixes,
            defaults.elapsed
        ),
        (256, 4_096, 1_024, Duration::from_millis(5)),
        "the documented default bounds"
    );
    assert_eq!(
        prefixes_per_window(unbounded(), distinct_messages(10, 1)),
        [10],
        "no bound reached: one window"
    );
    assert_eq!(
        prefixes_per_window(
            DistributionWindowLimits {
                messages: 4,
                ..unbounded()
            },
            distinct_messages(10, 1)
        ),
        [4, 4, 2],
        "message bound: four messages per window"
    );
    assert_eq!(
        prefixes_per_window(
            DistributionWindowLimits {
                routes: 3,
                ..unbounded()
            },
            distinct_messages(10, 2)
        ),
        [4, 4, 4, 4, 4],
        "input-route bound: closes at the first message reaching three routes"
    );
    assert_eq!(
        prefixes_per_window(
            DistributionWindowLimits {
                affected_prefixes: 3,
                ..unbounded()
            },
            distinct_messages(10, 1)
        ),
        [3, 3, 3, 1],
        "affected-prefix bound: three changed prefixes per window"
    );
    // A zero limit has always elapsed once the window's first chunk ran, so
    // this case is deterministic without a clock.
    assert_eq!(
        prefixes_per_window(
            DistributionWindowLimits {
                elapsed: Duration::ZERO,
                ..unbounded()
            },
            distinct_messages(10, 1)
        ),
        [1; 10],
        "elapsed bound: every message its own window"
    );
}

/// Repeated churn of one prefix never grows the affected set, so the
/// input-route and message bounds are what cap it.
#[tokio::test]
async fn same_prefix_churn_is_capped_by_the_input_bounds() {
    assert_eq!(
        churn_window_ends(
            DistributionWindowLimits {
                affected_prefixes: 1,
                ..unbounded()
            },
            10
        ),
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        "an affected-prefix bound of one closes every churn window"
    );
    assert_eq!(
        churn_window_ends(
            DistributionWindowLimits {
                affected_prefixes: 2,
                ..unbounded()
            },
            10
        ),
        [9],
        "churn of one prefix never reaches an affected-prefix bound above one"
    );
    assert_eq!(
        churn_window_ends(
            DistributionWindowLimits {
                routes: 4,
                ..unbounded()
            },
            10
        ),
        [3, 7, 9],
        "the input-route bound caps same-prefix churn"
    );
    assert_eq!(
        churn_window_ends(
            DistributionWindowLimits {
                messages: 4,
                ..unbounded()
            },
            10
        ),
        [3, 7, 9],
        "the message bound caps same-prefix churn"
    );
}

/// No waiting: an isolated message distributes in the actor turn that
/// ingests it, and a window admits one queued message per actor turn so
/// readiness and query seams still run between messages.
#[tokio::test]
async fn window_never_waits_and_admits_one_message_per_turn() {
    let (tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_test_peer(&mut manager, peer_v4(source()), 0);
    untimed_window(&mut manager);
    let (up, mut out) = member_up(peer_v4(Ipv4Addr::new(10, 0, 9, 1)), 1);
    manager.handle_update(up);
    let _ = route_envelopes(&mut out);

    manager.handle_update(source_routes(
        vec![make_route(pfx(40, 0), source())],
        vec![],
    ));
    assert!(manager.process_next_route_chunk());
    assert_eq!(
        route_envelopes(&mut out).len(),
        1,
        "an isolated message distributes in its own turn"
    );
    assert!(!manager.process_next_route_chunk());

    for message in distinct_messages(3, 1) {
        tx.try_send(message).unwrap();
    }
    let first = manager.try_recv_primary().unwrap();
    manager.handle_update(first);
    assert!(manager.process_next_route_chunk());
    assert!(route_envelopes(&mut out).is_empty(), "window still open");
    assert_eq!(manager.primary_backlog(), 1, "one queued message admitted");
    assert!(manager.process_next_route_chunk());
    assert_eq!(manager.primary_backlog(), 0);
    assert!(route_envelopes(&mut out).is_empty());
    assert!(manager.process_next_route_chunk());
    assert_eq!(route_envelopes(&mut out).len(), 1, "settled once drained");
    assert!(!manager.process_next_route_chunk());
}

/// Dirty-peer resync can run between the chunks of an open window (its due
/// timer is checked before route chunks): it settles the window first,
/// distributing the accumulated changes and retiring the window's
/// exact-export withdrawals before it reads advertised state.
#[tokio::test]
async fn dirty_resync_settles_an_open_window_first() {
    let RejectionFixture {
        tx,
        mut manager,
        target,
        mut receivers,
        p,
        q,
        key_p,
    } = rejection_fixture();
    let route = |prefix| make_route(prefix, source());
    tx.try_send(source_routes(vec![route(p)], vec![])).unwrap();
    drain_primary(&mut manager);
    let _ = route_envelopes(&mut receivers[1]);
    assert_eq!(manager.peer_unexportable[&target], HashSet::from([key_p]));

    // Window: withdraw p, then q already queued. One turn ingests the
    // withdrawal and admits q; the window is open.
    tx.try_send(source_routes(vec![], vec![p])).unwrap();
    tx.try_send(source_routes(vec![route(q)], vec![])).unwrap();
    let first = manager.try_recv_primary().unwrap();
    manager.handle_update(first);
    assert!(manager.process_next_route_chunk());
    assert!(
        !manager.pending_distribute_affected.is_empty(),
        "window open"
    );
    assert!(route_envelopes(&mut receivers[1]).is_empty());

    let _ = manager.resync_dirty_peers_bounded();
    assert!(manager.pending_distribute_affected.is_empty());
    assert!(manager.pending_exact_export_withdrawals.is_empty());
    assert!(
        !manager.peer_unexportable.contains_key(&target),
        "the window's withdrawal retires the rejection"
    );
    assert!(route_envelopes(&mut receivers[0]).is_empty());
    let settled = route_envelopes(&mut receivers[1]);
    assert_eq!(settled.len(), 1);
    assert_eq!(
        settled[0]
            .unicast_withdrawals()
            .copied()
            .collect::<Vec<_>>(),
        vec![(Prefix::V4(p), 0)]
    );

    // The admitted message continues as a new window.
    drain_primary(&mut manager);
    for receiver in &mut receivers {
        let later = route_envelopes(receiver);
        assert_eq!(later.len(), 1);
        assert_eq!(later[0].announce[0].prefix, Prefix::V4(q));
    }
}

/// A window admits at most one queued message per actor turn, including a
/// stale-session message it drops: a backlog of stale messages cannot drain
/// in one turn and skip the readiness and query seams between messages.
#[tokio::test]
async fn window_dequeues_at_most_one_message_per_turn_including_stale() {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    register_test_peer(&mut manager, peer_v4(source()), 0);
    untimed_window(&mut manager);
    let member = peer_v4(Ipv4Addr::new(10, 0, 9, 1));
    let (up, mut out) = member_up(member, 1);
    manager.handle_update(up);
    let _ = route_envelopes(&mut out);
    let IpAddr::V4(member_v4) = member.addr() else {
        unreachable!()
    };
    let stale = |prefix| {
        let RibUpdate::RoutesReceived {
            peer,
            announced,
            withdrawn,
            flowspec_announced,
            flowspec_withdrawn,
            evpn_announced,
            evpn_withdrawn,
            ..
        } = routes(member_v4, vec![make_route(prefix, member_v4)], vec![])
        else {
            unreachable!()
        };
        RibUpdate::RoutesReceived {
            peer,
            session_id: 9,
            announced,
            withdrawn,
            flowspec_announced,
            flowspec_withdrawn,
            evpn_announced,
            evpn_withdrawn,
            validated_with: None,
        }
    };
    let (query_reply, mut query_response) = oneshot::channel();
    let queued = vec![
        stale(window_pfx(50, 1)),
        stale(window_pfx(50, 2)),
        RibUpdate::QueryBestRoutes {
            deadline: full_snapshot_query_deadline(),
            reply: query_reply,
        },
        stale(window_pfx(50, 3)),
        stale(window_pfx(50, 4)),
        source_routes(vec![make_route(window_pfx(50, 5), source())], vec![]),
    ];
    let total = queued.len();
    manager.handle_update(source_routes(
        vec![make_route(window_pfx(50, 0), source())],
        vec![],
    ));
    for update in queued {
        tx.try_send(update).unwrap();
    }

    // Actor turns: one route chunk (which may admit one queued message), or
    // one ordinary receive.
    let mut turns = 0;
    let mut query_answered_at = None;
    loop {
        let before = manager.primary_backlog();
        if !manager.process_next_route_chunk() {
            let Some(update) = manager.try_recv_primary() else {
                break;
            };
            manager.handle_update(update);
        }
        turns += 1;
        assert!(
            before - manager.primary_backlog() <= 1,
            "turn {turns} dequeued more than one message"
        );
        if query_answered_at.is_none() && query_response.try_recv().is_ok() {
            query_answered_at = Some(turns);
        }
    }
    assert!(turns > total, "every queued message took its own turn");
    assert!(query_answered_at.is_some());
    let delivered = route_envelopes(&mut out)
        .iter()
        .flat_map(|update| update.announce.iter().map(|route| route.prefix))
        .collect::<BTreeSet<_>>();
    assert_eq!(
        delivered,
        BTreeSet::from([Prefix::V4(window_pfx(50, 0)), Prefix::V4(window_pfx(50, 5))]),
        "stale messages are dropped, fresh ones distributed"
    );
}

/// Each member's route messages, per prefix: for every message that names
/// the prefix, its withdrawn path IDs, then its announced path IDs with
/// their attributes.
fn per_prefix(streams: &Streams, member: Ipv4Addr) -> BTreeMap<Prefix, Vec<String>> {
    let mut out: BTreeMap<Prefix, Vec<String>> = BTreeMap::new();
    for msg in route_messages(streams, member) {
        let mut entries: BTreeMap<Prefix, Vec<String>> = BTreeMap::new();
        for (prefix, path_id) in msg.unicast_withdrawals() {
            entries
                .entry(*prefix)
                .or_default()
                .push(format!("withdraw#{path_id}"));
        }
        for entry in &msg.announce {
            entries
                .entry(entry.0)
                .or_default()
                .push(format!("announce#{} {:?}", entry.1, entry.4));
        }
        for (prefix, entries) in entries {
            out.entry(prefix).or_default().push(entries.join(", "));
        }
    }
    out
}

/// One UPDATE from A, chunked as transport admits an oversized batch
/// (`into_row_chunks(1)`) or whole, run with a distribution pass after every
/// message. `setup` runs first; each member's per-prefix stream is returned.
async fn whole_or_chunked(
    chunked: bool,
    members: &[Ipv4Addr],
    setup: impl AsyncFn(&mut Oracle),
    update: RibUpdate,
) -> Vec<BTreeMap<Prefix, Vec<String>>> {
    let mut o = Oracle::spawn_configured(false, CLUSTER, untimed_window).sequential();
    setup(&mut o).await;
    let messages = if chunked {
        update.into_row_chunks(1)
    } else {
        vec![update]
    };
    assert!(!chunked || messages.len() > 1, "the batch is split");
    o.queue(messages).await;
    let streams = o.finish().await;
    members
        .iter()
        .map(|member| per_prefix(&streams, *member))
        .collect()
}

/// One UPDATE that withdraws (P, path 1) and announces (P, path 2), split
/// from another prefix's row with a distribution pass between the chunks,
/// sends a single-best member one implicit replace for P, as the whole
/// UPDATE does. Split across chunks, P would be announced, withdrawn and
/// announced again.
#[tokio::test]
async fn a_path_id_replacement_in_a_split_batch_matches_the_whole_update() {
    let setup = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up(B, false, true, None, 64).await;
        let mut first = ibgp_route(pfx(1, 0), A, 100, vec![]);
        first.path_id = 1;
        o.queue(vec![routes(A, vec![first], vec![])]).await;
    };
    let update = || {
        let mut second = ibgp_route(pfx(1, 0), A, 150, vec![]);
        second.path_id = 2;
        let mut update = routes(
            A,
            vec![second, ibgp_route(pfx(2, 0), A, 100, vec![])],
            vec![],
        );
        if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update {
            withdrawn.push((Prefix::V4(pfx(1, 0)), 1));
        }
        update
    };
    let whole = whole_or_chunked(false, &[B], setup, update()).await;
    let chunked = whole_or_chunked(true, &[B], setup, update()).await;
    assert_eq!(chunked, whole, "a chunk boundary adds no withdrawal");
    assert_eq!(whole[0][&Prefix::V4(pfx(1, 0))].len(), 2, "{whole:?}");
}

/// An Add-Path source announcing two paths of P in one UPDATE, beside other
/// prefixes: chunked, an Add-Path member and a single-best member are sent
/// exactly what the whole UPDATE sends them for every prefix. With P's
/// paths in two chunks, the single-best member would get P's worse path
/// first, then its replacement.
#[tokio::test]
async fn an_add_path_multi_path_announce_in_a_split_batch_matches_the_whole_update() {
    let setup = async |o: &mut Oracle| {
        o.peer_up(A, false, true, None, 64).await;
        o.peer_up_families_generation_with_features(
            B,
            SESSION,
            false,
            true,
            None,
            64,
            vec![(Afi::Ipv4, Safi::Unicast)],
            super::update_groups_oracle::OraclePeerFeatures {
                add_path_send_max: 4,
                ..Default::default()
            },
        )
        .await;
        o.peer_up(C, false, true, None, 64).await;
    };
    let update = || {
        let mut worse = ibgp_route(pfx(1, 0), A, 100, vec![]);
        worse.path_id = 1;
        let mut better = ibgp_route(pfx(1, 0), A, 150, vec![]);
        better.path_id = 2;
        routes(
            A,
            vec![
                ibgp_route(pfx(2, 0), A, 100, vec![]),
                worse,
                better,
                ibgp_route(pfx(3, 0), A, 100, vec![]),
            ],
            vec![],
        )
    };
    let whole = whole_or_chunked(false, &[B, C], setup, update()).await;
    let chunked = whole_or_chunked(true, &[B, C], setup, update()).await;
    assert_eq!(chunked, whole, "every prefix's stream, per member");
    assert_eq!(whole[0].len(), 3, "the Add-Path member got every prefix");
}

/// When a stale-route deadline fires relative to the source's re-sent
/// UPDATE: the whole UPDATE before it, the whole UPDATE after it, or between
/// two chunks of it (the tail still held in transport).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Arrival {
    Before,
    After,
    Between,
}

/// The stale state a deadline ends, opened after A first announced
/// P1..P6 and closed by a marker after A re-sends P1..P5, with a second
/// path for P3.
#[derive(Clone, Copy, Debug)]
enum Stale {
    /// RFC 4724: A restarts and re-establishes; the stale-route timer
    /// sweeps what End-of-RIB has not replaced.
    GracefulRestart,
    /// RFC 9494: as above, but the timer promotes A's stale routes to
    /// long-lived stale instead of sweeping them.
    LongLived,
    /// RFC 7313: A opens an enhanced refresh; the RIB's refresh window
    /// sweeps what End-of-RIB-Refresh has not replaced.
    EnhancedRefresh,
}

/// Open `stale` for A and return the session that re-sends, how long until
/// the deadline, and the marker that closes it.
async fn open_stale(o: &mut Oracle, stale: Stale) -> (u64, Duration, RibUpdate) {
    let v4 = (Afi::Ipv4, Safi::Unicast);
    match stale {
        Stale::GracefulRestart | Stale::LongLived => {
            let llgr = matches!(stale, Stale::LongLived);
            o.queue(vec![RibUpdate::PeerGracefulRestart {
                peer: peer_v4(A),
                session_id: SESSION,
                restart_time: 120,
                stale_routes_time: 5,
                gr_families: vec![v4],
                peer_notification_gr: false,
                peer_llgr_capable: llgr,
                peer_llgr_families: if llgr {
                    vec![rustbgpd_wire::LlgrFamily {
                        afi: v4.0,
                        safi: v4.1,
                        forwarding_preserved: true,
                        stale_time: 1_000,
                    }]
                } else {
                    vec![]
                },
                llgr_stale_time: if llgr { 1_000 } else { 0 },
            }])
            .await;
            o.peer_up_families_generation(A, SESSION + 1, false, true, None, 64, vec![v4])
                .await;
            let marker = RibUpdate::EndOfRib {
                peer: peer_v4(A),
                session_id: SESSION + 1,
                afi: v4.0,
                safi: v4.1,
            };
            (SESSION + 1, Duration::from_secs(10), marker)
        }
        Stale::EnhancedRefresh => {
            o.queue(vec![RibUpdate::BeginRouteRefresh {
                peer: peer_v4(A),
                session_id: SESSION,
                afi: v4.0,
                safi: v4.1,
            }])
            .await;
            let marker = RibUpdate::EndRouteRefresh {
                peer: peer_v4(A),
                session_id: SESSION,
                afi: v4.0,
                safi: v4.1,
            };
            (
                SESSION,
                crate::ERR_REFRESH_TIMEOUT + Duration::from_secs(1),
                marker,
            )
        }
    }
}

/// Each member's per-prefix stream and final folded state for one arrival.
async fn expiry_run(
    stale: Stale,
    arrival: Arrival,
) -> (
    BTreeMap<Prefix, Vec<String>>,
    super::update_groups_oracle::FoldedState,
    BTreeSet<Prefix>,
) {
    let mut o = Oracle::spawn_configured(false, CLUSTER, untimed_window).sequential();
    o.peer_up(A, false, true, None, 64).await;
    o.peer_up(B, false, true, None, 64).await;
    let first = (1..=6)
        .map(|i| ibgp_route(pfx(i, 0), A, 100, vec![]))
        .collect();
    o.queue(vec![routes(A, first, vec![])]).await;
    let (session, expire, marker) = open_stale(&mut o, stale).await;
    let mut announced: Vec<_> = (1..=5)
        .map(|i| ibgp_route(pfx(i, 0), A, 200, vec![]))
        .collect();
    let mut second = ibgp_route(pfx(3, 0), A, 250, vec![]);
    second.path_id = 1;
    announced.insert(3, second);
    let mut resent = routes(A, announced, vec![]);
    if let RibUpdate::RoutesReceived { session_id, .. } = &mut resent {
        *session_id = session;
    }
    let expire = async |o: &mut Oracle| {
        tokio::time::advance(expire).await;
        o.quiesce().await;
    };
    let mut admitted = BTreeSet::new();
    match arrival {
        Arrival::Before => {
            o.queue(vec![resent]).await;
            expire(&mut o).await;
        }
        Arrival::After => {
            expire(&mut o).await;
            o.queue(vec![resent]).await;
        }
        Arrival::Between => {
            let mut chunks = resent.into_row_chunks(3);
            assert!(chunks.len() > 1, "split");
            let tail = chunks.split_off(1);
            if let RibUpdate::RoutesReceived { announced, .. } = &chunks[0] {
                admitted.extend(announced.iter().map(|route| route.prefix));
            }
            o.queue(chunks).await;
            expire(&mut o).await;
            o.queue(tail).await;
        }
    }
    o.queue(vec![marker]).await;
    let streams = o.finish().await;
    (per_prefix(&streams, B), fold(&streams), admitted)
}

/// A stale-route deadline that fires while the tail of a split UPDATE is
/// still held in transport: every prefix's stream at a member is the one
/// the whole UPDATE produces either before the deadline (the admitted
/// chunk's prefixes) or after it (the tail's), never a third sequence. The
/// prefix A never re-sent is cleaned up in every order, the marker comes
/// after the last chunk, and the final advertised state is the same.
async fn expiry_between_chunks_matches_a_whole_arrival(stale: Stale) {
    let (before, before_state, _) = Box::pin(expiry_run(stale, Arrival::Before)).await;
    let (after, after_state, _) = Box::pin(expiry_run(stale, Arrival::After)).await;
    let (between, between_state, admitted) = Box::pin(expiry_run(stale, Arrival::Between)).await;
    eprintln!(
        "{stale:?} (admitted {admitted:?})\n  before:  {before:?}\n  after:   {after:?}\n  between: {between:?}"
    );
    assert!(!admitted.is_empty() && admitted.len() < 5, "{admitted:?}");
    for i in 1..=6 {
        let prefix = Prefix::V4(pfx(i, 0));
        let early = admitted.contains(&prefix);
        assert_eq!(
            between.get(&prefix),
            if early { &before } else { &after }.get(&prefix),
            "{stale:?}: prefix {i} matches the whole UPDATE {} the deadline",
            if early { "before" } else { "after" }
        );
    }
    let final_state = |state: &super::update_groups_oracle::FoldedState| {
        state.get(&peer_v4(B)).cloned().unwrap_or_default()
    };
    assert_eq!(
        final_state(&between_state),
        final_state(&before_state),
        "{stale:?}: final state"
    );
    assert_eq!(
        final_state(&after_state),
        final_state(&before_state),
        "{stale:?}: final state"
    );
    assert!(
        !final_state(&before_state).contains_key(&(Prefix::V4(pfx(6, 0)), 0)),
        "{stale:?}: the prefix A did not re-send is cleaned up"
    );
    assert_ne!(
        before.get(&Prefix::V4(pfx(4, 0))),
        after.get(&Prefix::V4(pfx(4, 0))),
        "{stale:?}: the deadline is observable"
    );
}

#[tokio::test(start_paused = true)]
async fn a_graceful_restart_deadline_between_chunks_matches_a_whole_arrival() {
    expiry_between_chunks_matches_a_whole_arrival(Stale::GracefulRestart).await;
}

#[tokio::test(start_paused = true)]
async fn a_long_lived_stale_deadline_between_chunks_matches_a_whole_arrival() {
    expiry_between_chunks_matches_a_whole_arrival(Stale::LongLived).await;
}

#[tokio::test(start_paused = true)]
async fn a_refresh_window_deadline_between_chunks_matches_a_whole_arrival() {
    expiry_between_chunks_matches_a_whole_arrival(Stale::EnhancedRefresh).await;
}

/// A fleet-paced split-UPDATE workload driven the way transport admits it:
/// each session's chunks in order, every chunk charged to its session's
/// budget and taking its fleet rows in arrival order, every chunk but an
/// UPDATE's last marked as continued, and the RIB run until idle whenever
/// no waiting chunk fits. Synchronous, so every ordering is the schedule's.
struct SplitFleet {
    tx: mpsc::Sender<RibUpdate>,
    manager: RibManager,
    member: mpsc::Receiver<OutboundRouteUpdate>,
    fleet: crate::ingest_budget::FleetIngest,
    budgets: Vec<Arc<crate::ingest_budget::IngestBudget>>,
    /// Each session's chunks still to send, in order.
    chunks: Vec<VecDeque<RibUpdate>>,
    /// Sessions whose next chunk waits for fleet rows, in arrival order.
    waiting: VecDeque<usize>,
}

/// One chunk of a split UPDATE.
const CHUNK: usize = crate::ingest_budget::FLEET_BATCH_SHARE_ROUTES;

fn split_source(session: usize) -> PeerId {
    peer_v4(Ipv4Addr::new(10, 1, 0, u8::try_from(session + 1).unwrap()))
}

/// `rows` distinct announcements from `peer`, numbered by `tag`.
fn split_update(peer: PeerId, tag: u32, rows: usize) -> RibUpdate {
    let announced = (0..rows)
        .map(|index| {
            let index = u32::try_from(index).unwrap();
            let prefix = Ipv4Prefix::new(Ipv4Addr::from((tag << 24) | (index << 8)), 24);
            Route {
                peer,
                ..make_route(prefix, Ipv4Addr::new(10, 1, 0, 1))
            }
        })
        .collect();
    RibUpdate::RoutesReceived {
        peer,
        session_id: 0,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

impl SplitFleet {
    /// `sessions` sessions, each with one UPDATE of `rows` distinct
    /// prefixes, under a fleet bound of `fleet_rows`.
    fn new(sessions: usize, rows: usize, fleet_rows: usize) -> Self {
        let (tx, rx) = mpsc::channel(4096);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let (mut up, _) = member_up(peer_v4(Ipv4Addr::new(10, 0, 8, 1)), 1);
        let (outbound_tx, mut member) = mpsc::channel(1 << 16);
        if let RibUpdate::PeerUp {
            outbound_tx: slot, ..
        } = &mut up
        {
            *slot = outbound_tx;
        }
        manager.handle_update(up);
        let _ = route_envelopes(&mut member);
        let fleet = crate::ingest_budget::FleetIngest::with_rows(fleet_rows);
        let chunk_rows = fleet.chunk_rows().unwrap();
        let mut chunks = Vec::new();
        for session in 0..sessions {
            let peer = split_source(session);
            register_test_peer(&mut manager, peer, 0);
            let tag = u32::try_from(session + 1).unwrap();
            chunks.push(
                split_update(peer, tag, rows)
                    .into_row_chunks(chunk_rows)
                    .into(),
            );
        }
        Self {
            tx,
            manager,
            member,
            fleet,
            budgets: (0..sessions)
                .map(|_| crate::ingest_budget::IngestBudget::new())
                .collect(),
            chunks,
            waiting: (0..sessions).collect(),
        }
    }

    /// Send `session`'s next chunk if its fleet rows are free.
    fn send_next(&mut self, session: usize) -> bool {
        let queue = &mut self.chunks[session];
        let mut chunk = queue
            .front()
            .expect("a chunk to send")
            .clone_unicast()
            .metered(&self.budgets[session]);
        if let RibUpdate::SessionRoutes { permit, .. } = &mut chunk {
            permit.set_split_chunk();
        }
        let rows = self.fleet.rows_needed(&chunk);
        if self.fleet.available().unwrap() < rows as usize {
            return false;
        }
        assert!(self.fleet.admit_or_queue(&mut chunk, rows).is_none());
        queue.pop_front();
        self.tx.try_send(chunk).unwrap();
        true
    }

    /// Send every waiting chunk that fits, in arrival order; return how many.
    fn admit(&mut self) -> usize {
        let mut sent = 0;
        while let Some(&session) = self.waiting.front() {
            if !self.send_next(session) {
                break;
            }
            self.waiting.pop_front();
            if !self.chunks[session].is_empty() {
                self.waiting.push_back(session);
            }
            sent += 1;
        }
        sent
    }

    /// Run until every chunk is applied; return the member's envelopes,
    /// one per distribution pass.
    fn run(&mut self) -> Vec<OutboundRouteUpdate> {
        let mut envelopes = Vec::new();
        while self.admit() > 0 {
            drain_primary(&mut self.manager);
            envelopes.extend(route_envelopes(&mut self.member));
        }
        assert!(self.waiting.is_empty(), "every chunk was admitted");
        envelopes
    }
}

/// Unicast route input, copied for sending (route messages are not `Clone`).
trait CloneUnicast {
    fn clone_unicast(&self) -> RibUpdate;
}

impl CloneUnicast for RibUpdate {
    fn clone_unicast(&self) -> RibUpdate {
        let RibUpdate::RoutesReceived {
            peer,
            session_id,
            announced,
            withdrawn,
            ..
        } = self
        else {
            panic!("a unicast chunk");
        };
        RibUpdate::RoutesReceived {
            peer: *peer,
            session_id: *session_id,
            announced: announced.clone(),
            withdrawn: withdrawn.clone(),
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        }
    }
}

fn announced_per_pass(envelopes: &[OutboundRouteUpdate]) -> Vec<usize> {
    envelopes
        .iter()
        .map(|update| update.announce.len())
        .collect()
}

/// Work count: one Extended Message of 16,373 routes, admitted as eleven
/// chunks that all fit the fleet bound, is distributed in one pass, as the
/// whole message was. Red without continuation: each 1,536-route chunk
/// reaches the 1,024-prefix bound and settles its own window (11 passes).
#[tokio::test]
async fn one_split_update_is_distributed_in_one_pass() {
    let rows = 16_373;
    let mut run = SplitFleet::new(1, rows, crate::ingest_budget::FLEET_INGEST_ROUTES);
    let envelopes = run.run();
    assert_eq!(announced_per_pass(&envelopes), vec![rows]);
    assert!(run.manager.distribution_window.started.is_none());
}

/// Progress at a full fleet: four sessions' split UPDATEs of three chunks
/// overlap under a bound of three chunks, so most chunks wait for rows that
/// only a settled window returns. Every route reaches the Loc-RIB and the
/// member, and every permit returns.
#[tokio::test]
async fn split_updates_make_progress_at_a_full_fleet() {
    let (sessions, rows) = (4, 3 * CHUNK);
    let mut run = SplitFleet::new(sessions, rows, 3 * CHUNK);
    let envelopes = run.run();
    let announced: usize = announced_per_pass(&envelopes).iter().sum();
    assert_eq!(announced, sessions * rows, "every route reaches the member");
    assert_eq!(
        run.manager.loc_rib.len(),
        sessions * rows,
        "and the Loc-RIB"
    );
    assert_eq!(
        run.fleet.available(),
        Some(3 * CHUNK),
        "every fleet row returns"
    );
    assert!(run.budgets.iter().all(|budget| budget.unfinished() == 0));
    let window = &run.manager.distribution_window;
    assert!(window.started.is_none());
}

/// Chunks of different sessions' split UPDATEs coalesce in arrival order:
/// another session's chunk queued between two chunks joins the window, and
/// so does another peer's small UPDATE (at most 16 routes). A larger
/// message that is not a chunk settles the window under the normal bounds:
/// the first chunk is distributed alone, and the other message opens the
/// next window, which then takes the remaining chunks. Red when any head
/// is taken past the bounds, when a small message settles a window holding
/// a chunk, and on the parent, where every chunk settles its own window.
#[tokio::test]
async fn chunks_coalesce_across_sessions_and_other_input_settles_under_the_bounds() {
    let mut run = SplitFleet::new(2, 2 * CHUNK, crate::ingest_budget::FLEET_INGEST_ROUTES);
    assert!(run.send_next(0) && run.send_next(1) && run.send_next(0) && run.send_next(1));
    drain_primary(&mut run.manager);
    let envelopes = route_envelopes(&mut run.member);
    assert_eq!(announced_per_pass(&envelopes), vec![4 * CHUNK], "one pass");

    let other = peer_v4(Ipv4Addr::new(10, 2, 0, 1));
    for (rows, expected) in [(1, vec![2 * CHUNK + 1]), (100, vec![CHUNK, 100 + CHUNK])] {
        let mut run = SplitFleet::new(1, 2 * CHUNK, crate::ingest_budget::FLEET_INGEST_ROUTES);
        register_test_peer(&mut run.manager, other, 0);
        assert!(run.send_next(0), "the first chunk");
        run.tx.try_send(split_update(other, 99, rows)).unwrap();
        assert!(run.send_next(0), "the second");
        drain_primary(&mut run.manager);
        let envelopes = route_envelopes(&mut run.member);
        assert_eq!(
            announced_per_pass(&envelopes),
            expected,
            "{rows} rows between chunks"
        );
    }
}

/// Without a chunk in the window, a small message gets the normal bounds:
/// alone it is distributed in its own pass, and between two bulk messages
/// that are not chunks it opens the second one's window, exactly as before.
/// Red when small messages join a window past its bounds without a chunk.
#[tokio::test]
async fn a_small_message_without_chunks_batches_under_the_normal_bounds() {
    let mut run = SplitFleet::new(0, 0, crate::ingest_budget::FLEET_INGEST_ROUTES);
    let (bulk, small) = (
        peer_v4(Ipv4Addr::new(10, 2, 0, 1)),
        peer_v4(Ipv4Addr::new(10, 2, 0, 2)),
    );
    register_test_peer(&mut run.manager, bulk, 0);
    register_test_peer(&mut run.manager, small, 0);
    run.tx.try_send(split_update(small, 98, 1)).unwrap();
    drain_primary(&mut run.manager);
    let envelopes = route_envelopes(&mut run.member);
    assert_eq!(announced_per_pass(&envelopes), vec![1], "alone");

    // 1,100 prefixes pass the 1,024-prefix bound.
    run.tx.try_send(split_update(bulk, 96, 1_100)).unwrap();
    run.tx.try_send(split_update(small, 97, 1)).unwrap();
    run.tx.try_send(split_update(bulk, 95, 1_100)).unwrap();
    drain_primary(&mut run.manager);
    let envelopes = route_envelopes(&mut run.member);
    assert_eq!(
        announced_per_pass(&envelopes),
        vec![1_100, 1 + 1_100],
        "between bulk messages"
    );
}

/// A session that ends while a split UPDATE of it is open in the window
/// still lets the window settle: at its session end (a barrier), or at an
/// empty queue when nothing more of it arrives. Every row returns to the
/// fleet.
#[tokio::test]
async fn a_session_ending_mid_update_still_settles_the_window() {
    for session_end in [true, false] {
        let mut run = SplitFleet::new(1, 3 * CHUNK, crate::ingest_budget::FLEET_INGEST_ROUTES);
        assert!(
            run.send_next(0) && run.send_next(0),
            "two chunks, more to follow"
        );
        if session_end {
            run.tx
                .try_send(RibUpdate::PeerDown {
                    peer: split_source(0),
                    session_id: 0,
                })
                .unwrap();
        }
        drain_primary(&mut run.manager);
        let envelopes = route_envelopes(&mut run.member);
        assert_eq!(
            envelopes[0].announce.len(),
            2 * CHUNK,
            "session end {session_end}: the open chunks are distributed in one pass"
        );
        let window = &run.manager.distribution_window;
        assert!(window.started.is_none());
        assert_eq!(
            run.fleet.available(),
            Some(crate::ingest_budget::FLEET_INGEST_ROUTES)
        );
        assert_eq!(run.budgets[0].unfinished(), 0);
    }
}

/// The ceiling stops coalescing: a split UPDATE of 24 chunks, all admitted
/// under a larger bound, is distributed in passes of at most the fleet
/// ingest bound (ten chunks), not in one pass. Red without the ceiling (one
/// pass) and on the parent (24).
#[tokio::test]
async fn the_window_ceiling_stops_coalescing_a_split_update() {
    let mut run = SplitFleet::new(1, 24 * CHUNK, 24 * CHUNK);
    let envelopes = run.run();
    assert_eq!(
        announced_per_pass(&envelopes),
        vec![10 * CHUNK, 10 * CHUNK, 4 * CHUNK]
    );
}
