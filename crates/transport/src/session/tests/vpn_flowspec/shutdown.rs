//! Close between a missed delivery and the next resync tick. Keep the RIB
//! dispatcher synchronous so the timer cannot repair the peer first.
use super::*;
use rustbgpd_rib::RibManager;

const RULES: [(Afi, Safi); 4] = [
    (Afi::Ipv4, Safi::FlowSpec),
    (Afi::Ipv6, Safi::FlowSpec),
    (Afi::Ipv4, Safi::FlowSpecVpn),
    (Afi::Ipv6, Safi::FlowSpecVpn),
];
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 99);

fn local_rule((afi, safi): (Afi, Safi)) -> FlowSpecRoute {
    let vpn = vpn_rule(afi, 40);
    FlowSpecRoute {
        rule: vpn.rule,
        afi,
        rd: (safi == Safi::FlowSpecVpn).then_some(vpn.rd),
        peer: PeerId::LOCAL,
        attributes: AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
        ]),
        received_at: Instant::now(),
        origin_type: rustbgpd_rib::RouteOrigin::Local,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        is_stale: false,
        is_llgr_stale: false,
        path_id: 0,
        received_as_path: None,
    }
}

async fn check_wire(socket: &mut TcpStream, withdrawing: bool) {
    let mut seen = HashSet::new();
    loop {
        let update = match read_message(socket).await {
            Message::Keepalive if !withdrawing => break,
            Message::Notification(notification) if withdrawing => {
                assert_eq!(notification.code, NotificationCode::Cease);
                break;
            }
            Message::Update(update) => update.parse(true, false, &[]).unwrap(),
            other => panic!("unexpected message: {other:?}"),
        };
        assert!(update.announced.is_empty() && update.withdrawn.is_empty());
        for attr in update.attributes {
            match attr {
                PathAttribute::MpReachNlri(mp) => {
                    assert!(!withdrawing && seen.insert((mp.afi, mp.safi)));
                    let vpn = vpn_rule(mp.afi, 40);
                    if mp.safi == Safi::FlowSpecVpn {
                        assert_eq!(mp.vpn_flowspec_announced, [vpn]);
                    } else {
                        assert_eq!(mp.flowspec_announced, [vpn.rule]);
                    }
                }
                PathAttribute::MpUnreachNlri(mp) => {
                    assert!(withdrawing && seen.insert((mp.afi, mp.safi)));
                    let vpn = vpn_rule(mp.afi, 40);
                    if mp.safi == Safi::FlowSpecVpn {
                        assert_eq!(mp.vpn_flowspec_withdrawn, [vpn]);
                    } else {
                        assert_eq!(mp.flowspec_withdrawn, [vpn.rule]);
                    }
                }
                _ => {}
            }
        }
    }
    assert_eq!(
        seen,
        RULES.into_iter().collect(),
        "withdrawing={withdrawing}"
    );
}

fn miss_delivery(manager: &mut RibManager, peer: PeerId, grouped: bool) {
    if grouped {
        manager.bench_timed_update(RibUpdate::RoutesReceived {
            peer: PeerId::from_ipv4(SOURCE),
            session_id: 0,
            announced: vec![make_sourced_route(SOURCE, v4_prefix(1), 65009)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
    } else {
        let (reply, mut accepted) = oneshot::channel();
        manager.bench_timed_update(RibUpdate::RefreshPeerOutbound {
            peer,
            reply,
            done: None,
        });
        accepted.try_recv().unwrap().unwrap();
    }
    let (reply, mut state) = oneshot::channel();
    manager.bench_timed_update(RibUpdate::QueryOutboundConvergence { reply });
    assert_eq!(state.try_recv().unwrap().pending_peers, 1);
}

async fn close_before_retry(grouped: bool) {
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let mut families = RULES.to_vec();
    families.push(v4);
    let (mut session, input) = session_with(families.clone());
    let (client, mut socket) = connected_stream_pair().await;
    session.test_install_stream(client);
    enter_test_fsm_established(&mut session);
    session.publish_export_profile();
    let peer = PeerId::from_addr(session.peer_ip);
    let (_tx, queries) = mpsc::channel(8);
    let mut manager = RibManager::new(input, queries, None, None, BgpMetrics::new());
    register_test_source(&session.rib_tx, PeerId::from_ipv4(SOURCE), 0).await;
    manager.bench_drain_primary_updates();
    manager.bench_timed_update(RibUpdate::SetPeerExportEncoder {
        peer,
        session_id: 1,
        encoder: session.export_encoder.clone(),
    });
    let sender = session.outbound_tx.clone();
    manager.bench_timed_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 1,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
        outbound_tx: sender.clone(),
        export_policy: None,
        sendable_families: families,
        is_ebgp: true,
        route_reflector_client: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: if grouped { vec![] } else { vec![v4] },
        negotiated_llgr_families: vec![],
    });
    while let Ok(update) = session.outbound_rx.try_recv() {
        assert_ne!(update.end_of_rib, []);
    }
    let (reply, mut label) = oneshot::channel();
    manager.bench_timed_update(RibUpdate::QueryPeerUpdateGroup { peer, reply });
    let label = label.try_recv().unwrap();
    assert_eq!(label.starts_with("group:"), grouped, "{label}");
    for family in RULES {
        let (reply, mut result) = oneshot::channel();
        manager.bench_timed_update(RibUpdate::InjectFlowSpec {
            route: local_rule(family),
            reply,
        });
        result.try_recv().unwrap().unwrap();
    }
    while let Ok(update) = session.outbound_rx.try_recv() {
        session.test_drain_outbound(update).await;
    }
    session.enqueue_bulk(&Message::Keepalive).unwrap();
    check_wire(&mut socket, false).await;
    let slots: Vec<_> = sender
        .try_reserve_many(sender.capacity())
        .unwrap()
        .collect();
    miss_delivery(&mut manager, peer, grouped);
    for family in RULES {
        let (reply, mut result) = oneshot::channel();
        manager.bench_timed_update(RibUpdate::WithdrawFlowSpec {
            key: local_rule(family).selection_key(),
            owner: String::new(),
            override_owner: false,
            allow_missing: false,
            reply,
        });
        result.try_recv().unwrap().unwrap();
    }
    drop(slots);
    // Stop the RIB between admission and dispatch. Closing the session
    // here would drain an empty queue and send Cease without withdrawals.
    let (reply, mut done) = oneshot::channel();
    session
        .rib_tx
        .try_send(RibUpdate::BeginClose { reply })
        .unwrap();
    assert!(session.outbound_rx.is_empty());
    assert_eq!(done.try_recv(), Err(oneshot::error::TryRecvError::Empty));
    manager.bench_drain_primary_updates();
    done.try_recv().expect("close turn finished");
    let _ = session.handle_command(PeerCommand::Shutdown).await;
    check_wire(&mut socket, true).await;
}

#[tokio::test]
async fn begin_close_after_missed_group_delta() {
    Box::pin(close_before_retry(true)).await;
}

#[tokio::test]
async fn begin_close_after_refused_private_refresh() {
    Box::pin(close_before_retry(false)).await;
}
