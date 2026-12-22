//! Exercise both sides of the toggle. The RIB cannot see the community:
//! transport attaches it when it prepares the UPDATE for this session.
use super::*;
use rustbgpd_rib::{SelectionDeferralConfig, SelectionDeferralWaiterConfig};
use rustbgpd_wire::{COMMUNITY_GRACEFUL_SHUTDOWN, RouteRefreshSubtype};

async fn toggle(receiver: &mut Receiver, enabled: bool) {
    let (reply, done) = oneshot::channel();
    assert_eq!(
        receiver
            .session
            .handle_command(PeerCommand::UpdateGracefulShutdown {
                enabled,
                ticket: crate::CommandTicket::default(),
                reply,
            })
            .await,
        std::ops::ControlFlow::Continue(())
    );
    done.await.unwrap().unwrap();
}

fn check_wire(frames: Vec<Vec<u8>>, family: Family, enabled: bool, enhanced: bool) {
    use WireStep::{Announce, Begin, End, Eor};
    let mut steps = vec![];
    let mut wire = WireTrace::default();
    for frame in frames {
        if frame[18] == 5 {
            let Message::RouteRefresh(rr) = rustbgpd_wire::decode_message(
                &mut Bytes::from(frame),
                rustbgpd_wire::MAX_MESSAGE_LEN,
            )
            .unwrap() else {
                unreachable!()
            };
            assert_eq!((rr.afi_raw, rr.safi_raw), family);
            steps.push(match rr.subtype() {
                RouteRefreshSubtype::BoRR => WireStep::Begin,
                RouteRefreshSubtype::EoRR => WireStep::End,
                other => panic!("unexpected {other:?}"),
            });
        } else {
            decode_updates(&mut wire, &[frame], |f, step, _| {
                assert_eq!(f, family);
                steps.push(step);
            });
        }
    }
    if enhanced {
        assert_eq!(steps, [Begin, Announce, End], "{family:?}");
    } else {
        assert_eq!(steps, [Announce, Eor], "{family:?}");
    }
    check_community(&wire, enabled);
}

fn check_community(wire: &WireTrace, enabled: bool) {
    assert_eq!(wire.state.len(), 1);
    let (raw, _) = wire.state.values().next().unwrap();
    let attrs = rustbgpd_wire::attribute::decode_path_attributes(raw, true, &[]).unwrap();
    assert_eq!(
        attrs
            .iter()
            .filter_map(PathAttribute::communities)
            .flatten()
            .filter(|&&c| c == COMMUNITY_GRACEFUL_SHUTDOWN)
            .count(),
        usize::from(enabled)
    );
}

async fn resend(family: (Afi, Safi), private: bool, enabled: bool, enhanced: bool) {
    let (mut run, manager) = Run::unstarted(private);
    let waiter = PeerId::from_ipv4(B);
    let manager = manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: waiter.into(),
            families: vec![family],
        }],
    });
    let actor = tokio::spawn(manager.run());
    let mut peer = PeerConfig::new(LOCAL_ASN, LOCAL_ASN, Ipv4Addr::new(10, 0, 0, 1));
    peer.families = vec![(Afi::Ipv4, Safi::Unicast), family];
    let mut config = TransportConfig::new(peer, SocketAddr::new(A.into(), 179));
    config.route_reflector_client = true;
    config.cluster_id = Some(CLUSTER_ID);
    run.open_session(
        A,
        config,
        export_chain(private),
        SessionIdentity::primary(1),
        Some(enhanced),
    )
    .await;
    run.settle().await;
    run.receivers[0].collect_frames(true).await;
    toggle(&mut run.receivers[0], !enabled).await;
    let source = PeerId::from_ipv4(C);
    register_test_source(&run.rib_tx, source, 0).await;
    if family.1 == Safi::Evpn {
        let row = evpn_routes(C, 1, 100, 100).remove(1);
        run.evpn_routes(C, vec![row], vec![]).await;
    } else {
        let mut row = make_labeled_rib_route(100);
        row.peer = source;
        if family.0 == Afi::Ipv6 {
            row.nlri.prefix = v6_prefix(1);
            row.next_hop = "2001:db8::1".parse().unwrap();
        }
        run.send(RibUpdate::LabeledRoutesReceived {
            session_id: 0,
            peer: source,
            announced: vec![row],
            withdrawn: vec![],
        })
        .await;
    }
    run.settle().await;
    let initial = run.receivers[0].collect_frames(true).await;
    check_community(&trace(&initial), !enabled);
    run.send(RibUpdate::SetPeerGracefulRestartContext {
        peer: waiter,
        session_id: 1,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: vec![family],
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    })
    .await;
    register_test_source(&run.rib_tx, waiter, 1).await;
    toggle(&mut run.receivers[0], enabled).await;
    let (reply, done) = oneshot::channel();
    run.send(RibUpdate::RefreshPeerOutbound {
        peer: PeerId::from_ipv4(A),
        reply,
        done: None,
    })
    .await;
    done.await.unwrap().unwrap();
    run.settle().await;
    assert_eq!(
        run.receivers[0].collect_frames(true).await,
        Vec::<Vec<u8>>::new()
    );
    run.send(RibUpdate::EndOfRib {
        peer: waiter,
        session_id: 1,
        afi: family.0,
        safi: family.1,
    })
    .await;
    run.settle().await;
    check_wire(
        run.receivers[0].collect_frames(true).await,
        (family.0 as u16, family.1 as u8),
        enabled,
        enhanced,
    );
    drop(run);
    actor.await.unwrap();
}

#[tokio::test]
async fn forced_hold_refresh_uses_the_current_graceful_shutdown_setting() {
    for family in [
        (Afi::Ipv4, Safi::LabeledUnicast),
        (Afi::Ipv6, Safi::LabeledUnicast),
        (Afi::L2Vpn, Safi::Evpn),
    ] {
        for enabled in [true, false] {
            for enhanced in [true, false] {
                for private in [false, true] {
                    Box::pin(resend(family, private, enabled, enhanced)).await;
                }
            }
        }
    }
}
