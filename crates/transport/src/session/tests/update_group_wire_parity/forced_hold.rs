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

const SIBLING: &[u8] = &[24, 10, 200, 4];
const VPN6: Family = (Afi::Ipv6 as u16, Safi::MplsVpn as u8);

fn check_vpn6(wire: &WireTrace) {
    let mut rows = wire
        .events
        .iter()
        .filter(|((family, _), _)| *family == VPN6);
    let (_, events) = rows.next().expect("VPNv6 advertisement");
    assert!(rows.next().is_none());
    let [(nlri, Some(_))] = events.as_slice() else {
        panic!("expected exactly one VPNv6 announcement: {events:?}");
    };
    assert_eq!(
        rustbgpd_wire::decode_vpnv6_nlri(nlri).unwrap(),
        [vpn6_route(C, 1, 100, 100).nlri]
    );
}

fn check_wire(frames: Vec<Vec<u8>>, family: Family, enabled: bool, enhanced: bool) {
    use WireStep::{Announce, Begin, End, Eor};
    let mut steps = vec![];
    let mut wire = WireTrace::default();
    let mut repeated = false;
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
            decode_updates(&mut wire, &[frame], |f, step, nlri| {
                // rib-lifecycle.md, Restart / Other families: a forced VPN
                // resync can resend the open IPv4 sibling once on release.
                if family == VPN6 && f == (1, 1) {
                    assert!(!repeated);
                    assert_eq!(step, Announce);
                    assert_eq!(nlri, SIBLING);
                    repeated = true;
                    return;
                }
                assert_eq!(f, family, "{step:?} {nlri:?} after {steps:?}");
                steps.push(step);
            });
        }
    }
    if family == VPN6 {
        assert_eq!(steps, [Announce]);
        check_vpn6(&wire);
        check_community(&wire, enabled);
        return;
    }
    let rtc = family == (Afi::Ipv4 as u16, Safi::RtConstrain as u8);
    let mut expected = vec![];
    if enhanced {
        expected.push(Begin);
    }
    expected.push(Announce);
    if rtc {
        // The local default and the reflected membership.
        expected.push(Announce);
        assert!(wire.state.contains_key(&(family, vec![0])));
    }
    expected.push(if enhanced { End } else { Eor });
    assert_eq!(steps, expected, "{family:?}");
    assert_eq!(wire.state.len(), 1 + usize::from(rtc));
    check_community(&wire, enabled);
}

fn check_community(wire: &WireTrace, enabled: bool) {
    for (raw, _) in wire.state.values() {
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
}

async fn seed(run: &mut Run, family: (Afi, Safi), sibling: bool) {
    let source = PeerId::from_ipv4(C);
    register_test_source(&run.rib_tx, source, 0).await;
    if sibling {
        run.routes(
            C,
            vec![route(C, Prefix::V4(v4_prefix(4)), 100, vec![])],
            vec![],
        )
        .await;
    }
    match family.1 {
        Safi::Evpn => {
            run.evpn_routes(C, vec![evpn_routes(C, 1, 100, 100).remove(1)], vec![])
                .await;
        }
        Safi::LabeledUnicast => {
            let mut row = make_labeled_rib_route(100);
            row.peer = source;
            if family.0 == Afi::Ipv6 {
                row.nlri.prefix = v6_prefix(1);
                row.next_hop = "2001:db8::1".parse().unwrap();
            }
            run.send(RibUpdate::LabeledRoutesReceived {
                peer: source,
                session_id: 0,
                announced: vec![row],
                withdrawn: vec![],
            })
            .await;
        }
        Safi::MplsVpn => {
            run.vpn_routes(C, vec![vpn6_route(C, 1, 100, 100)], vec![])
                .await;
        }
        Safi::BgpLsVpn => {
            let mut row = make_bgpls_route(1);
            row.peer = source;
            row.family = rustbgpd_rib::BgpLsFamily::LinkStateVpn;
            row.nlri.route_distinguisher = Some([0, 0, 0, 0, 0, 0, 0, 1]);
            run.send(RibUpdate::BgpLsRoutesReceived {
                peer: source,
                session_id: 0,
                announced: vec![row],
                withdrawn: vec![],
            })
            .await;
        }
        Safi::RtConstrain => {
            let mut row = make_rtc_rib_route(100);
            row.peer = source;
            run.send(RibUpdate::RtcRoutesReceived {
                peer: source,
                session_id: 0,
                announced: vec![row],
                withdrawn: vec![],
            })
            .await;
        }
        Safi::FlowSpecVpn => {
            // SAFI 134 is originated only. Local rules bypass the selection hold.
            let route = super::super::vpn_flowspec::local_rule(family);
            let (reply, done) = oneshot::channel();
            run.send(RibUpdate::InjectFlowSpec { route, reply }).await;
            done.await.unwrap().unwrap();
        }
        Safi::FlowSpec => {
            let mut row = super::super::vpn_flowspec::local_rule(family);
            row.peer = source;
            row.origin_type = rustbgpd_rib::RouteOrigin::Ibgp;
            row.peer_router_id = C;
            row.attributes = ibgp_attrs(100, vec![]);
            let mut input = unicast_update(C, vec![], vec![]);
            let RibUpdate::RoutesReceived {
                flowspec_announced, ..
            } = &mut input
            else {
                unreachable!()
            };
            flowspec_announced.push(row);
            run.send(input).await;
        }
        other => panic!("unexpected family {other:?}"),
    }
    run.settle().await;
}

async fn force(run: &mut Run, family: (Afi, Safi), enabled: bool, sibling: bool) {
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
    let frames = run.receivers[0].collect_frames(true).await;
    assert!(frames.iter().all(|frame| frame[18] == 2));
    let mut wire = WireTrace::default();
    let mut open = 0;
    let mut local = 0;
    decode_updates(&mut wire, &frames, |f, step, nlri| {
        assert_eq!(step, WireStep::Announce);
        if f == (1, 1) {
            assert_eq!(nlri, SIBLING);
            open += 1;
        } else {
            assert_eq!(f, (family.0 as u16, Safi::FlowSpecVpn as u8));
            local += 1;
        }
    });
    assert_eq!(
        open,
        usize::from(sibling),
        "open sibling on toggle for {family:?}"
    );
    assert_eq!(local, usize::from(family.1 == Safi::FlowSpecVpn));
    check_community(&wire, enabled);
}

#[derive(Clone, Copy, Debug)]
enum Path {
    Grouped,
    Private,
    OwnedEvpn,
}

async fn resend(family: (Afi, Safi), path: Path, enabled: bool, enhanced: bool, twice: bool) {
    // Preserve the original single-row bench-only EVPN case. Normal
    // grouping and private export both carry an open unicast sibling.
    let sibling = !matches!(path, Path::OwnedEvpn);
    let (mut run, manager) = Run::unstarted(sibling);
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
        export_chain(matches!(path, Path::Private)),
        SessionIdentity::primary(1),
        Some(enhanced),
    )
    .await;
    run.settle().await;
    run.receivers[0].collect_frames(true).await;
    let start = if twice { enabled } else { !enabled };
    toggle(&mut run.receivers[0], start).await;
    seed(&mut run, family, sibling).await;
    let initial = trace(&run.receivers[0].collect_frames(true).await);
    assert_eq!(
        initial.state.len(),
        1 + usize::from(sibling),
        "initial {family:?}"
    );
    if family.1 == Safi::MplsVpn {
        check_vpn6(&initial);
        assert!(initial.state.contains_key(&((1, 1), SIBLING.to_vec())));
    }
    check_community(&initial, start);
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
    if twice {
        force(&mut run, family, !enabled, sibling).await;
    }
    force(&mut run, family, enabled, sibling).await;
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
        (Afi::Ipv6, Safi::MplsVpn),
        (Afi::BgpLs, Safi::BgpLsVpn),
        (Afi::Ipv4, Safi::RtConstrain),
        (Afi::Ipv4, Safi::FlowSpec),
        (Afi::Ipv6, Safi::FlowSpec),
        (Afi::Ipv4, Safi::FlowSpecVpn),
        (Afi::Ipv6, Safi::FlowSpecVpn),
    ] {
        for enabled in [true, false] {
            for enhanced in [true, false] {
                if family.1 == Safi::Evpn {
                    Box::pin(resend(family, Path::OwnedEvpn, enabled, enhanced, false)).await;
                }
                for path in [Path::Grouped, Path::Private] {
                    for twice in [false, true] {
                        Box::pin(resend(family, path, enabled, enhanced, twice)).await;
                    }
                }
            }
        }
    }
}
