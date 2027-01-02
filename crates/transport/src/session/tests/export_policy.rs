use super::*;
mod authoritative_wire;

fn export_chain(action: PolicyAction) -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: action,
    }])
}

async fn register_export_session(
    session: &PeerSession,
    session_id: u64,
    policy: Option<PolicyChain>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(16);
    session
        .rib_tx
        .send(RibUpdate::SetPeerExportEncoder {
            peer: PeerId::from_addr(session.peer_ip),
            session_id,
            encoder: session.export_encoder.clone(),
        })
        .await
        .unwrap();
    session
        .rib_tx
        .send(RibUpdate::PeerUp {
            supersedes: None,
            peer: PeerId::from_addr(session.peer_ip),
            session_id,
            peer_asn: 65002,
            peer_router_id: Ipv4Addr::new(10, 0, 0, 2),
            outbound_tx,
            export_policy: policy,
            sendable_families: vec![(Afi::Ipv4, Safi::Unicast)],
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        })
        .await
        .unwrap();
    outbound_rx
}

async fn next_export(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> OutboundRouteUpdate {
    tokio::time::timeout(Duration::from_secs(3), rx.recv())
        .await
        .expect("RIB export reply")
        .expect("outbound channel remains open")
}

#[tokio::test]
async fn accepted_export_policy_survives_rib_collision_promotion() {
    let (mut session, rib_rx) =
        make_test_session_with_metrics_and_identity(BgpMetrics::new(), SessionIdentity::primary(7));
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    session.publish_export_profile();
    let old = export_chain(PolicyAction::Deny);
    let next = export_chain(PolicyAction::Permit);
    session.export_policy = Some(old.clone());
    let (query_tx, query_rx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new());
    let manager_task = tokio::spawn(manager.run());
    let mut survivor = register_export_session(&session, 7, Some(old)).await;
    assert_ne!(next_export(&mut survivor).await.end_of_rib.len(), 0);

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let source = Ipv4Addr::new(10, 0, 0, 9);
    register_test_source(&session.rib_tx, PeerId::from_ipv4(source), 0).await;
    session
        .rib_tx
        .send(RibUpdate::RoutesReceived {
            peer: PeerId::from_addr(IpAddr::V4(source)),
            session_id: 0,
            announced: vec![make_sourced_route(source, prefix, 65009)],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();

    // This is the real accepting transport handler, followed by the same
    // ordered RIB commit that the peer manager sends after its acknowledgement.
    let (reply, accepted) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::UpdateExportPolicy {
            policy: Some(Box::new(next.clone())),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert_eq!(accepted.await.unwrap(), Ok(()));
    let (reply, committed) = oneshot::channel();
    session
        .rib_tx
        .send(RibUpdate::ReplacePeerExportPolicy {
            expected_registration: None,
            peer: PeerId::from_addr(session.peer_ip),
            export_policy: Some(next.clone()),
            reply,
        })
        .await
        .unwrap();
    assert_eq!(committed.await.unwrap(), Ok(()));
    assert_eq!(next_export(&mut survivor).await.announce.len(), 1);

    let mut loser = register_export_session(&session, 8, Some(next)).await;
    assert_eq!(next_export(&mut loser).await.announce.len(), 1);
    // The losing session ends, closing its channel, before its PeerDown.
    drop(loser);
    session
        .rib_tx
        .send(RibUpdate::PeerDown {
            peer: PeerId::from_addr(session.peer_ip),
            session_id: 8,
        })
        .await
        .unwrap();
    let promoted = next_export(&mut survivor).await;
    assert_eq!(
        promoted.announce.len(),
        1,
        "collision promotion must retain the survivor's accepted permit policy"
    );
    assert_eq!(promoted.announce[0].prefix, Prefix::V4(prefix));

    drop(session);
    drop(query_tx);
    manager_task.await.unwrap();
}

#[tokio::test]
async fn accepted_export_policy_is_queued_before_ack_even_if_reply_dropped() {
    let (mut session, mut rx) =
        make_test_session_with_metrics_and_identity(BgpMetrics::new(), SessionIdentity::primary(7));
    let next = export_chain(PolicyAction::Permit);
    let (reply, accepted) = oneshot::channel();
    drop(accepted);
    let _ = session
        .handle_command(PeerCommand::UpdateExportPolicy {
            policy: Some(Box::new(next.clone())),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert_eq!(session.export_policy, Some(next.clone()));
    match rx.try_recv().unwrap() {
        RibUpdate::SetPeerSessionExportPolicy {
            peer,
            session_id,
            export_policy,
        } => {
            assert_eq!(peer, PeerId::from_addr(session.peer_ip));
            assert_eq!(session_id, 7);
            assert_eq!(export_policy, Some(next));
        }
        _ => panic!("expected accepting session policy update"),
    }
}

/// Another session queued on the full RIB mailbox neither fails nor delays
/// this session's export update: the session answers at once, so the peer
/// manager's deadline is met, and its report takes its turn for the mailbox.
#[tokio::test]
async fn export_policy_is_acked_at_once_while_its_report_waits_for_a_contended_mailbox() {
    let (mut session, _rx) =
        make_test_session_with_metrics_and_identity(BgpMetrics::new(), SessionIdentity::primary(7));
    session.export_policy = Some(export_chain(PolicyAction::Deny));
    let filler = |session_id| RibUpdate::PeerDown {
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))),
        session_id,
    };
    let (tx, mut rx) = mpsc::channel(1);
    tx.try_send(filler(99)).unwrap();
    // Handshake: a second sender is queued on the mailbox before the command.
    let mut other = std::pin::pin!(tx.clone().reserve_owned());
    assert!(
        std::future::poll_fn(|cx| std::task::Poll::Ready(other.as_mut().poll(cx)))
            .await
            .is_pending()
    );
    session.rib_tx = tx;
    let (reply, mut accepted) = oneshot::channel();
    let completion = {
        let command = session.handle_command(PeerCommand::UpdateExportPolicy {
            policy: None,
            ticket: crate::CommandTicket::default(),
            reply,
        });
        tokio::pin!(command);
        std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(command.as_mut(), cx))
        })
        .await
    };
    assert!(
        matches!(
            completion,
            std::task::Poll::Ready(ControlFlow::Continue(()))
        ),
        "the handler must not wait on the mailbox"
    );
    assert_eq!(accepted.try_recv(), Ok(Ok(())));
    assert_eq!(session.export_policy, None);
    assert_eq!(session.rib_backlog.len(), 1, "only the report waits");

    assert!(matches!(
        rx.recv().await.unwrap(),
        RibUpdate::PeerDown { session_id: 99, .. }
    ));
    other.await.unwrap().send(filler(98));
    assert!(matches!(
        rx.recv().await.unwrap(),
        RibUpdate::PeerDown { session_id: 98, .. }
    ));
    session.flush_rib_backlog().await;
    assert!(matches!(
        rx.try_recv().unwrap(),
        RibUpdate::SetPeerSessionExportPolicy {
            export_policy: None,
            session_id: 7,
            ..
        }
    ));
}

pub(super) async fn answer_export_update(
    session: &mut PeerSession,
    policy: Option<PolicyChain>,
) -> Result<(), PeerCommandError> {
    let (reply, mut answer) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::UpdateExportPolicy {
            policy: policy.map(Box::new),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    answer.try_recv().expect("answered before the handler ends")
}

/// A report still waiting for room takes a newer policy in place, so updates
/// over a full mailbox hold one message, and that report is not peer input:
/// it makes the session refuse nothing.
#[tokio::test]
async fn a_waiting_export_policy_report_takes_later_policies_and_refuses_nothing() {
    let (mut session, _rx) = make_test_session_with_rib(65001, 65002);
    let (tx, mut rx) = mpsc::channel(1);
    tx.try_send(RibUpdate::PeerDown {
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))),
        session_id: 99,
    })
    .unwrap();
    session.rib_tx = tx;
    for action in [PolicyAction::Deny, PolicyAction::Permit] {
        assert_eq!(
            answer_export_update(&mut session, Some(export_chain(action))).await,
            Ok(())
        );
        assert_eq!(session.export_policy, Some(export_chain(action)));
        assert_eq!(session.rib_backlog.len(), 1);
    }
    let (reply, mut answer) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::UpdateGracefulShutdown {
            enabled: true,
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert!(matches!(answer.try_recv(), Ok(Ok(()))));

    rx.recv().await.unwrap();
    session.flush_rib_backlog().await;
    let RibUpdate::SetPeerSessionExportPolicy { export_policy, .. } = rx.try_recv().unwrap() else {
        panic!("expected the session's report");
    };
    assert_eq!(export_policy, Some(export_chain(PolicyAction::Permit)));
}

/// The peer manager's command can reach the RIB ahead of everything the
/// session still holds, and the RIB keeps the last policy it was told. So a
/// new policy replaces the old one in every held message that names one, not
/// only in the newest: none puts the old policy back.
#[tokio::test]
async fn no_held_message_puts_an_older_export_policy_back() {
    let (mut session, _rx) = make_test_session_with_rib(65001, 65002);
    let (tx, mut rx) = mpsc::channel(1);
    tx.try_send(RibUpdate::PeerDown {
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))),
        session_id: 99,
    })
    .unwrap();
    session.rib_tx = tx;
    let old = Some(export_chain(PolicyAction::Deny));
    let new = Some(export_chain(PolicyAction::Permit));
    assert_eq!(
        answer_export_update(&mut session, old.clone()).await,
        Ok(())
    );
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session
        .execute_actions(vec![Action::SessionEstablished(Box::new(
            negotiated_session(65002, false),
        ))])
        .await;
    let named = |session: &PeerSession| {
        session
            .rib_backlog
            .iter()
            .filter_map(|(held, _)| match held {
                RibUpdate::PeerUp { export_policy, .. }
                | RibUpdate::SetPeerSessionExportPolicy { export_policy, .. } => {
                    Some(export_policy.clone())
                }
                _ => None,
            })
            .collect::<Vec<_>>()
    };
    assert_eq!(named(&session), vec![old; 2], "a report and the PeerUp");
    assert_eq!(
        answer_export_update(&mut session, new.clone()).await,
        Ok(())
    );
    assert_eq!(named(&session), vec![new.clone(); 2]);

    // The peer manager's command for `new` is ahead of both.
    let record = tokio::spawn(async move {
        let mut told = vec![new];
        while let Some(update) = rx.recv().await {
            if let RibUpdate::PeerUp { export_policy, .. }
            | RibUpdate::SetPeerSessionExportPolicy { export_policy, .. } = update
            {
                told.push(export_policy);
            }
        }
        told
    });
    session.flush_rib_backlog().await;
    drop(session);
    let told = record.await.unwrap();
    assert_eq!(told.len(), 3);
    assert!(told.iter().all(|policy| *policy == told[0]));
}

/// With the RIB gone, an export update fails explicitly and leaves the
/// session's policy unchanged, also when an earlier report is still held.
#[tokio::test]
async fn export_policy_fails_and_keeps_the_old_policy_when_the_rib_is_gone() {
    async fn update(session: &mut PeerSession) -> Result<(), PeerCommandError> {
        answer_export_update(session, None).await
    }
    let old = export_chain(PolicyAction::Deny);

    let (mut session, rx) = make_test_session_with_rib(65001, 65002);
    session.export_policy = Some(old.clone());
    drop(rx);
    assert!(matches!(
        update(&mut session).await,
        Err(PeerCommandError::CommandFailed(_))
    ));
    assert_eq!(session.export_policy, Some(old.clone()));

    let (mut session, _rx) = make_test_session_with_rib(65001, 65002);
    let (tx, rx) = mpsc::channel(1);
    tx.try_send(RibUpdate::PeerDown {
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))),
        session_id: 99,
    })
    .unwrap();
    session.rib_tx = tx;
    assert_eq!(
        answer_export_update(&mut session, Some(old.clone())).await,
        Ok(())
    );
    assert_eq!(session.rib_backlog.len(), 1, "the report is held");
    drop(rx);
    assert!(matches!(
        update(&mut session).await,
        Err(PeerCommandError::CommandFailed(_))
    ));
    assert_eq!(session.export_policy, Some(old));
    session.flush_rib_backlog().await;
    assert!(session.rib_backlog.is_empty());
}

/// An export policy that sets an IPv6 next hop rewrites the RIB route's
/// next hop before export but leaves an injected route's stored
/// `NEXT_HOP 0.0.0.0`. Toward a peer without Extended Next Hop the override
/// cannot apply, and the route must fall back to self, never send the
/// next-hop-self sentinel. This runs the real RIB export path (policy and
/// export memo) and the live session encoder.
#[tokio::test]
async fn policy_ipv6_next_hop_on_injected_self_route_falls_back_to_self_on_the_wire() {
    let (mut session, rib_rx) =
        make_test_session_with_metrics_and_identity(BgpMetrics::new(), SessionIdentity::primary(7));
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    let local_ipv4 = session.publish_export_profile().local_ipv4().unwrap();
    assert!(!local_ipv4.is_unspecified());
    let (query_tx, query_rx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new());
    let manager_task = tokio::spawn(manager.run());
    let v6: Ipv6Addr = "2001:db8::99".parse().unwrap();
    let policy = PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Permit,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications {
                set_next_hop: Some(rustbgpd_policy::NextHopAction::Specific(IpAddr::V6(v6))),
                ..Default::default()
            },
        }],
        default_action: PolicyAction::Deny,
    }]);
    let mut exports = register_export_session(&session, 7, Some(policy)).await;
    assert_ne!(next_export(&mut exports).await.end_of_rib.len(), 0);

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let (reply, injected) = oneshot::channel();
    session
        .rib_tx
        .send(RibUpdate::InjectRoute {
            route: Route {
                prefix: Prefix::V4(prefix),
                next_hop: IpAddr::V4(Ipv4Addr::UNSPECIFIED),
                link_local_next_hop: None,
                next_hop_scope: None,
                peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                attributes: AttrSet::new(vec![
                    PathAttribute::Origin(Origin::Igp),
                    PathAttribute::AsPath(AsPath { segments: vec![] }),
                    PathAttribute::NextHop(Ipv4Addr::UNSPECIFIED),
                ]),
                received_at: rustbgpd_rib::route::ReceivedAt::now(),
                origin_type: rustbgpd_rib::RouteOrigin::Local,
                peer_router_id: Ipv4Addr::UNSPECIFIED,
                is_stale: false,
                status: rustbgpd_rib::route::PathStatus::default(),
                path_id: 0,
                validation_state: rustbgpd_wire::RpkiValidation::NotFound,
                aspa_state: rustbgpd_wire::AspaValidation::Unknown,
                received_as_path: None,
                aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
            },
            reply,
        })
        .await
        .unwrap();
    injected.await.unwrap().unwrap();

    let update = next_export(&mut exports).await;
    assert_eq!(update.announce.len(), 1);
    // The policy rewrite reached the route; the stored attribute did not move.
    assert_eq!(update.announce[0].next_hop, IpAddr::V6(v6));
    session.send_route_update(update);
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    let next_hops: Vec<_> = parsed
        .attributes
        .iter()
        .filter_map(|attr| match attr {
            PathAttribute::NextHop(next_hop) => Some(*next_hop),
            _ => None,
        })
        .collect();
    assert_eq!(next_hops, vec![local_ipv4]);

    drop(session);
    drop(query_tx);
    manager_task.await.unwrap();
}

/// An eBGP session over IPv6 transport without Extended Next Hop has no local
/// IPv4 address. Through the real RIB preflight and the live encoder: a route
/// whose export policy sets an IPv4 next hop is sent with it; once the source
/// replaces it with a route the policy leaves to next-hop self, the RIB
/// refuses that route, counts it, and withdraws the advertised copy instead
/// of sending the router ID as `NEXT_HOP`.
#[tokio::test]
async fn ipv6_transport_withdraws_advertised_route_that_loses_its_ipv4_next_hop() {
    let rib_metrics = BgpMetrics::new();
    let (mut session, rib_rx) =
        make_test_session_with_metrics_and_identity(BgpMetrics::new(), SessionIdentity::primary(7));
    let listener = TcpListener::bind("[::1]:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let (client, server) = tokio::join!(TcpStream::connect(addr), listener.accept());
    let mut server = server.unwrap().0;
    session.test_install_stream(client.unwrap());
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    assert_eq!(session.publish_export_profile().local_ipv4(), None);
    let (query_tx, query_rx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, rib_metrics.clone());
    let manager_task = tokio::spawn(manager.run());

    let source = Ipv4Addr::new(10, 0, 0, 9);
    let explicit = Ipv4Addr::new(198, 51, 100, 1);
    let mut statement = retention_statement(None, PolicyAction::Permit);
    statement.match_next_hop = Some(IpAddr::V4(source));
    statement.modifications.set_next_hop = Some(rustbgpd_policy::NextHopAction::Specific(
        IpAddr::V4(explicit),
    ));
    let policy = PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Permit,
    }]);
    let mut exports = register_export_session(&session, 7, Some(policy)).await;
    assert_ne!(next_export(&mut exports).await.end_of_rib.len(), 0);
    register_test_source(&session.rib_tx, PeerId::from_ipv4(source), 0).await;

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let announce = |route: Route| RibUpdate::RoutesReceived {
        peer: PeerId::from_ipv4(source),
        session_id: 0,
        announced: vec![route],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    };
    let rejections = || {
        counter_samples(&rib_metrics, "bgp_exact_export_rejections_total")
            .into_iter()
            .filter(|(labels, _)| {
                labels["family"] == "ipv4_unicast" && labels["reason"] == "missing_ipv4_next_hop"
            })
            .map(|(_, value)| value)
            .sum::<f64>()
    };

    // The policy supplies the IPv4 next hop: sent with it.
    session
        .rib_tx
        .send(announce(make_sourced_route(source, prefix, 65009)))
        .await
        .unwrap();
    let update = next_export(&mut exports).await;
    assert_eq!(update.announce.len(), 1);
    session.send_route_update(update);
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    assert_eq!(parsed.announced.len(), 1);
    assert!(
        parsed
            .attributes
            .contains(&PathAttribute::NextHop(explicit)),
        "{:?}",
        parsed.attributes
    );
    assert_eq!(rejections(), 0.0);

    // The replacement needs next-hop self, which this session cannot give.
    let other = Ipv4Addr::new(10, 0, 0, 10);
    let mut replacement = make_sourced_route(source, prefix, 65009);
    replacement.next_hop = IpAddr::V4(other);
    replacement.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65009])],
        }),
        PathAttribute::NextHop(other),
    ]);
    session.rib_tx.send(announce(replacement)).await.unwrap();
    let update = next_export(&mut exports).await;
    assert!(update.announce.is_empty(), "{:?}", update.announce);
    assert_eq!(rejections(), 1.0);
    session.send_route_update(update);
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected UPDATE");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    assert_eq!(parsed.announced, [] as [rustbgpd_wire::Ipv4NlriEntry; 0]);
    assert_eq!(
        parsed
            .withdrawn
            .iter()
            .map(|entry| entry.prefix)
            .collect::<Vec<_>>(),
        vec![prefix]
    );

    drop(session);
    drop(query_tx);
    manager_task.await.unwrap();
}

/// LAN-2512: a policy the session accepts before it establishes is the one its
/// `PeerUp` registers. An export-policy cohort that skipped the unregistered
/// peer in the RIB therefore installs the accepted chain at registration.
#[tokio::test]
async fn export_policy_accepted_before_establishment_rides_peer_up() {
    let (mut session, mut rib_rx, _bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.export_policy = Some(export_chain(PolicyAction::Deny));
    let next = export_chain(PolicyAction::Permit);
    let (reply, accepted) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::UpdateExportPolicy {
            policy: Some(Box::new(next.clone())),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert_eq!(accepted.await.unwrap(), Ok(()));
    assert!(matches!(
        rib_rx.recv().await.unwrap(),
        RibUpdate::SetPeerSessionExportPolicy { .. }
    ));

    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session
        .execute_actions(vec![Action::SessionEstablished(Box::new(
            negotiated_session(65002, false),
        ))])
        .await;
    let RibUpdate::PeerUp { export_policy, .. } =
        recv_peer_up_after_export_context(&mut rib_rx).await
    else {
        unreachable!("the helper returns PeerUp");
    };
    assert_eq!(export_policy, Some(next));
}

/// A `PeerUp` still waiting for room would register the policy it was built
/// with, after the peer manager's own command has passed it. It takes the
/// new policy while it waits.
#[tokio::test]
async fn a_waiting_peer_up_takes_a_restored_export_policy() {
    let (mut session, _rx) = make_test_session_with_rib(65001, 65002);
    session.export_policy = Some(export_chain(PolicyAction::Deny));
    let (tx, mut rx) = mpsc::channel(1);
    tx.try_send(RibUpdate::PeerDown {
        peer: PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(192, 0, 2, 99))),
        session_id: 99,
    })
    .unwrap();
    session.rib_tx = tx;
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session
        .execute_actions(vec![Action::SessionEstablished(Box::new(
            negotiated_session(65002, false),
        ))])
        .await;
    let held = session.rib_backlog.len();
    let restored = Some(export_chain(PolicyAction::Permit));
    assert_eq!(
        answer_export_update(&mut session, restored.clone()).await,
        Ok(())
    );
    assert_eq!(session.rib_backlog.len(), held, "no second message");

    let (registered, peer_up) = oneshot::channel();
    tokio::spawn(async move {
        let mut registered = Some(registered);
        while let Some(update) = rx.recv().await {
            if let RibUpdate::PeerUp { export_policy, .. } = update {
                let _ = registered.take().expect("one PeerUp").send(export_policy);
            }
        }
    });
    session.flush_rib_backlog().await;
    assert_eq!(peer_up.await.unwrap(), restored);
}

/// A dynamic neighbor gets its RIB handle only once its OPEN validates. An
/// export-policy update while the connection waits for OPEN names no handle
/// and allocates none; the session allocates at establishment.
#[tokio::test]
async fn an_export_policy_update_before_open_allocates_no_handle() {
    let (mut session, mut rib_rx, _bmp_rx) = make_test_session_with_rib_and_bmp(65001, 65002);
    session.config.rib_peer = crate::RibPeerSlot::allocate_after_open();
    let (reply, accepted) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::UpdateExportPolicy {
            policy: Some(Box::new(export_chain(PolicyAction::Permit))),
            ticket: crate::CommandTicket::default(),
            reply,
        })
        .await;
    assert_eq!(accepted.await.unwrap(), Ok(()));
    let RibUpdate::SetPeerSessionExportPolicy { peer, .. } = rib_rx.recv().await.unwrap() else {
        panic!("expected the accepting session's policy update");
    };
    assert_eq!(peer, PeerId::UNASSIGNED);
    assert_eq!(session.config.rib_peer.get(), None, "nothing allocated");

    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session
        .execute_actions(vec![Action::SessionEstablished(Box::new(
            negotiated_session(65002, false),
        ))])
        .await;
    let RibUpdate::PeerUp { peer, .. } = recv_peer_up_after_export_context(&mut rib_rx).await
    else {
        unreachable!("the helper returns PeerUp");
    };
    let allocated = session
        .config
        .rib_peer
        .get()
        .expect("allocated at establishment");
    assert_eq!(peer, allocated);
    assert!(allocated.is_live());
    assert_ne!(allocated, PeerId::from_addr(session.peer_ip));
    assert!(allocated.release());
}

/// A policy update whose caller gave up changes nothing when the session
/// reaches it. One the session takes is claimed first, so
/// its caller can no longer withdraw it.
#[tokio::test]
async fn a_withdrawn_policy_update_changes_no_policy() {
    use crate::handle::ImportPolicyInstall;

    let (mut session, _commands, mut rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let chain = || Some(Box::new(export_chain(PolicyAction::Deny)));
    for import in [true, false] {
        for withdrawn in [true, false] {
            let ticket = crate::CommandTicket::default();
            assert!(!withdrawn || ticket.claim());
            let (reply, answer) = oneshot::channel();
            let command = if import {
                PeerCommand::UpdateImportPolicy {
                    policy: chain(),
                    limits: None,
                    install: ImportPolicyInstall::Change,
                    ticket: ticket.clone(),
                    reply,
                }
            } else {
                PeerCommand::UpdateExportPolicy {
                    policy: chain(),
                    ticket: ticket.clone(),
                    reply,
                }
            };
            let _ = session.handle_command(command).await;
            assert!(!ticket.claim(), "import={import}");
            assert_eq!(answer.await.ok(), (!withdrawn).then_some(Ok(())));
            let installed = if import {
                &session.import_policy
            } else {
                &session.export_policy
            };
            assert_eq!(installed.is_some(), !withdrawn, "import={import}");
            assert_eq!(
                rib_rx.try_recv().is_ok(),
                !import && !withdrawn,
                "only an installed export chain is reported"
            );
        }
    }
}
