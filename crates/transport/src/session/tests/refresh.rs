use super::*;

/// A `FlowSpec` rule announced again during a refresh is current. Left
/// marked stale it would leave the prefix count at the end of the refresh,
/// although the RIB still holds it.
#[tokio::test]
async fn a_flowspec_rule_replayed_in_a_refresh_is_no_longer_stale() {
    let family = (Afi::Ipv4, Safi::FlowSpec);
    let mut reach = empty_nonunicast_reach(family.0, family.1, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    reach.flowspec_announced = vec![FlowSpecRule {
        components: vec![FlowSpecComponent::IpProtocol(vec![NumericMatch {
            end_of_list: true,
            and_bit: false,
            lt: false,
            gt: false,
            eq: true,
            value: 6,
        }])],
    }];
    let update = nonunicast_update(nonunicast_accepted_attrs(), reach, None, false);
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![family];
    install_test_negotiated_session(&mut session, negotiated);
    session.process_update(update.clone()).await;
    session.begin_refresh_accounting(family.0, family.1);
    assert_eq!(session.refresh_accounting_stale_count(family), Some(1));
    session.process_update(update).await;
    assert_eq!(session.refresh_accounting_stale_count(family), Some(0));
    session.end_refresh_accounting(family.0, family.1);
    assert_eq!(session.known_prefix_count(), 1);
}

#[tokio::test]
async fn enhanced_refresh_markers_follow_gr_end_of_rib_gate_per_family() {
    let families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];

    let (mut plain, mut plain_rib) = make_test_session_with_rib(65001, 65002);
    install_enhanced_refresh_session(&mut plain, families.clone(), false);
    buffer_route_refresh(
        &mut plain,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::BoRR,
    );
    plain.process_read_buffer().await;
    assert!(matches!(
        plain_rib.try_recv(),
        Ok(RibUpdate::BeginRouteRefresh {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            ..
        })
    ));
    assert!(
        plain.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)),
        "a non-GR peer may begin ERR before any End-of-RIB"
    );

    let (mut gr, mut gr_rib) = make_test_session_with_rib(65001, 65002);
    install_enhanced_refresh_session(&mut gr, families, true);
    buffer_route_refresh(&mut gr, Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::BoRR);
    gr.process_read_buffer().await;
    assert!(gr_rib.try_recv().is_err());
    assert_eq!(gr.refresh_accounting_window_count(), 0);

    // An empty UPDATE completes only IPv4 unicast GR replay.
    gr.process_update(UpdateMessage::build(
        &[],
        &[],
        &[],
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
    .await;
    assert!(matches!(
        gr_rib.try_recv(),
        Ok(RibUpdate::EndOfRib {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            ..
        })
    ));
    buffer_route_refresh(&mut gr, Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::BoRR);
    buffer_route_refresh(&mut gr, Afi::Ipv6, Safi::Unicast, RouteRefreshSubtype::BoRR);
    gr.process_read_buffer().await;
    assert!(matches!(
        gr_rib.try_recv(),
        Ok(RibUpdate::BeginRouteRefresh {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            ..
        })
    ));
    assert!(gr_rib.try_recv().is_err(), "IPv6 BoRR must remain gated");
    assert!(gr.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)));
    assert!(!gr.refresh_accounting_has_window((Afi::Ipv6, Safi::Unicast)));
}

#[tokio::test]
async fn enhanced_refresh_sweeps_every_counted_family_with_typed_identity() {
    let mut session = make_test_session(65001, 65002);
    let unicast = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    session.remember_known_path(unicast, 7);
    let flowspec = rustbgpd_rib::FlowSpecKey {
        afi: Afi::Ipv4,
        rd: None,
        rule: FlowSpecRule {
            components: vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(
                Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
            ))],
        },
    };
    session.known_flowspec.insert(flowspec);
    let evpn = rustbgpd_wire::EvpnRouteKey::Imet {
        rd: RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 1]),
        ethernet_tag: rustbgpd_wire::EthernetTagId(100),
        originator_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
    };
    session.known_evpn.insert(evpn);
    let bgpls = make_bgpls_route(1).key();
    session.known_bgpls[bgpls.family as usize].insert(bgpls);
    session.known_vpn.insert(make_vpn_rib_route(100).key());
    session
        .known_labeled
        .insert(make_labeled_rib_route(200).key());
    session.known_rtc.insert(make_rtc_rib_route(300).key());
    let families = [
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv4, Safi::FlowSpec),
        (Afi::L2Vpn, Safi::Evpn),
        (Afi::BgpLs, Safi::BgpLs),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
        (Afi::Ipv4, Safi::RtConstrain),
    ];
    assert_eq!(session.known_prefix_count(), families.len());
    for family in families {
        session.begin_refresh_accounting(family.0, family.1);
        assert_eq!(session.refresh_accounting_stale_count(family), Some(1));
        assert_eq!(
            session.known_prefix_count(),
            families.len(),
            "BoRR snapshots must not change live max-prefix accounting"
        );
    }
    for family in families {
        session.end_refresh_accounting(family.0, family.1);
    }
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.refresh_accounting_window_count(), 0);
}

#[tokio::test]
async fn duplicate_borr_resnapshots_routes_replayed_in_the_prior_window() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    install_enhanced_refresh_session(&mut session, vec![(Afi::Ipv4, Safi::Unicast)], false);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    session.remember_known_path(Prefix::V4(prefix), 0);

    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::BoRR,
    );
    session.process_read_buffer().await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::BeginRouteRefresh { .. })
    ));
    session
        .process_update(ipv4_announce(prefix, 0, false))
        .await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::RoutesReceived { .. })
    ));
    assert_eq!(
        session.refresh_accounting_stale_count((Afi::Ipv4, Safi::Unicast)),
        Some(0)
    );

    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::BoRR,
    );
    session.process_read_buffer().await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::BeginRouteRefresh { .. })
    ));
    assert_eq!(
        session.refresh_accounting_stale_count((Afi::Ipv4, Safi::Unicast)),
        Some(1),
        "duplicate BoRR must snapshot the route that the first replay made current"
    );

    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::EoRR,
    );
    session.process_read_buffer().await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::EndRouteRefresh { .. })
    ));
    assert_eq!(session.known_prefix_count(), 0);
}

/// Mutant: snapshotting plain ERR state as `(prefix, path_id)` identities fails
/// to retire the omitted compact prefix at `EoRR`, leaving the count at two.
#[tokio::test]
async fn eorr_reconciles_omitted_prefix_before_later_max_prefix_check() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    install_enhanced_refresh_session(&mut session, vec![(Afi::Ipv4, Safi::Unicast)], false);
    session.config.max_prefixes = Some(2);
    let replayed = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let omitted = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    session.remember_known_path(Prefix::V4(replayed), 0);
    session.remember_known_path(Prefix::V4(omitted), 0);

    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::BoRR,
    );
    session.process_read_buffer().await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::BeginRouteRefresh { .. })
    ));
    session
        .process_update(ipv4_announce(replayed, 0, false))
        .await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::RoutesReceived { .. })
    ));
    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::EoRR,
    );
    session.process_read_buffer().await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::EndRouteRefresh { .. })
    ));
    assert_eq!(session.known_prefix_count(), 1);

    let later = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    session.process_update(ipv4_announce(later, 0, false)).await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::RoutesReceived { .. })
    ));
    assert_eq!(session.known_prefix_count(), 2);
}

/// Mutant: collapsing Add-Path ERR state to a plain prefix makes replay of
/// valid path ID zero preserve the omitted path ID two as well.
#[tokio::test]
async fn add_path_partial_replay_sweeps_only_omitted_identity_and_keeps_prefix_count() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    negotiated
        .add_path_families
        .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Both);
    install_test_negotiated_session(&mut session, negotiated);
    enter_test_fsm_established(&mut session);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    session.remember_known_path(Prefix::V4(prefix), 0);
    session.remember_known_path(Prefix::V4(prefix), 2);
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    session.process_update(ipv4_announce(prefix, 0, true)).await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::RoutesReceived { .. })
    ));
    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::EoRR,
    );
    session.process_read_buffer().await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::EndRouteRefresh { .. })
    ));
    assert!(session.known_paths.contains(&(Prefix::V4(prefix), 0)));
    assert!(!session.known_paths.contains(&(Prefix::V4(prefix), 2)));
    assert_eq!(session.known_prefix_count(), 1);
}

#[tokio::test]
async fn import_policy_denial_retires_refresh_stale_identity() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    session.install_import_policy(Some(PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }])));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    session.remember_known_path(Prefix::V4(prefix), 0);
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    session
        .process_update(ipv4_announce(prefix, 0, false))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("denied replacement must emit a withdrawal")
    else {
        panic!("expected RoutesReceived");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
    assert_eq!(
        session.refresh_accounting_stale_count((Afi::Ipv4, Safi::Unicast)),
        Some(0)
    );
    session.end_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    assert_eq!(session.known_prefix_count(), 0);
}

#[tokio::test]
async fn ordinary_withdrawal_retires_refresh_stale_identity() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    session.remember_known_path(Prefix::V4(prefix), 0);
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);

    session
        .process_update(ipv4_withdraw(prefix, 0, false))
        .await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::RoutesReceived { .. })
    ));
    assert_eq!(
        session.refresh_accounting_stale_count((Afi::Ipv4, Safi::Unicast)),
        Some(0)
    );
    session.end_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    assert_eq!(session.known_prefix_count(), 0);
}

/// Mutant: sweeping before a timed-out RIB boundary is accepted removes the
/// compact plain prefix despite the closed channel and makes the count zero.
#[tokio::test(start_paused = true)]
async fn closed_rib_timeout_preserves_refresh_window_and_live_count() {
    let mut session = make_test_session(65001, 65002);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    session.remember_known_path(prefix, 0);
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);

    tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
    assert_eq!(session.expire_refresh_accounting_windows(), Err(()));
    assert!(session.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)));
    assert_eq!(session.known_prefix_count(), 1);
    assert!(
        session.refresh_accounting_timer.is_none(),
        "a closed RIB must not spin a past-due timer"
    );
}

/// Mutant: using one untyped unicast ERR snapshot either leaves the plain IPv4
/// prefix or mishandles Add-Path ID zero when the staggered windows expire.
#[tokio::test(start_paused = true)]
async fn staggered_refresh_timeouts_sweep_only_due_family_and_rearm() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    negotiated
        .add_path_families
        .insert((Afi::Ipv6, Safi::Unicast), AddPathMode::Receive);
    install_test_negotiated_session(&mut session, negotiated);
    let v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    let v6 = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128));
    session.remember_known_path(v4, 0);
    session.remember_known_path(v6, 0);
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    tokio::time::advance(Duration::from_secs(1)).await;
    session.begin_refresh_accounting(Afi::Ipv6, Safi::Unicast);

    tokio::time::advance(
        rustbgpd_rib::ERR_REFRESH_TIMEOUT
            .checked_sub(Duration::from_secs(1))
            .unwrap(),
    )
    .await;
    session.expire_refresh_accounting_windows().unwrap();
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::RouteRefreshTimeout {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            ..
        })
    ));
    assert!(!session.known_plain_prefixes.contains(&v4));
    assert!(session.known_paths.contains(&(v6, 0)));
    assert!(!session.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)));
    assert!(session.refresh_accounting_has_window((Afi::Ipv6, Safi::Unicast)));
    assert!(session.refresh_accounting_timer.is_some());

    tokio::time::advance(Duration::from_secs(1)).await;
    session.expire_refresh_accounting_windows().unwrap();
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::RouteRefreshTimeout {
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
            ..
        })
    ));
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.refresh_accounting_window_count(), 0);
}

#[tokio::test(start_paused = true)]
async fn quiet_run_loop_expires_refresh_accounting() {
    let (mut session, cmd_tx, mut rib_rx) = make_test_session_with_channels(65001, 65002, 8);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    session.remember_known_path(prefix, 0);
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    let task = tokio::spawn(async move {
        session.run().await.unwrap();
    });

    tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
    assert!(matches!(
        rib_rx.recv().await,
        Some(RibUpdate::RouteRefreshTimeout {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            ..
        })
    ));
    let (reply, state) = oneshot::channel();
    cmd_tx
        .send(PeerCommand::QueryState { reply })
        .await
        .unwrap();
    assert_eq!(state.await.unwrap().prefix_count, 0);
    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    task.await.unwrap();
}

/// Mutant: applying the buffered UPDATE before the ordered timeout boundary
/// leaves the stale compact prefix present after the task completes.
#[tokio::test(start_paused = true)]
async fn refresh_timeout_precedes_next_buffered_update_after_rib_backpressure() {
    let (mut session, _cmd_tx, mut rib_rx) = make_test_session_with_channels(65001, 65002, 1);
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    enter_test_fsm_established(&mut session);
    let stale = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let first = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let second = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    session.remember_known_path(Prefix::V4(stale), 0);
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    session
        .rib_tx
        .try_send(RibUpdate::BeginRouteRefresh {
            peer: PeerId::from_addr(session.peer_ip),
            session_id: session.session_identity.id,
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        })
        .unwrap();
    for update in [
        ipv4_announce(first, 0, false),
        ipv4_announce(second, 0, false),
    ] {
        let encoded = rustbgpd_wire::encode_message(&Message::Update(update)).unwrap();
        session.read_buf.buf.extend_from_slice(&encoded);
    }
    let task = tokio::spawn(async move {
        session.process_read_buffer().await;
        deliver_held_rib_messages(&mut session).await;
        session
    });
    tokio::task::yield_now().await;
    assert!(
        !task.is_finished(),
        "the first UPDATE must be held for the full RIB channel"
    );

    tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
    assert!(matches!(
        rib_rx.recv().await,
        Some(RibUpdate::BeginRouteRefresh { .. })
    ));
    assert!(matches!(
        rib_rx.recv().await,
        Some(RibUpdate::RoutesReceived { ref announced, .. })
            if announced.iter().any(|route| route.prefix == Prefix::V4(first))
    ));
    assert!(matches!(
        rib_rx.recv().await,
        Some(RibUpdate::RouteRefreshTimeout {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            ..
        })
    ));
    assert!(matches!(
        rib_rx.recv().await,
        Some(RibUpdate::RoutesReceived { ref announced, .. })
            if announced.iter().any(|route| route.prefix == Prefix::V4(second))
    ));
    let session = task.await.unwrap();
    assert!(!session.known_plain_prefixes.contains(&Prefix::V4(stale)));
    assert_eq!(session.known_prefix_count(), 2);
}

#[tokio::test]
async fn full_rib_channel_delays_marker_accounting_mutation_until_acceptance() {
    let (mut session, _cmd_tx, mut rib_rx) = make_test_session_with_channels(65001, 65002, 1);
    install_enhanced_refresh_session(&mut session, vec![(Afi::Ipv4, Safi::Unicast)], false);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    session.remember_known_path(prefix, 0);
    session
        .rib_tx
        .try_send(RibUpdate::BeginRouteRefresh {
            peer: PeerId::from_addr(session.peer_ip),
            session_id: session.session_identity.id,
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        })
        .unwrap();
    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::BoRR,
    );
    session.process_read_buffer().await;
    assert_eq!(
        session.rib_backlog.len(),
        1,
        "BoRR must wait for the full channel"
    );
    assert_eq!(
        session.refresh_accounting_window_count(),
        0,
        "BoRR must not open local accounting before RIB acceptance"
    );
    assert!(matches!(
        rib_rx.recv().await,
        Some(RibUpdate::BeginRouteRefresh { afi: Afi::Ipv6, .. })
    ));
    deliver_held_rib_messages(&mut session).await;
    assert!(session.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)));
    assert!(matches!(
        rib_rx.recv().await,
        Some(RibUpdate::BeginRouteRefresh { afi: Afi::Ipv4, .. })
    ));

    session
        .rib_tx
        .try_send(RibUpdate::BeginRouteRefresh {
            peer: PeerId::from_addr(session.peer_ip),
            session_id: session.session_identity.id,
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        })
        .unwrap();
    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::EoRR,
    );
    session.process_read_buffer().await;
    assert_eq!(
        session.rib_backlog.len(),
        1,
        "EoRR must wait for the full channel"
    );
    assert!(session.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)));
    assert_eq!(
        session.known_prefix_count(),
        1,
        "EoRR must not sweep local accounting before RIB acceptance"
    );
    assert!(matches!(
        rib_rx.recv().await,
        Some(RibUpdate::BeginRouteRefresh { .. })
    ));
    deliver_held_rib_messages(&mut session).await;
    assert_eq!(session.refresh_accounting_window_count(), 0);
    assert_eq!(session.known_prefix_count(), 0);
    assert!(matches!(
        rib_rx.recv().await,
        Some(RibUpdate::EndRouteRefresh { .. })
    ));
}

/// A `BoRR` held behind a full RIB channel replaces the family's open window
/// once admitted. The old window's deadline passing meanwhile must not time
/// the new refresh out: the refresh-accounting timer waits while input is
/// parked, as the check before each buffered PDU always has.
/// Mutation-red: polling that timer while parked queues a
/// `RouteRefreshTimeout` behind the held `BoRR`, ending the new refresh at once.
#[tokio::test(start_paused = true)]
async fn held_borr_is_not_timed_out_by_the_window_it_replaces() {
    let (mut session, _cmd_tx, mut rib_rx) = make_test_session_with_channels(65001, 65002, 1);
    install_enhanced_refresh_session(&mut session, vec![(Afi::Ipv4, Safi::Unicast)], false);
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    session
        .rib_tx
        .try_send(placeholder_routes_received())
        .unwrap();
    tokio::time::advance(
        rustbgpd_rib::ERR_REFRESH_TIMEOUT
            .checked_sub(Duration::from_secs(1))
            .unwrap(),
    )
    .await;
    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::BoRR,
    );
    session.process_read_buffer().await;
    assert_eq!(
        session.rib_backlog.len(),
        1,
        "BoRR must wait for the full channel"
    );
    {
        let run = session.run();
        let steps = async {
            // The old window's deadline passes while the BoRR is held.
            tokio::time::sleep(Duration::from_secs(2)).await;
            assert!(matches!(
                rib_rx.recv().await,
                Some(RibUpdate::RoutesReceived { .. })
            ));
            assert!(matches!(
                rib_rx.recv().await,
                Some(RibUpdate::BeginRouteRefresh { .. })
            ));
            tokio::time::sleep(Duration::from_secs(1)).await;
            assert!(
                rib_rx.try_recv().is_err(),
                "the replaced window must not time the new refresh out"
            );
        };
        tokio::select! {
            result = run => panic!("run() ended: {result:?}"),
            () = steps => {}
        }
    }
    assert!(session.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)));
}

#[tokio::test]
async fn refresh_stale_routes_remain_conservatively_counted_until_boundary() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    session.config.max_prefixes = Some(1);
    let stale = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    session.remember_known_path(Prefix::V4(stale), 0);
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    let new = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    session.process_update(ipv4_announce(new, 0, false)).await;
    let post_overflow: Vec<_> = std::iter::from_fn(|| rib_rx.try_recv().ok()).collect();
    assert!(
        post_overflow
            .iter()
            .all(|update| !matches!(update, RibUpdate::RoutesReceived { .. })),
        "a new route at the exact cap must not receive transient ERR headroom"
    );
    assert!(
        post_overflow
            .iter()
            .any(|update| matches!(update, RibUpdate::PeerDown { .. })),
        "the overflow must deregister the established peer"
    );
    assert!(
        session.read_half.is_none(),
        "the stale route must still count, so the new prefix drives Cease teardown"
    );
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.refresh_accounting_window_count(), 0);
}

#[tokio::test]
async fn failed_refresh_marker_sends_never_mutate_local_accounting_window() {
    let mut session = make_test_session(65001, 65002);
    install_enhanced_refresh_session(&mut session, vec![(Afi::Ipv4, Safi::Unicast)], false);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    session.remember_known_path(prefix, 0);
    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::BoRR,
    );
    session.process_read_buffer().await;
    assert_eq!(session.refresh_accounting_window_count(), 0);

    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::EoRR,
    );
    session.process_read_buffer().await;
    assert!(session.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)));
    assert_eq!(session.known_prefix_count(), 1);
}

#[tokio::test]
async fn stray_eorr_is_a_local_noop_after_ordered_rib_acceptance() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    install_enhanced_refresh_session(&mut session, vec![(Afi::Ipv4, Safi::Unicast)], false);
    while rib_rx.try_recv().is_ok() {}
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24));
    session.remember_known_path(prefix, 0);

    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::EoRR,
    );
    session.process_read_buffer().await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::EndRouteRefresh {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            ..
        })
    ));
    assert_eq!(session.refresh_accounting_window_count(), 0);
    assert_eq!(session.known_prefix_count(), 1);
    assert!(session.read_half.is_some());
}

/// Regression: `SessionDown` must clear `FlowSpec` and `EVPN` alongside unicast
/// accounting; otherwise reconnect inherits stale counts and can trip a false
/// max-prefix violation. Mutant: omitting either plain or Add-Path storage from
/// `clear_known_routes` leaves the corresponding assertion non-empty.
#[tokio::test]
async fn session_down_clears_all_known_sets() {
    let mut session = make_test_session(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    negotiated
        .add_path_families
        .insert((Afi::Ipv6, Safi::Unicast), AddPathMode::Receive);
    negotiated.peer_gr_capable = true;
    negotiated
        .peer_capabilities
        .push(Capability::GracefulRestart {
            restart_state: false,
            notification: false,
            restart_time: 120,
            families: vec![],
        });
    install_test_negotiated_session(&mut session, negotiated);
    session.config.peer.graceful_restart = true;
    session.established_at = Some(tokio::time::Instant::now());
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    session.remember_known_path(prefix, 0);
    let add_path_prefix = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128));
    session.remember_known_path(add_path_prefix, 0);
    let fs_prefix =
        rustbgpd_wire::FlowSpecPrefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, 0, 0), 24));
    session.known_flowspec.insert(rustbgpd_rib::FlowSpecKey {
        afi: Afi::Ipv4,
        rd: None,
        rule: rustbgpd_wire::FlowSpecRule {
            components: vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
                fs_prefix,
            )],
        },
    });
    let evpn_key = rustbgpd_wire::EvpnRouteKey::Imet {
        rd: rustbgpd_wire::RouteDistinguisher([0, 0, 0xFD, 0xE8, 0, 0, 0, 1]),
        ethernet_tag: rustbgpd_wire::EthernetTagId(100),
        originator_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
    };
    session.known_evpn.insert(evpn_key);
    session
        .received_eor_families
        .insert((Afi::Ipv4, Safi::Unicast));
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    assert!(session.known_prefix_count() >= 3);
    session.execute_actions(vec![Action::SessionDown]).await;
    assert!(
        session.known_plain_prefixes.is_empty(),
        "known_plain_prefixes must clear"
    );
    assert!(session.known_paths.is_empty(), "known_paths must clear");
    assert!(
        session.known_prefix_refcounts.is_empty(),
        "known_prefix_refcounts must clear"
    );
    assert!(
        session.known_flowspec.is_empty(),
        "known_flowspec must clear"
    );
    assert!(session.known_evpn.is_empty(), "known_evpn must clear");
    assert!(session.received_eor_families.is_empty());
    assert_eq!(session.refresh_accounting_window_count(), 0);
    assert!(session.refresh_accounting_timer.is_none());
    assert_eq!(session.known_prefix_count(), 0);
}

#[tokio::test]
async fn session_down_releases_route_table_capacity() {
    const ROUTES: u32 = 100_000;
    let mut session = make_test_session(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    negotiated
        .add_path_families
        .insert((Afi::Ipv6, Safi::Unicast), AddPathMode::Receive);
    install_test_negotiated_session(&mut session, negotiated.clone());
    session.established_at = Some(tokio::time::Instant::now());

    // Populate 100,000 plain unicast routes and verify SessionDown releases capacity.
    let prefixes: Vec<Prefix> = (0..ROUTES)
        .map(|i| Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a00_0000u32 + i), 32)))
        .collect();
    for &p in &prefixes {
        session.remember_known_path(p, 0);
    }
    assert!(session.known_plain_prefixes.capacity() >= ROUTES as usize);
    session.execute_actions(vec![Action::SessionDown]).await;
    assert_eq!(
        session.known_plain_prefixes.capacity(),
        0,
        "known_plain_prefixes must release capacity on SessionDown"
    );

    // Reconnect and populate every remaining route-accounting collection, then
    // verify SessionDown releases capacity on every one.
    install_test_negotiated_session(&mut session, negotiated);
    session.established_at = Some(tokio::time::Instant::now());
    session.remember_known_path(prefixes[0], 0);
    let v6 = Prefix::V6(Ipv6Prefix::new(Ipv6Addr::LOCALHOST, 128));
    session.remember_known_path(v6, 7);
    session.remember_rejected_path(prefixes[0], 0);
    session.remember_rejected_path(v6, 9);
    session.known_flowspec.insert(rustbgpd_rib::FlowSpecKey {
        afi: Afi::Ipv4,
        rd: None,
        rule: FlowSpecRule {
            components: vec![FlowSpecComponent::DestinationPrefix(FlowSpecPrefix::V4(
                Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
            ))],
        },
    });
    session
        .known_evpn
        .insert(rustbgpd_wire::EvpnRouteKey::Imet {
            rd: RouteDistinguisher([0, 0, 0xfd, 0xe8, 0, 0, 0, 1]),
            ethernet_tag: rustbgpd_wire::EthernetTagId(100),
            originator_ip: IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)),
        });
    let bgpls = make_bgpls_route(1).key();
    session.known_bgpls[0].insert(bgpls.clone());
    session.known_bgpls[1].insert(bgpls);
    let vpn_key = make_vpn_rib_route(100).key();
    session.vpn_counts.add(Afi::Ipv4, Some(vpn_key.nlri_key));
    session.known_vpn.insert(vpn_key);
    let labeled_key = make_labeled_rib_route(200).key();
    session
        .labeled_counts
        .add(Afi::Ipv4, Some(labeled_key.prefix));
    session.known_labeled.insert(labeled_key);
    session.known_rtc.insert(make_rtc_rib_route(300).key());
    session
        .received_eor_families
        .insert((Afi::Ipv4, Safi::Unicast));
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);

    session.execute_actions(vec![Action::SessionDown]).await;

    assert_eq!(session.known_plain_prefixes.capacity(), 0);
    assert_eq!(session.known_paths.capacity(), 0);
    assert_eq!(session.known_prefix_refcounts.capacity(), 0);
    assert_eq!(session.rejected_plain_prefixes.capacity(), 0);
    assert_eq!(session.rejected_paths.capacity(), 0);
    assert_eq!(session.rejected_prefix_refcounts.capacity(), 0);
    assert_eq!(session.known_flowspec.capacity(), 0);
    assert_eq!(session.known_evpn.capacity(), 0);
    assert_eq!(session.known_bgpls[0].capacity(), 0);
    assert_eq!(session.known_bgpls[1].capacity(), 0);
    assert_eq!(session.known_vpn.capacity(), 0);
    assert_eq!(session.known_labeled.capacity(), 0);
    assert_eq!(session.known_rtc.capacity(), 0);
    assert_eq!(session.vpn_counts.capacity(), 0);
    assert_eq!(session.labeled_counts.capacity(), 0);
    assert_eq!(session.received_eor_families.capacity(), 0);
    assert_eq!(session.refresh_accounting_capacity(), 0);
}

/// `OutboundRouteUpdate::request_refresh_all_negotiated` (the RIB
/// manager's failover-driven inbound recovery) emits a plain RFC 2918
/// ROUTE-REFRESH request on the wire for EVERY negotiated family when
/// the peer negotiated the capability. The family set is the session
/// task's `negotiated_families` — deliberately NOT the sendable subset
/// the manager sees in `PeerUp`: here IPv6 unicast stands in for a
/// family negotiated for receive but pruned from the sendable set (no
/// usable local IPv6 next-hop), and it MUST still be refreshed.
#[tokio::test]
async fn send_route_update_emits_route_refresh_requests_for_all_negotiated_families() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));
    session.send_route_update(OutboundRouteUpdate {
        announce_rules: Arc::default(),
        announce_rule_exclusion: None,
        credit: None,
        latch: None,
        shared_withdraw: SharedWithdrawals::default(),
        exempt_announce: 0,
        replay: None,
        exact_export_snapshot: None,
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: vec![].into(),
        withdraw: vec![],
        end_of_rib: vec![],
        refresh_markers: vec![],
        next_hop_override: vec![].into(),
        flowspec_announce: vec![],
        flowspec_withdraw: vec![],
        evpn_announce: vec![].into(),
        evpn_withdraw: vec![],
        bgpls_announce: vec![],
        bgpls_withdraw: vec![],
        vpn_announce: vec![].into(),
        labeled_announce: vec![],
        rtc_announce: vec![],
        vpn_withdraw: vec![],
        labeled_withdraw: vec![],
        rtc_withdraw: vec![],
        request_refresh_all_negotiated: true,
        shared_group_encode: None,
    });
    let mut refreshed = Vec::new();
    for _ in 0..2 {
        let Message::RouteRefresh(rr) = read_single_bgp_message(&mut server).await else {
            panic!("expected ROUTE-REFRESH request");
        };
        assert_eq!(
            rr.subtype_raw, 0,
            "manager-initiated refresh must be a plain RFC 2918 request"
        );
        refreshed.push((rr.afi_raw, rr.safi_raw));
    }
    assert!(
        refreshed.contains(&(Afi::Ipv4 as u16, Safi::Unicast as u8)),
        "IPv4 unicast (negotiated) must be refreshed, got {refreshed:?}"
    );
    assert!(
        refreshed.contains(&(Afi::Ipv6 as u16, Safi::Unicast as u8)),
        "IPv6 unicast (negotiated but not necessarily sendable) must be \
         refreshed, got {refreshed:?}"
    );
}

/// Without the negotiated Route Refresh capability the request is
/// skipped (warned, not sent) — the rest of the update still goes out.
#[tokio::test]
async fn send_route_update_skips_route_refresh_request_without_capability() {
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    let negotiated = negotiated_session(65002, false);
    assert!(!negotiated.peer_route_refresh);
    session.negotiated = Some(Arc::new(negotiated));
    session.send_route_update(OutboundRouteUpdate {
        announce_rules: Arc::default(),
        announce_rule_exclusion: None,
        credit: None,
        latch: None,
        shared_withdraw: SharedWithdrawals::default(),
        exempt_announce: 0,
        replay: None,
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce_source_exclusion: None,
        otc_blocked: vec![],
        announce: vec![].into(),
        withdraw: vec![],
        end_of_rib: vec![(Afi::Ipv4, Safi::Unicast)],
        refresh_markers: vec![],
        next_hop_override: vec![].into(),
        flowspec_announce: vec![],
        flowspec_withdraw: vec![],
        evpn_announce: vec![].into(),
        evpn_withdraw: vec![],
        bgpls_announce: vec![],
        bgpls_withdraw: vec![],
        vpn_announce: vec![].into(),
        labeled_announce: vec![],
        rtc_announce: vec![],
        vpn_withdraw: vec![],
        labeled_withdraw: vec![],
        rtc_withdraw: vec![],
        request_refresh_all_negotiated: true,
        shared_group_encode: None,
    });
    // The first wire message must be the EoR UPDATE — no ROUTE-REFRESH
    // was emitted ahead of it.
    let Message::Update(msg) = read_single_bgp_message(&mut server).await else {
        panic!("expected the EoR UPDATE, not a ROUTE-REFRESH");
    };
    let parsed = msg.parse(true, false, &[]).unwrap();
    assert_eq!(parsed.announced.len(), 0);
    assert_eq!(parsed.withdrawn.len(), 0);
}

/// Plain ROUTE-REFRESH requests dequeued from the session's RIB channel,
/// as `(family, queued flag)` in arrival order.
fn drain_refresh_requests(
    rib_rx: &mut mpsc::Receiver<RibUpdate>,
) -> Vec<((Afi, Safi), Arc<std::sync::atomic::AtomicBool>)> {
    let mut requests = Vec::new();
    while let Ok(update) = rib_rx.try_recv() {
        if let RibUpdate::RouteRefreshRequest {
            afi, safi, queued, ..
        } = update
        {
            requests.push(((afi, safi), queued));
        }
    }
    requests
}

fn buffer_plain_refreshes(session: &mut PeerSession, afi: Afi, safi: Safi, count: usize) {
    for _ in 0..count {
        buffer_route_refresh(session, afi, safi, RouteRefreshSubtype::Normal);
    }
}

fn route_refresh_messages_received(session: &PeerSession) -> f64 {
    counter_samples(&session.metrics, "bgp_messages_received_total")
        .into_iter()
        .filter(|(labels, _)| labels.get("type").map(String::as_str) == Some("route_refresh"))
        .map(|(_, value)| value)
        .sum()
}

#[tokio::test]
async fn rfc_rule_refresh_ignores_unknown_and_unadvertised_families() {
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    install_enhanced_refresh_session(&mut session, vec![v4], false);
    for afi in [2_u16, u16::MAX] {
        buffer_plain_refreshes(&mut session, v4.0, v4.1, 1);
        session.read_buf.buf[19..21].copy_from_slice(&afi.to_be_bytes());
        session.process_read_buffer().await;
        assert!(session.read_buf.buf.is_empty());
        assert_eq!(session.fsm.state(), SessionState::Established);
        assert!(
            matches!(rib_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "AFI {afi} must not request a replay"
        );
    }

    buffer_plain_refreshes(&mut session, v4.0, v4.1, 1);
    session.process_read_buffer().await;
    let requests = drain_refresh_requests(&mut rib_rx);
    assert_eq!(requests.len(), 1);
    assert_eq!(requests[0].0, v4);
}

/// A burst of duplicate plain ROUTE-REFRESH messages queues one replay per
/// family until the RIB starts it; different families are never merged, and
/// every message is still counted as received.
#[tokio::test]
async fn duplicate_route_refresh_requests_queue_one_replay_per_family() {
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let v6 = (Afi::Ipv6, Safi::Unicast);
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    install_enhanced_refresh_session(&mut session, vec![v4, v6], false);

    buffer_plain_refreshes(&mut session, v4.0, v4.1, 8);
    buffer_plain_refreshes(&mut session, v6.0, v6.1, 1);
    buffer_plain_refreshes(&mut session, v4.0, v4.1, 3);
    session.process_read_buffer().await;

    let requests = drain_refresh_requests(&mut rib_rx);
    let families: Vec<_> = requests.iter().map(|(family, _)| *family).collect();
    assert_eq!(families, vec![v4, v6], "one queued replay per family");
    assert!(
        requests
            .iter()
            .all(|(_, queued)| queued.load(std::sync::atomic::Ordering::Acquire)),
        "a queued request stays marked until the RIB starts it"
    );
    assert!((route_refresh_messages_received(&session) - 12.0).abs() < f64::EPSILON);
}

/// Once the RIB has started the queued replay, a later request needs a
/// replay of its own: the burst that follows yields exactly one more.
#[tokio::test]
async fn route_refresh_after_replay_start_queues_exactly_one_more() {
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    install_enhanced_refresh_session(&mut session, vec![v4], false);

    buffer_plain_refreshes(&mut session, v4.0, v4.1, 2);
    session.process_read_buffer().await;
    let first = drain_refresh_requests(&mut rib_rx);
    assert_eq!(first.len(), 1);

    // Still queued: more requests are answered by that replay.
    buffer_plain_refreshes(&mut session, v4.0, v4.1, 2);
    session.process_read_buffer().await;
    assert!(drain_refresh_requests(&mut rib_rx).is_empty());

    // The RIB dequeues the request and starts the replay.
    first[0]
        .1
        .store(false, std::sync::atomic::Ordering::Release);
    buffer_plain_refreshes(&mut session, v4.0, v4.1, 5);
    session.process_read_buffer().await;
    let follow_up = drain_refresh_requests(&mut rib_rx);
    assert_eq!(follow_up.len(), 1, "exactly one follow-up replay");
    assert!(follow_up[0].1.load(std::sync::atomic::Ordering::Acquire));
}

/// A request still queued when the session went down must not suppress the
/// next session's first refresh.
#[tokio::test]
async fn session_down_forgets_a_queued_route_refresh() {
    let v4 = (Afi::Ipv4, Safi::Unicast);
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    install_enhanced_refresh_session(&mut session, vec![v4], false);
    buffer_plain_refreshes(&mut session, v4.0, v4.1, 1);
    session.process_read_buffer().await;
    assert_eq!(drain_refresh_requests(&mut rib_rx).len(), 1);

    session.execute_actions(vec![Action::SessionDown]).await;
    install_enhanced_refresh_session(&mut session, vec![v4], false);
    buffer_plain_refreshes(&mut session, v4.0, v4.1, 1);
    session.process_read_buffer().await;
    assert_eq!(drain_refresh_requests(&mut rib_rx).len(), 1);
}

fn refresh_boundary_kind(update: &RibUpdate) -> &'static str {
    match update {
        RibUpdate::RoutesReceived { .. } => "routes",
        RibUpdate::RouteRefreshTimeout { .. } => "timeout",
        RibUpdate::BeginRouteRefresh { .. } => "borr",
        RibUpdate::PeerDown { .. } => "peer_down",
        _ => "other",
    }
}

/// A refresh timeout held behind a full RIB channel must sweep the window
/// before the next buffered UPDATE is judged, as the blocking send did: with
/// `max_prefixes = 2`, one stale and two new prefixes fit only after the
/// sweep.
/// Mutation-red: decoding the next PDU while the timeout is still held
/// counts the stale prefix too and tears the session down (Cease/1).
#[tokio::test(start_paused = true)]
async fn held_refresh_timeout_corrects_count_before_next_update() {
    let (mut session, _cmd_tx, mut rib_rx) = make_test_session_with_channels(65001, 65002, 1);
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    enter_test_fsm_established(&mut session);
    session.config.max_prefixes = Some(2);
    let stale = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let first = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let second = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    session.remember_known_path(Prefix::V4(stale), 0);
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    session
        .rib_tx
        .try_send(RibUpdate::BeginRouteRefresh {
            peer: PeerId::from_addr(session.peer_ip),
            session_id: session.session_identity.id,
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        })
        .unwrap();
    for update in [
        ipv4_announce(first, 0, false),
        ipv4_announce(second, 0, false),
    ] {
        let encoded = rustbgpd_wire::encode_message(&Message::Update(update)).unwrap();
        session.read_buf.buf.extend_from_slice(&encoded);
    }
    let task = tokio::spawn(async move {
        session.process_read_buffer().await;
        deliver_held_rib_messages(&mut session).await;
        session
    });
    tokio::task::yield_now().await;
    tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
    let mut seen = Vec::new();
    while !task.is_finished() {
        tokio::select! {
            Some(update) = rib_rx.recv() => seen.push(refresh_boundary_kind(&update)),
            () = tokio::task::yield_now() => {}
        }
    }
    while let Ok(update) = rib_rx.try_recv() {
        seen.push(refresh_boundary_kind(&update));
    }
    let session = task.await.unwrap();
    assert!(
        !session.stop_requested,
        "max-prefix judged the next UPDATE before the held timeout's sweep: {seen:?}"
    );
    assert_eq!(seen, ["borr", "routes", "timeout", "routes"]);
    assert_eq!(session.known_prefix_count(), 2, "{seen:?}");
}

/// A `BoRR` held when its connection goes down is still delivered, in order,
/// but its local admission effect belongs to the torn-down connection: it
/// must not recreate a refresh window on the disconnected session.
/// Mutation-red: keeping the pending effect reopens a window and timer.
#[tokio::test]
async fn held_borr_admitted_after_teardown_opens_no_window() {
    let (mut session, _cmd_tx, mut rib_rx) = make_test_session_with_channels(65001, 65002, 1);
    install_enhanced_refresh_session(&mut session, vec![(Afi::Ipv4, Safi::Unicast)], false);
    session
        .rib_tx
        .try_send(placeholder_routes_received())
        .unwrap();
    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::BoRR,
    );
    session.process_read_buffer().await;
    assert_eq!(
        session.rib_backlog.len(),
        1,
        "BoRR must wait for the full channel"
    );
    session.execute_actions(vec![Action::SessionDown]).await;
    let task = tokio::spawn(async move {
        deliver_held_rib_messages(&mut session).await;
        session
    });
    assert!(matches!(
        rib_rx.recv().await,
        Some(RibUpdate::RoutesReceived { .. })
    ));
    assert!(matches!(
        rib_rx.recv().await,
        Some(RibUpdate::BeginRouteRefresh { .. })
    ));
    assert!(matches!(
        rib_rx.recv().await,
        Some(RibUpdate::PeerDown { .. })
    ));
    let session = tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the held messages must be delivered")
        .unwrap();
    assert_eq!(session.refresh_accounting_window_count(), 0);
    assert!(session.refresh_accounting_timer.is_none());
}

/// Buffered-input processing while parked, as a hold expiry's pending-input
/// path calls it, must not run refresh-window expiry: a timeout queued then
/// would follow the held messages and could end a refresh that a held `BoRR`
/// is about to replace. Expiry waits until the held messages are delivered.
/// Mutation-red: dropping the backlog check at the top of
/// `process_read_buffer` queues a `RouteRefreshTimeout` behind the held
/// UPDATE.
#[tokio::test(start_paused = true)]
async fn parked_processing_runs_no_refresh_expiry() {
    let (mut session, _cmd_tx, _rib_rx) = make_test_session_with_channels(65001, 65002, 1);
    install_enhanced_refresh_session(&mut session, vec![(Afi::Ipv4, Safi::Unicast)], false);
    session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
    session
        .rib_tx
        .try_send(placeholder_routes_received())
        .unwrap();
    let held = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let encoded =
        rustbgpd_wire::encode_message(&Message::Update(ipv4_announce(held, 0, false))).unwrap();
    session.read_buf.buf.extend_from_slice(&encoded);
    session.process_read_buffer().await;
    assert_eq!(session.rib_backlog.len(), 1, "the UPDATE must be held");
    tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
    session.process_read_buffer().await;
    assert_eq!(
        session.rib_backlog.len(),
        1,
        "no refresh timeout may be queued while parked"
    );
    assert!(session.refresh_accounting_has_window((Afi::Ipv4, Safi::Unicast)));
}

fn refresh_explain_policy(
    kept: Ipv4Prefix,
    omitted: Ipv4Prefix,
    denied: Ipv4Prefix,
) -> PolicyChain {
    let statement =
        |prefix: Ipv4Prefix, action: PolicyAction, local_pref: Option<u32>| -> PolicyStatement {
            PolicyStatement {
                prefix: Some(Prefix::V4(prefix)),
                ge: None,
                le: None,
                action,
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
                    set_local_pref: local_pref,
                    ..RouteModifications::default()
                },
            }
        };
    PolicyChain::new(vec![Policy {
        entries: vec![
            statement(denied, PolicyAction::Deny, None),
            statement(kept, PolicyAction::Permit, Some(200)),
            statement(omitted, PolicyAction::Permit, Some(200)),
        ],
        default_action: PolicyAction::Permit,
    }])
}

fn refresh_explain_session(add_path: bool) -> (PeerSession, mpsc::Receiver<RibUpdate>) {
    let (kept, omitted, denied) = refresh_explain_prefixes();
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    peer_config.gr_restart_time = 120;
    let mut config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    config.explain_enabled = true;
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let mut session = PeerSession::new(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx,
        Some(refresh_explain_policy(kept, omitted, denied)),
        None,
        None,
        None,
        None,
        false,
    );
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast)];
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    if add_path {
        negotiated
            .add_path_families
            .insert((Afi::Ipv4, Safi::Unicast), AddPathMode::Both);
    }
    install_test_negotiated_session(&mut session, negotiated);
    enter_test_fsm_established(&mut session);
    (session, rib_rx)
}

fn refresh_explain_prefixes() -> (Ipv4Prefix, Ipv4Prefix, Ipv4Prefix) {
    (
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 101, 0), 24),
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 102, 0), 24),
    )
}

fn cached_refresh_decision(
    session: &PeerSession,
    prefix: Ipv4Prefix,
    path_id: u32,
) -> super::import_decision_cache::CachedDecision {
    use super::import_decision_cache::{ImportDecisionKey, LookupResult};
    let key = ImportDecisionKey {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        prefix: Prefix::V4(prefix),
        path_id,
    };
    match session
        .import_decision_cache
        .lookup(&key, session.import_policy_generation)
    {
        LookupResult::Hit(decision) => decision,
        other => panic!("expected Hit for {prefix} path_id {path_id}, got {other:?}"),
    }
}

async fn assert_refresh_sweep_marks_omitted_withdrawn(add_path: bool, timed_out: bool) {
    use super::import_decision_cache::CachedOutcome;
    let (kept, omitted, denied) = refresh_explain_prefixes();
    let (kept_id, omitted_id, denied_id) = if add_path { (1, 2, 3) } else { (0, 0, 0) };
    let (mut session, mut rib_rx) = refresh_explain_session(add_path);
    for (prefix, path_id) in [(kept, kept_id), (omitted, omitted_id), (denied, denied_id)] {
        session
            .process_update(ipv4_announce(prefix, path_id, add_path))
            .await;
    }
    let omitted_live = cached_refresh_decision(&session, omitted, omitted_id);
    assert_eq!(omitted_live.outcome, CachedOutcome::Permit);
    assert_eq!(omitted_live.modifications.set_local_pref, Some(200));
    assert!(
        omitted_live.policy_context.as_path.is_some(),
        "the live entry carries its policy context"
    );
    while rib_rx.try_recv().is_ok() {}

    buffer_route_refresh(
        &mut session,
        Afi::Ipv4,
        Safi::Unicast,
        RouteRefreshSubtype::BoRR,
    );
    session.process_read_buffer().await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::BeginRouteRefresh { .. })
    ));
    session
        .process_update(ipv4_announce(kept, kept_id, add_path))
        .await;
    assert!(matches!(
        rib_rx.try_recv(),
        Ok(RibUpdate::RoutesReceived { .. })
    ));
    if timed_out {
        tokio::time::advance(rustbgpd_rib::ERR_REFRESH_TIMEOUT).await;
        session.expire_refresh_accounting_windows().unwrap();
        assert!(matches!(
            rib_rx.try_recv(),
            Ok(RibUpdate::RouteRefreshTimeout { .. })
        ));
    } else {
        buffer_route_refresh(
            &mut session,
            Afi::Ipv4,
            Safi::Unicast,
            RouteRefreshSubtype::EoRR,
        );
        session.process_read_buffer().await;
        assert!(matches!(
            rib_rx.try_recv(),
            Ok(RibUpdate::EndRouteRefresh { .. })
        ));
    }

    let omitted_swept = cached_refresh_decision(&session, omitted, omitted_id);
    assert_eq!(omitted_swept.outcome, CachedOutcome::Withdrawn);
    assert_eq!(omitted_swept.modifications.set_local_pref, None);
    assert!(omitted_swept.policy_context.as_path.is_none());
    assert_eq!(
        cached_refresh_decision(&session, kept, kept_id).outcome,
        CachedOutcome::Permit
    );
    assert_eq!(
        cached_refresh_decision(&session, denied, denied_id).outcome,
        CachedOutcome::Deny
    );

    session
        .process_update(ipv4_announce(omitted, omitted_id, add_path))
        .await;
    let omitted_again = cached_refresh_decision(&session, omitted, omitted_id);
    assert_eq!(omitted_again.outcome, CachedOutcome::Permit);
    assert_eq!(omitted_again.modifications.set_local_pref, Some(200));
}

#[tokio::test]
async fn plain_refresh_end_marker_marks_omitted_explain_withdrawn() {
    assert_refresh_sweep_marks_omitted_withdrawn(false, false).await;
}

#[tokio::test(start_paused = true)]
async fn plain_refresh_timeout_marks_omitted_explain_withdrawn() {
    assert_refresh_sweep_marks_omitted_withdrawn(false, true).await;
}

#[tokio::test]
async fn add_path_refresh_end_marker_marks_omitted_explain_withdrawn() {
    assert_refresh_sweep_marks_omitted_withdrawn(true, false).await;
}

#[tokio::test(start_paused = true)]
async fn add_path_refresh_timeout_marks_omitted_explain_withdrawn() {
    assert_refresh_sweep_marks_omitted_withdrawn(true, true).await;
}
