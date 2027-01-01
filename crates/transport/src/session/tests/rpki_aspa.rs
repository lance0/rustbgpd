use super::*;
use rustbgpd_rib::route::AspaContextId;

#[test]
fn aspa_validation_context_exempts_only_local_route_server_client_role() {
    let mut session = make_test_session(65001, 65002);
    session.config.route_server_client = true;
    session.config.peer.local_role = Some(BgpRole::RouteServer);
    session.negotiated = Some(Arc::new(negotiated_session(65099, false)));
    let context = session.aspa_validation_context();
    assert_eq!(context.neighbor_asn, Some(65099));
    assert_eq!(context.local_role, Some(BgpRole::RouteServer));
    assert!(
        !context.first_as_check_exempt,
        "route_server_client identifies the remote member, not this speaker"
    );

    session.config.route_server_client = false;
    session.config.peer.local_role = Some(BgpRole::RouteServerClient);
    let client_context = session.aspa_validation_context();
    assert_eq!(client_context.local_role, Some(BgpRole::RouteServerClient));
    assert!(client_context.first_as_check_exempt);
}

#[test]
fn aspa_first_as_check_exempts_only_local_route_server_client_across_roles() {
    let attrs = [PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![65003])],
    })];
    for role in [
        BgpRole::Provider,
        BgpRole::Customer,
        BgpRole::Peer,
        BgpRole::RouteServer,
        BgpRole::RouteServerClient,
    ] {
        let mut session = make_test_session(65001, 65002);
        session.config.peer.local_role = Some(role);
        session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
        let context = session.aspa_validation_context();
        assert_eq!(
            context.first_as_check_exempt,
            role == BgpRole::RouteServerClient,
            "{role:?}"
        );
        let mismatch = session.aspa_first_as_mismatch(true, true, &attrs, None);
        if role == BgpRole::RouteServerClient {
            assert_eq!(mismatch, None, "{role:?}");
        } else {
            assert_eq!(mismatch, Some((Some(65003), 65002)), "{role:?}");
        }
    }
}

/// Load-bearing context proof: restoring the configured-role condition makes
/// the roleless neighbor ASN `None`, failing the exact negotiated-ASN assertion.
#[test]
fn aspa_validation_context_carries_neighbor_asn_without_a_role() {
    let mut session = make_test_session(65001, 65002);
    session.negotiated = Some(Arc::new(negotiated_session(65099, false)));
    let context = session.aspa_validation_context();
    assert_eq!(context.neighbor_asn, Some(65099));
    assert_eq!(context.local_role, None);
    assert!(!context.first_as_check_exempt);
}

/// Load-bearing roleless-peer proof: restoring the configured-role gate leaves
/// the mismatched replacement installed, failing the exact withdrawal and
/// known-prefix assertions in the shared exercise.
#[tokio::test]
async fn aspa_first_as_mismatch_enforced_without_configured_role() {
    assert_aspa_first_as_mismatch_withdraws_replacement(true, false).await;
}

/// Load-bearing RFC 6793 OLD-peer proof: restoring the negotiated
/// four-octet-AS gate leaves the mismatched two-octet path installed, failing
/// the exact withdrawal and known-prefix assertions in the shared exercise.
#[tokio::test]
async fn aspa_first_as_mismatch_enforced_for_old_peer() {
    assert_aspa_first_as_mismatch_withdraws_replacement(false, false).await;
}

/// Load-bearing route-server direction proof: restoring `route_server_client`
/// to the exemption leaves the mismatched member replacement installed.
#[tokio::test]
async fn aspa_first_as_mismatch_enforced_for_route_server_member() {
    assert_aspa_first_as_mismatch_withdraws_replacement(true, true).await;
}

/// Load-bearing transparent-IX control: removing the local RS-client-role
/// exemption (or applying the first-AS check to every eBGP session) makes this
/// mismatched route disappear instead of being announced.
#[tokio::test]
async fn aspa_first_as_mismatch_exempts_local_route_server_client_role() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.local_role = Some(BgpRole::RouteServerClient);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    while rib_rx.try_recv().is_ok() {}
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);

    session
        .process_update(aspa_first_as_update(prefix, 65003, true))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("transparent-IX route must reach the RIB")
    else {
        panic!("expected route-server-client RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(withdrawn.len(), 0);
    assert_eq!(session.known_prefix_count(), 1);
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// Routes carry the interned id of their session's ASPA context. The id is
/// cached per session and re-interned only when the context changes, as it
/// does when a reconnect negotiates a different peer ASN; a cache that never
/// re-interns would stamp the new session's routes with the old context.
#[tokio::test]
async fn inbound_routes_carry_the_current_session_aspa_context_id() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer.local_role = Some(BgpRole::Customer);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let mut announced_context = async |session: &mut PeerSession, octet: u8, asn: u32| {
        while rib_rx.try_recv().is_ok() {}
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, octet), 32);
        session
            .process_update(aspa_first_as_update(prefix, asn, true))
            .await;
        let Ok(RibUpdate::RoutesReceived { announced, .. }) = rib_rx.try_recv() else {
            panic!("expected RoutesReceived");
        };
        assert_eq!(announced.len(), 1);
        announced[0].aspa_context
    };

    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    let first = announced_context(&mut session, 1, 65002).await;
    let expected = AspaContextId::intern(session.aspa_validation_context());
    assert_eq!(first, expected);
    assert_ne!(first, AspaContextId::DEFAULT);
    assert_eq!(
        first.peer_interface(),
        None,
        "a numbered session has no scope"
    );
    assert_eq!(announced_context(&mut session, 2, 65002).await, first);

    // Reconnect to a different negotiated ASN: the id must follow.
    install_test_negotiated_session(&mut session, negotiated_session(65077, false));
    let second = announced_context(&mut session, 3, 65077).await;
    let context = session.aspa_validation_context();
    assert_eq!(context.neighbor_asn, Some(65077));
    assert_eq!(second, AspaContextId::intern(context));
    assert_ne!(second, first);
}

/// A scoped (link-local) session's routes record its interface as their
/// source provenance, so retained routes report the interface they were
/// learned on. Red proof: interning without the session's interface leaves
/// `peer_interface` empty.
#[tokio::test]
async fn inbound_routes_from_a_scoped_session_record_its_interface() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer_interface = Some("eth0".to_string());
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    install_test_negotiated_session(&mut session, negotiated_session(65002, false));
    while rib_rx.try_recv().is_ok() {}
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 9), 32);
    session
        .process_update(aspa_first_as_update(prefix, 65002, true))
        .await;
    let Ok(RibUpdate::RoutesReceived { announced, .. }) = rib_rx.try_recv() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].peer_interface().as_deref(), Some("eth0"));
    assert_eq!(
        AspaContextId::snapshot().get(announced[0].aspa_context),
        Some(session.aspa_validation_context()),
        "the scoped id still resolves the session's ASPA context"
    );
}

/// Load-bearing scope controls: removing either the eBGP or unicast-family
/// guard makes its corresponding mismatched path return a violation.
#[test]
fn aspa_first_as_mismatch_preserves_ibgp_and_family_scope() {
    let attrs = [PathAttribute::AsPath(AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![65003])],
    })];

    let mut internal_role_session = make_test_session(65001, 65001);
    internal_role_session.config.peer.local_role = Some(BgpRole::Peer);
    install_test_negotiated_session(&mut internal_role_session, negotiated_session(65001, false));
    assert_eq!(
        internal_role_session.aspa_first_as_mismatch(false, true, &attrs, None),
        None,
        "the ASPA first-AS precondition is not applied to iBGP"
    );

    let mut external_role_session = make_test_session(65001, 65002);
    external_role_session.config.peer.local_role = Some(BgpRole::Peer);
    install_test_negotiated_session(&mut external_role_session, negotiated_session(65002, false));
    assert_eq!(
        external_role_session.aspa_first_as_mismatch(true, false, &attrs, None),
        None,
        "the draft check is scoped to IPv4/IPv6 unicast announcements"
    );

    let empty_path = [PathAttribute::AsPath(AsPath { segments: vec![] })];
    assert_eq!(
        external_role_session.aspa_first_as_mismatch(true, true, &empty_path, None),
        Some((None, 65002)),
        "an AS_PATH with no ordered first AS fails the neighbor-AS check"
    );
    let split_sequence = [PathAttribute::AsPath(AsPath {
        segments: vec![
            AsPathSegment::AsSequence(vec![]),
            AsPathSegment::AsSequence(vec![65003]),
        ],
    })];
    assert_eq!(
        external_role_session.aspa_first_as_mismatch(true, true, &split_sequence, None),
        Some((Some(65003), 65002)),
        "the first ordered ASN may be in a later AS_SEQUENCE"
    );
    let with_as_set = [PathAttribute::AsPath(AsPath {
        segments: vec![
            AsPathSegment::AsSequence(vec![65003]),
            AsPathSegment::AsSet(vec![65010]),
        ],
    })];
    assert_eq!(
        external_role_session.aspa_first_as_mismatch(true, true, &with_as_set, None),
        None,
        "AS_SET disposition remains outside the neighbor-AS gate"
    );
}

/// Verify that import policy `match_rpki_validation = "invalid"` + `action = "deny"`
/// actually drops RPKI-invalid routes when a `ValidationSnapshot` with a VRP table
/// is provided to the session.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "regression test keeps RPKI table setup and import-denial assertions together"
)]
async fn import_policy_filters_rpki_invalid_with_snapshot() {
    use rustbgpd_rpki::{ValidationSnapshot, VrpEntry, VrpTable};
    use tokio::sync::watch;
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    peer_config.gr_restart_time = 120;
    let config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    let metrics = BgpMetrics::new();
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    // Build a VRP table: only 192.0.2.0/24 from AS 65002 is valid.
    // 198.51.100.0/24 from AS 65002 is invalid (VRP says AS 65099).
    let vrp_table = VrpTable::new(vec![
        VrpEntry {
            prefix: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
            prefix_len: 24,
            max_len: 24,
            origin_asn: 65002,
        },
        VrpEntry {
            prefix: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
            prefix_len: 24,
            max_len: 24,
            origin_asn: 65099, // Wrong origin → invalid for AS 65002
        },
    ]);
    let snapshot = ValidationSnapshot::new(Some(Arc::new(vrp_table)), None);
    let (_watch_tx, watch_rx) = watch::channel(snapshot);
    // Import policy: deny RPKI-invalid routes
    let deny_invalid = PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Deny,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: Some(rustbgpd_wire::RpkiValidation::Invalid),
            match_aspa_validation: None,
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications::default(),
        }],
        default_action: PolicyAction::Permit,
    }]);
    let mut session = PeerSession::new(
        config,
        metrics,
        cmd_rx,
        rib_tx,
        Some(deny_invalid),
        None,
        None,
        None,
        Some(watch_rx),
        false,
    );
    let negotiated = negotiated_session(65002, false);
    session.negotiated = Some(Arc::new(negotiated));
    // UPDATE with two prefixes from AS 65002:
    //   192.0.2.0/24   → RPKI Valid  (VRP: AS 65002 covers it)   → permitted
    //   198.51.100.0/24 → RPKI Invalid (VRP says AS 65099)        → denied
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let update = UpdateMessage::build(
        &[
            Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24),
            },
            Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
            },
        ],
        &[],
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;
    // Check what reached the RIB: only the valid prefix should be present
    let msg = rib_rx.try_recv().expect("expected RoutesReceived");
    match msg {
        RibUpdate::RoutesReceived { announced, .. } => {
            assert_eq!(
                announced.len(),
                1,
                "only RPKI-valid route should pass import policy"
            );
            assert_eq!(
                announced[0].prefix,
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24))
            );
        }
        _ => panic!("expected RoutesReceived"),
    }
    // LAN-472: the RPKI-driven deny is retained for the looking-glass
    // surface with the policy_reject reason and the Invalid validation
    // state the member-support answer hinges on.
    {
        use rustbgpd_telemetry::reason_labels::ImportRejectReason;
        let entries = session.rejected_routes.snapshot();
        assert_eq!(entries.len(), 1, "the RPKI-invalid deny is retained");
        let (key, entry) = &entries[0];
        assert_eq!(
            key.prefix,
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24))
        );
        assert_eq!(entry.reason, ImportRejectReason::PolicyReject);
        assert_eq!(entry.rpki, Some(rustbgpd_wire::RpkiValidation::Invalid));
    }
}

/// Import policy sees Valid, Invalid and `NotFound` verdicts for IPv4 body and
/// IPv6 `MP_REACH_NLRI` routes: an uncovered prefix stays `NotFound`, not
/// Invalid, and an invalid IPv6 prefix is denied while its valid and
/// uncovered siblings pass.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "regression test keeps VRP table setup and all route verdict assertions together"
)]
async fn import_policy_filters_rpki_invalid_for_uncovered_and_ipv6_routes() {
    use rustbgpd_rpki::{ValidationSnapshot, VrpEntry, VrpTable};
    use rustbgpd_wire::RpkiValidation;
    use tokio::sync::watch;
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    peer_config.gr_restart_time = 120;
    let config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let vrp_table = VrpTable::new(vec![
        VrpEntry {
            prefix: IpAddr::V4(Ipv4Addr::new(192, 0, 2, 0)),
            prefix_len: 24,
            max_len: 24,
            origin_asn: 65002,
        },
        VrpEntry {
            prefix: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 0)),
            prefix_len: 24,
            max_len: 24,
            origin_asn: 65099,
        },
        VrpEntry {
            prefix: IpAddr::V6("2001:db8:1::".parse().unwrap()),
            prefix_len: 48,
            max_len: 48,
            origin_asn: 65002,
        },
        VrpEntry {
            prefix: IpAddr::V6("2001:db8:2::".parse().unwrap()),
            prefix_len: 48,
            max_len: 48,
            origin_asn: 65099,
        },
    ]);
    let snapshot = ValidationSnapshot::new(Some(Arc::new(vrp_table)), None);
    let (_watch_tx, watch_rx) = watch::channel(snapshot);
    let mut deny_statement = retention_statement(None, PolicyAction::Deny);
    deny_statement.match_rpki_validation = Some(rustbgpd_wire::RpkiValidation::Invalid);
    let deny_invalid = PolicyChain::new(vec![Policy {
        entries: vec![deny_statement],
        default_action: PolicyAction::Permit,
    }]);
    let mut session = PeerSession::new(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx,
        Some(deny_invalid),
        None,
        None,
        None,
        Some(watch_rx),
        false,
    );
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));

    let valid_v4 = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let invalid_v4 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let uncovered_v4 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let valid_v6 = Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48);
    let invalid_v6 = Ipv6Prefix::new("2001:db8:2::".parse().unwrap(), 48);
    let uncovered_v6 = Ipv6Prefix::new("2001:db8:3::".parse().unwrap(), 64);
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        PathAttribute::MpReachNlri(Box::new(rustbgpd_wire::MpReachNlri::unicast(
            Afi::Ipv6,
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            [valid_v6, invalid_v6, uncovered_v6]
                .into_iter()
                .map(|prefix| rustbgpd_wire::NlriEntry {
                    path_id: 0,
                    prefix: Prefix::V6(prefix),
                })
                .collect(),
        ))),
    ];
    let update = UpdateMessage::build(
        &[valid_v4, invalid_v4, uncovered_v4].map(|prefix| Ipv4NlriEntry { path_id: 0, prefix }),
        &[],
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(update).await;

    let RibUpdate::RoutesReceived { announced, .. } =
        rib_rx.try_recv().expect("permitted routes reach the RIB")
    else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 4);
    for (prefix, expected) in [
        (Prefix::V4(valid_v4), RpkiValidation::Valid),
        (Prefix::V4(uncovered_v4), RpkiValidation::NotFound),
        (Prefix::V6(valid_v6), RpkiValidation::Valid),
        (Prefix::V6(uncovered_v6), RpkiValidation::NotFound),
    ] {
        let route = announced
            .iter()
            .find(|route| route.prefix == prefix)
            .unwrap();
        assert_eq!(route.validation_state, expected, "{prefix}");
    }

    let rejected = session.rejected_routes.snapshot();
    assert_eq!(rejected.len(), 2);
    for rejected_prefix in [Prefix::V4(invalid_v4), Prefix::V6(invalid_v6)] {
        let (_, entry) = rejected
            .iter()
            .find(|(key, _)| key.prefix == rejected_prefix)
            .unwrap_or_else(|| panic!("missing retained rejection for {rejected_prefix}"));
        assert_eq!(
            entry.rpki,
            Some(rustbgpd_wire::RpkiValidation::Invalid),
            "{rejected_prefix}"
        );
    }
}

/// Load-bearing edge-ingress proof: removing the transport iBGP gate makes
/// both the IPv4 body and IPv6 `MP_REACH` paths evaluate `Invalid` at import
/// policy, so the permit-Unknown policy drops them and this exact two-route
/// assertion fails.
#[tokio::test]
async fn ibgp_import_policy_sees_unknown_aspa_for_ipv4_and_ipv6() {
    use rustbgpd_rpki::{AspaTable, ValidationSnapshot};
    use tokio::sync::watch;

    let mut peer_config = PeerConfig::new(65001, 65001, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    let config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    let snapshot = ValidationSnapshot::new(None, Some(Arc::new(AspaTable::new(vec![]))));
    let (_watch_tx, watch_rx) = watch::channel(snapshot);
    let mut permit_unknown_statement = retention_statement(None, PolicyAction::Permit);
    permit_unknown_statement.match_aspa_validation = Some(rustbgpd_wire::AspaValidation::Unknown);
    let permit_unknown = PolicyChain::new(vec![Policy {
        entries: vec![permit_unknown_statement],
        default_action: PolicyAction::Deny,
    }]);
    let mut session = PeerSession::new(
        config,
        BgpMetrics::new(),
        cmd_rx,
        rib_tx,
        Some(permit_unknown),
        None,
        None,
        None,
        Some(watch_rx),
        false,
    );
    let mut negotiated = negotiated_session(65001, false);
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    install_test_negotiated_session(&mut session, negotiated);

    let v4 = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let v6 = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32);
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            // No local-AS loop, but the leftmost AS does not match the iBGP
            // neighbor ASN; applying eBGP ASPA semantics would be Invalid.
            segments: vec![AsPathSegment::AsSequence(vec![65002, 65003])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        PathAttribute::MpReachNlri(Box::new(rustbgpd_wire::MpReachNlri::unicast(
            Afi::Ipv6,
            IpAddr::V6("2001:db8::1".parse().unwrap()),
            vec![rustbgpd_wire::NlriEntry {
                path_id: 0,
                prefix: Prefix::V6(v6),
            }],
        ))),
    ];
    session
        .process_update(UpdateMessage::build(
            &[Ipv4NlriEntry {
                path_id: 0,
                prefix: v4,
            }],
            &[],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;

    let RibUpdate::RoutesReceived { announced, .. } =
        rib_rx.try_recv().expect("both iBGP routes reach the RIB")
    else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 2);
    assert!(announced.iter().any(|route| route.prefix == Prefix::V4(v4)));
    assert!(announced.iter().any(|route| route.prefix == Prefix::V6(v6)));
    assert!(
        announced
            .iter()
            .all(|route| route.aspa_state == rustbgpd_wire::AspaValidation::Unknown)
    );
}

/// Verify that import policy `match_aspa_validation = "invalid"` + `action = "deny"`
/// drops ASPA-invalid routes when a `ValidationSnapshot` with an ASPA table is provided.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "regression test keeps ASPA table setup and import-denial assertions together"
)]
async fn import_policy_filters_aspa_invalid_with_snapshot() {
    use rustbgpd_rpki::{AspaRecord, AspaTable, ValidationSnapshot};
    use tokio::sync::watch;
    let mut peer_config = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
    peer_config.connect_retry_secs = 30;
    peer_config.families = vec![(Afi::Ipv4, Safi::Unicast)];
    peer_config.gr_restart_time = 120;
    let config = TransportConfig::new(peer_config, "10.0.0.2:179".parse().unwrap());
    let metrics = BgpMetrics::new();
    let (_cmd_tx, cmd_rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(64);
    // ASPA table: AS 65003 authorizes AS 65002 as a provider.
    // AS 65004 authorizes only AS 65099 — not AS 65002.
    let aspa_table = AspaTable::new(vec![
        AspaRecord {
            customer_asn: 65003,
            provider_asns: vec![65002],
        },
        AspaRecord {
            customer_asn: 65004,
            provider_asns: vec![65099],
        },
    ]);
    let snapshot = ValidationSnapshot::new(None, Some(Arc::new(aspa_table)));
    let (_watch_tx, watch_rx) = watch::channel(snapshot);
    // Import policy: deny ASPA-invalid routes
    let mut deny_invalid = PolicyChain::new(vec![Policy {
        entries: vec![PolicyStatement {
            prefix: None,
            ge: None,
            le: None,
            action: PolicyAction::Deny,
            match_community: vec![],
            match_as_path: None,
            match_neighbor_set: None,
            match_route_type: None,
            match_evpn_route_type: None,
            match_rpki_validation: None,
            match_aspa_validation: Some(rustbgpd_wire::AspaValidation::Invalid),
            match_as_path_length_ge: None,
            match_as_path_length_le: None,
            match_local_pref_ge: None,
            match_local_pref_le: None,
            match_med_ge: None,
            match_med_le: None,
            match_next_hop: None,
            modifications: RouteModifications::default(),
        }],
        default_action: PolicyAction::Permit,
    }]);
    deny_invalid.policies[0].name = Some("member-import".to_owned());
    let mut session = PeerSession::new(
        config,
        metrics,
        cmd_rx,
        rib_tx,
        Some(deny_invalid),
        None,
        None,
        None,
        Some(watch_rx),
        false,
    );
    let negotiated = negotiated_session(65002, false);
    session.negotiated = Some(Arc::new(negotiated));
    // UPDATE with AS_PATH [65002, 65003] — ASPA Valid (65003 authorizes 65002).
    // Two prefixes: both should be permitted (same AS_PATH, same ASPA state).
    let valid_attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002, 65003])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let valid_update = UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24),
        }],
        &[],
        &valid_attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(valid_update).await;
    // UPDATE with AS_PATH [65002, 65004] — ASPA Invalid (65004 does NOT authorize 65002).
    let invalid_attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002, 65004])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let invalid_update = UpdateMessage::build(
        &[Ipv4NlriEntry {
            path_id: 0,
            prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
        }],
        &[],
        &invalid_attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    );
    session.process_update(invalid_update).await;
    // First UPDATE (valid path) should produce a RoutesReceived with 1 route
    let msg = rib_rx
        .try_recv()
        .expect("expected RoutesReceived for valid route");
    match msg {
        RibUpdate::RoutesReceived { announced, .. } => {
            assert_eq!(
                announced.len(),
                1,
                "ASPA-valid route should pass import policy"
            );
            assert_eq!(
                announced[0].prefix,
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24))
            );
        }
        _ => panic!("expected RoutesReceived"),
    }
    // Second UPDATE (invalid path) should produce RoutesReceived with 0 announced
    // (the route was denied by import policy, but withdrawn list may still be sent)
    match rib_rx.try_recv() {
        Ok(RibUpdate::RoutesReceived { announced, .. }) => {
            assert_eq!(
                announced.len(),
                0,
                "ASPA-invalid route should be dropped by import policy"
            );
        }
        Err(_) => {
            // No message at all — also acceptable (route was fully filtered)
        }
        _ => panic!("unexpected RibUpdate variant"),
    }
    // Load-bearing pair propagation proof: dropping the detailed verifier
    // result at ingress, swapping pair order, or losing policy attribution
    // makes these exact assertions fail.
    let retained = session.rejected_routes.snapshot();
    assert_eq!(retained.len(), 1);
    assert_eq!(retained[0].1.detail.as_deref(), Some("member-import"));
    assert_eq!(
        retained[0].1.aspa_invalid_hop,
        Some(rustbgpd_rpki::AspaInvalidHop {
            customer_asn: 65004,
            provider_asn: 65002,
        })
    );
}

async fn received_validation_routes(tx: &mpsc::Sender<RibUpdate>, peer: IpAddr) -> Vec<Route> {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryRoutesPage {
        accept_releasing: false,
        live: false,
        scope: rustbgpd_rib::RouteQueryScope::Received {
            peer: Some(PeerId::from_addr(peer)),
        },
        filter: None,
        after: None,
        expected_version: None,
        page_size: 10,
        reply,
    })
    .await
    .unwrap();
    let page = response.await.unwrap().unwrap();
    assert!(!page.has_more);
    page.routes
}

#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end import and cache transitions share one session and RIB actor"
)]
async fn received_aspa_path_survives_import_self_prepend_and_cache_updates() {
    use rustbgpd_rpki::{AspaRecord, AspaTable, ValidationSnapshot};
    use rustbgpd_wire::AspaValidation;

    let valid_table = Arc::new(AspaTable::new(vec![AspaRecord {
        customer_asn: 65003,
        provider_asns: vec![65002],
    }]));
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut negotiated = negotiated_session(65002, false);
    negotiated
        .negotiated_families
        .push((Afi::Ipv6, Safi::Unicast));
    install_test_negotiated_session(&mut session, negotiated);
    let (_snapshot_tx, snapshot_rx) = tokio::sync::watch::channel(ValidationSnapshot::new(
        None,
        Some(Arc::clone(&valid_table)),
    ));
    session.validation_rx = Some(snapshot_rx);
    let file = rustbgpd_policy::rpol::RpolFile::parse(
        "policy ingress { term valid { if route.aspa == valid { prepend as self 1; accept } else { reject } } }",
    ).unwrap();
    let mut compiled = file
        .compile_policy("ingress", &[], &mut rustbgpd_policy::sets::SetStore::new())
        .unwrap();
    compiled.local_asn = Some(65001);
    session.import_policy = Some(PolicyChain::from_named(vec![
        rustbgpd_policy::NamedPolicy::from_rpol("ingress".into(), Arc::new(compiled)),
    ]));
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    session
        .process_update(UpdateMessage::build(
            &[
                Ipv4NlriEntry { path_id: 0, prefix },
                Ipv4NlriEntry {
                    path_id: 0,
                    prefix: Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24),
                },
            ],
            &[],
            &[
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65002, 65003])],
                }),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
                PathAttribute::MpReachNlri(Box::new(rustbgpd_wire::MpReachNlri::unicast(
                    Afi::Ipv6,
                    "2001:db8::1".parse().unwrap(),
                    vec![rustbgpd_wire::NlriEntry {
                        path_id: 0,
                        prefix: Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32)),
                    }],
                ))),
            ],
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    let update = rib_rx.try_recv().unwrap();
    let RibUpdate::RoutesReceived { announced, .. } = &update else {
        panic!("route update")
    };
    assert_eq!(
        announced.len(),
        3,
        "only the received Valid path matches policy"
    );
    assert!(
        announced
            .iter()
            .all(|route| route.aspa_state == AspaValidation::Valid)
    );
    let received = announced[0].received_as_path.as_ref().unwrap();
    assert!(
        announced
            .iter()
            .all(|route| Arc::ptr_eq(received, route.received_as_path.as_ref().unwrap()))
    );
    assert_eq!(
        received
            .as_ref()
            .as_ref()
            .unwrap()
            .asns()
            .collect::<Vec<_>>(),
        vec![65002, 65003]
    );
    assert_eq!(
        announced[0].as_path().unwrap().asns().collect::<Vec<_>>(),
        vec![65001, 65002, 65003]
    );

    let (tx, rx) = mpsc::channel(16);
    let (_, query_rx) = mpsc::channel(1);
    let manager = rustbgpd_rib::RibManager::new(rx, query_rx, None, None, BgpMetrics::new())
        .with_local_as(65001);
    let actor = tokio::spawn(manager.run());
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate::new(Arc::clone(&valid_table), None).into(),
        admission: None,
    })
    .await
    .unwrap();
    register_test_source(&tx, session.rib_peer(), session.session_identity.id).await;
    tx.send(update).await.unwrap();
    let inserted = received_validation_routes(&tx, session.peer_ip).await;
    assert_eq!(
        inserted
            .iter()
            .map(|route| route.aspa_state)
            .collect::<Vec<_>>(),
        vec![AspaValidation::Valid; 3],
        "RIB insertion must validate the received path"
    );

    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate::new(valid_table, None).into(),
        admission: None,
    })
    .await
    .unwrap();
    assert_eq!(
        received_validation_routes(&tx, session.peer_ip)
            .await
            .iter()
            .map(|route| route.aspa_state)
            .collect::<Vec<_>>(),
        vec![AspaValidation::Valid; 3]
    );
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate::new(
            Arc::new(AspaTable::new(vec![AspaRecord {
                customer_asn: 65003,
                provider_asns: vec![65099],
            }])),
            Some([65003].into_iter().collect()),
        )
        .into(),
        admission: None,
    })
    .await
    .unwrap();
    assert_eq!(
        received_validation_routes(&tx, session.peer_ip)
            .await
            .iter()
            .map(|route| route.aspa_state)
            .collect::<Vec<_>>(),
        vec![AspaValidation::Invalid; 3]
    );
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate::new(
            Arc::new(AspaTable::new(vec![AspaRecord {
                customer_asn: 65003,
                provider_asns: vec![65002],
            }])),
            Some([65003].into_iter().collect()),
        )
        .into(),
        admission: None,
    })
    .await
    .unwrap();
    assert_eq!(
        received_validation_routes(&tx, session.peer_ip)
            .await
            .iter()
            .map(|route| route.aspa_state)
            .collect::<Vec<_>>(),
        vec![AspaValidation::Valid; 3]
    );
    drop(tx);
    actor.await.unwrap();
}

#[tokio::test]
async fn received_empty_path_validates_against_local_as_after_import_and_cache_updates() {
    use rustbgpd_rpki::{ValidationSnapshot, VrpEntry, VrpTable};
    use rustbgpd_wire::RpkiValidation;
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let vrp = VrpEntry {
        prefix: "192.0.2.0".parse().unwrap(),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65003,
    };
    let table = Arc::new(VrpTable::new(vec![vrp.clone()]));
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65001);
    session.negotiated = Some(Arc::new(negotiated_session(65001, false)));
    let (_snapshot_tx, snapshot_rx) =
        tokio::sync::watch::channel(ValidationSnapshot::new(Some(Arc::clone(&table)), None));
    session.validation_rx = Some(snapshot_rx);
    let mut statement = retention_statement(None, PolicyAction::Permit);
    statement.match_rpki_validation = Some(RpkiValidation::Invalid);
    statement.modifications.as_path_prepend = vec![rustbgpd_policy::AsPathPrepend::asn(65003, 1)];
    session.import_policy = Some(PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Deny,
    }]));
    session
        .process_update(UpdateMessage::build(
            &[Ipv4NlriEntry { path_id: 0, prefix }],
            &[],
            &[
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath { segments: vec![] }),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            ],
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;
    let update = rib_rx.try_recv().unwrap();
    let RibUpdate::RoutesReceived { announced, .. } = &update else {
        panic!("route update")
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].validation_state, RpkiValidation::Invalid);
    assert_eq!(announced[0].as_path().unwrap().origin_asn(), Some(65003));
    assert_eq!(announced[0].validation_as_path().unwrap().segments.len(), 0);
    let (tx, rx) = mpsc::channel(16);
    let (_, query_rx) = mpsc::channel(1);
    let manager = rustbgpd_rib::RibManager::new(rx, query_rx, None, None, BgpMetrics::new())
        .with_local_as(65001);
    let actor = tokio::spawn(manager.run());
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate::new(Arc::clone(&table), None).into(),
        admission: None,
    })
    .await
    .unwrap();
    register_test_source(&tx, session.rib_peer(), session.session_identity.id).await;
    tx.send(update).await.unwrap();
    assert_eq!(
        received_validation_routes(&tx, session.peer_ip).await[0].validation_state,
        RpkiValidation::Invalid
    );
    for delta in [None, Some(vec![vrp])] {
        tx.send(RibUpdate::ValidationTables {
            update: rustbgpd_rpki::RpkiTableUpdate::new(Arc::clone(&table), delta).into(),
            admission: None,
        })
        .await
        .unwrap();
        assert_eq!(
            received_validation_routes(&tx, session.peer_ip).await[0].validation_state,
            RpkiValidation::Invalid
        );
    }
    drop(tx);
    actor.await.unwrap();
}

/// Ingest `update` into a fresh RIB actor holding `vrps` and `aspa`, and
/// return the stored verdicts in prefix order.
async fn rib_stored_verdicts(
    update: RibUpdate,
    peer: IpAddr,
    vrps: &Arc<rustbgpd_rpki::VrpTable>,
    aspa: &Arc<rustbgpd_rpki::AspaTable>,
) -> Vec<(
    Prefix,
    rustbgpd_wire::RpkiValidation,
    rustbgpd_wire::AspaValidation,
)> {
    let (tx, rx) = mpsc::channel(16);
    let (_, query_rx) = mpsc::channel(1);
    let manager = rustbgpd_rib::RibManager::new(rx, query_rx, None, None, BgpMetrics::new())
        .with_local_as(65001);
    let actor = tokio::spawn(manager.run());
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate::new(Arc::clone(vrps), None).into(),
        admission: None,
    })
    .await
    .unwrap();
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate::new(Arc::clone(aspa), None).into(),
        admission: None,
    })
    .await
    .unwrap();
    let RibUpdate::RoutesReceived { session_id, .. } = &update else {
        panic!("fixture must carry received routes");
    };
    register_test_source(&tx, PeerId::from_addr(peer), *session_id).await;
    tx.send(update).await.unwrap();
    let mut verdicts: Vec<_> = received_validation_routes(&tx, peer)
        .await
        .iter()
        .map(|route| (route.prefix, route.validation_state, route.aspa_state))
        .collect();
    verdicts.sort_unstable_by_key(|&(prefix, _, _)| prefix);
    drop(tx);
    actor.await.unwrap();
    verdicts
}

/// The RIB keeps the session's verdicts when both used the same tables, so
/// the two must agree. Run one UPDATE through a real session (eBGP with an
/// import self-prepend, and iBGP), then ingest the batch as sent and with its
/// validation provenance removed; both RIBs must store the same verdicts.
/// Red proof: a session verdict that differs from RIB validation (for
/// example, dropping the per-prefix origin lookup) makes the kept verdicts
/// differ from the re-validated ones; sending no provenance fails the
/// pointer-identity check.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one end-to-end parity case per session type shares the fixture"
)]
async fn session_verdicts_equal_rib_validation_for_the_same_tables() {
    use rustbgpd_rpki::{AspaRecord, AspaTable, ValidationSnapshot, VrpEntry, VrpTable};
    use rustbgpd_wire::{AspaValidation, RpkiValidation};

    let valid = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let invalid = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let not_found = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32);
    let vrps = Arc::new(VrpTable::new(vec![
        VrpEntry {
            prefix: "192.0.2.0".parse().unwrap(),
            prefix_len: 24,
            max_len: 24,
            origin_asn: 65003,
        },
        VrpEntry {
            prefix: "198.51.100.0".parse().unwrap(),
            prefix_len: 24,
            max_len: 24,
            origin_asn: 65999,
        },
    ]));
    let aspa = Arc::new(AspaTable::new(vec![AspaRecord {
        customer_asn: 65003,
        provider_asns: vec![65002],
    }]));
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002, 65003])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
        PathAttribute::MpReachNlri(Box::new(rustbgpd_wire::MpReachNlri::unicast(
            Afi::Ipv6,
            "2001:db8::1".parse().unwrap(),
            vec![rustbgpd_wire::NlriEntry {
                path_id: 0,
                prefix: Prefix::V6(not_found),
            }],
        ))),
    ];

    for (remote_asn, expected_aspa) in [
        (65002, AspaValidation::Valid),
        (65001, AspaValidation::Unknown),
    ] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, remote_asn);
        let mut negotiated = negotiated_session(remote_asn, false);
        negotiated
            .negotiated_families
            .push((Afi::Ipv6, Safi::Unicast));
        install_test_negotiated_session(&mut session, negotiated);
        let (_snapshot_tx, snapshot_rx) = tokio::sync::watch::channel(ValidationSnapshot::new(
            Some(Arc::clone(&vrps)),
            Some(Arc::clone(&aspa)),
        ));
        session.validation_rx = Some(snapshot_rx);
        if remote_asn != 65001 {
            let mut statement = retention_statement(None, PolicyAction::Permit);
            statement.modifications.as_path_prepend =
                vec![rustbgpd_policy::AsPathPrepend::asn(65001, 1)];
            session.import_policy = Some(PolicyChain::new(vec![Policy {
                entries: vec![statement],
                default_action: PolicyAction::Deny,
            }]));
        }
        session
            .process_update(UpdateMessage::build(
                &[
                    Ipv4NlriEntry {
                        path_id: 0,
                        prefix: valid,
                    },
                    Ipv4NlriEntry {
                        path_id: 0,
                        prefix: invalid,
                    },
                ],
                &[],
                &attrs,
                true,
                false,
                Ipv4UnicastMode::Body,
            ))
            .await;
        let RibUpdate::RoutesReceived {
            peer,
            session_id,
            announced,
            withdrawn,
            flowspec_announced,
            flowspec_withdrawn,
            evpn_announced,
            evpn_withdrawn,
            validated_with,
        } = rib_rx.try_recv().expect("routes reach the RIB")
        else {
            panic!("expected RoutesReceived");
        };
        if remote_asn != 65001 {
            assert!(
                announced
                    .iter()
                    .all(|route| route.received_as_path.is_some()),
                "the import prepend changed the stored AS_PATH"
            );
        }
        let provenance = validated_with.expect("session sends its validation tables");
        assert!(std::sync::Weak::ptr_eq(
            provenance.vrp_table.as_ref().unwrap(),
            &Arc::downgrade(&vrps)
        ));
        assert!(std::sync::Weak::ptr_eq(
            provenance.aspa_table.as_ref().unwrap(),
            &Arc::downgrade(&aspa)
        ));
        let batch = |validated_with| RibUpdate::RoutesReceived {
            peer,
            session_id,
            announced: announced.clone(),
            withdrawn: withdrawn.clone(),
            flowspec_announced: flowspec_announced.clone(),
            flowspec_withdrawn: flowspec_withdrawn.clone(),
            evpn_announced: evpn_announced.clone(),
            evpn_withdrawn: evpn_withdrawn.clone(),
            validated_with,
        };

        let kept =
            rib_stored_verdicts(batch(Some(provenance.clone())), peer.addr(), &vrps, &aspa).await;
        let revalidated = rib_stored_verdicts(batch(None), peer.addr(), &vrps, &aspa).await;
        assert_eq!(kept, revalidated, "remote AS {remote_asn}");
        assert_eq!(
            kept,
            vec![
                (Prefix::V4(valid), RpkiValidation::Valid, expected_aspa),
                (Prefix::V4(invalid), RpkiValidation::Invalid, expected_aspa),
                (
                    Prefix::V6(not_found),
                    RpkiValidation::NotFound,
                    expected_aspa
                ),
            ],
            "remote AS {remote_asn}"
        );
    }
}

/// A route batch parked in the session's RIB backlog names its validation
/// tables weakly, so replacing them frees the old tables while it waits.
#[tokio::test]
async fn parked_rib_backlog_batch_does_not_keep_replaced_tables_alive() {
    use rustbgpd_rpki::{AspaRecord, AspaTable, ValidationSnapshot, VrpEntry, VrpTable};

    let valid_a = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let valid_b = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002, 65003])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 1);
    let negotiated = negotiated_session(65002, false);
    install_test_negotiated_session(&mut session, negotiated);
    let mut statement = retention_statement(None, PolicyAction::Permit);
    statement.modifications.as_path_prepend = vec![];
    session.import_policy = Some(PolicyChain::new(vec![Policy {
        entries: vec![statement],
        default_action: PolicyAction::Deny,
    }]));
    let vrps = || {
        Arc::new(VrpTable::new(vec![VrpEntry {
            prefix: "192.0.2.0".parse().unwrap(),
            prefix_len: 24,
            max_len: 24,
            origin_asn: 65003,
        }]))
    };
    let aspa = || {
        Arc::new(AspaTable::new(vec![AspaRecord {
            customer_asn: 65003,
            provider_asns: vec![65002],
        }]))
    };
    let (vrps_a, aspa_a) = (vrps(), aspa());
    let (snapshot_tx, snapshot_rx) = tokio::sync::watch::channel(ValidationSnapshot::new(
        Some(Arc::clone(&vrps_a)),
        Some(Arc::clone(&aspa_a)),
    ));
    session.validation_rx = Some(snapshot_rx);
    let update = |prefix| {
        UpdateMessage::build(
            &[Ipv4NlriEntry { path_id: 0, prefix }],
            &[],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        )
    };
    session.process_update(update(valid_a)).await;
    assert!(session.rib_backlog.is_empty());
    assert_eq!(session.rib_tx.capacity(), 0);
    let (vrps_b, aspa_b) = (vrps(), aspa());
    snapshot_tx.send_replace(ValidationSnapshot::new(
        Some(Arc::clone(&vrps_b)),
        Some(Arc::clone(&aspa_b)),
    ));
    session.process_update(update(valid_b)).await;
    assert_eq!(session.rib_backlog.len(), 1);
    let vrps_alive = [Arc::downgrade(&vrps_a), Arc::downgrade(&vrps_b)];
    let aspa_alive = [Arc::downgrade(&aspa_a), Arc::downgrade(&aspa_b)];
    snapshot_tx.send_replace(ValidationSnapshot::default());
    drop((vrps_a, aspa_a, vrps_b, aspa_b));
    assert!(
        vrps_alive.iter().all(|table| table.upgrade().is_none())
            && aspa_alive.iter().all(|table| table.upgrade().is_none()),
        "the parked batch kept a replaced validation table alive"
    );
}

/// RFC 6811 §2: an empty `AS_PATH` validates against the speaker's own AS
/// (Valid when covered by a VRP for own AS, Invalid when covered by a VRP for
/// another AS), while policy `origin-as` (`RouteContext.origin_asn`) remains
/// `None`.
#[tokio::test]
async fn empty_as_path_rpki_validates_against_local_as_without_altering_policy_origin_as() {
    use rustbgpd_rpki::{ValidationSnapshot, VrpEntry, VrpTable};
    use rustbgpd_wire::RpkiValidation;

    let own_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let foreign_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let table = Arc::new(VrpTable::new(vec![
        VrpEntry {
            prefix: IpAddr::V4(own_prefix.addr),
            prefix_len: 24,
            max_len: 24,
            origin_asn: 65001,
        },
        VrpEntry {
            prefix: IpAddr::V4(foreign_prefix.addr),
            prefix_len: 24,
            max_len: 24,
            origin_asn: 65009,
        },
    ]));

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65001);
    session.negotiated = Some(Arc::new(negotiated_session(65001, false)));
    let (_snapshot_tx, snapshot_rx) =
        tokio::sync::watch::channel(ValidationSnapshot::new(Some(Arc::clone(&table)), None));
    session.validation_rx = Some(snapshot_rx);
    // Deny if policy `route.origin-as` ever matched `65001`: proves RFC 6811
    // own-AS substitution is strictly RPKI validation input and does not leak
    // into `RouteContext.origin_asn` or policy `route.origin-as`.
    let file = rustbgpd_policy::rpol::RpolFile::parse(
        "policy ingress { term deny_origin { if route.origin-as == 65001 { reject } } term allow { accept } }",
    )
    .unwrap();
    let mut compiled = file
        .compile_policy("ingress", &[], &mut rustbgpd_policy::sets::SetStore::new())
        .unwrap();
    compiled.local_asn = Some(65001);
    session.import_policy = Some(PolicyChain::from_named(vec![
        rustbgpd_policy::NamedPolicy::from_rpol("ingress".into(), Arc::new(compiled)),
    ]));

    session
        .process_update(UpdateMessage::build(
            &[
                Ipv4NlriEntry {
                    path_id: 0,
                    prefix: own_prefix,
                },
                Ipv4NlriEntry {
                    path_id: 0,
                    prefix: foreign_prefix,
                },
            ],
            &[],
            &[
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath { segments: vec![] }),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
            ],
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;

    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().expect("route update")
    else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(
        announced.len(),
        2,
        "policy match_origin_asn = 65001 must not match an empty AS_PATH"
    );
    let by_prefix: std::collections::HashMap<Prefix, RpkiValidation> = announced
        .into_iter()
        .map(|route| (route.prefix, route.validation_state))
        .collect();
    assert_eq!(
        by_prefix[&Prefix::V4(own_prefix)],
        RpkiValidation::Valid,
        "empty AS_PATH with VRP for own AS must be Valid"
    );
    assert_eq!(
        by_prefix[&Prefix::V4(foreign_prefix)],
        RpkiValidation::Invalid,
        "empty AS_PATH with VRP for another AS must be Invalid"
    );
}

fn assert_ebgp_empty_path_verdicts(
    routes: &[rustbgpd_rib::Route],
    own_prefix: Ipv4Prefix,
    uncovered_prefix: Ipv4Prefix,
    stage: &str,
) {
    use rustbgpd_wire::RpkiValidation;
    let by_prefix: std::collections::HashMap<Prefix, RpkiValidation> = routes
        .iter()
        .map(|r| (r.prefix, r.validation_state))
        .collect();
    assert_eq!(
        by_prefix[&Prefix::V4(own_prefix)],
        RpkiValidation::Invalid,
        "{stage}: eBGP empty AS_PATH must stay Invalid for our own prefix"
    );
    assert_eq!(
        by_prefix[&Prefix::V4(uncovered_prefix)],
        RpkiValidation::NotFound,
        "{stage}: eBGP empty AS_PATH with no covering VRP must stay NotFound"
    );
}

/// RFC 6811 §2 + eBGP boundary: an empty `AS_PATH` from an eBGP peer must
/// never map to our own local AS (even when a VRP authorizes our own AS for
/// the prefix). It validates with origin `NONE` (`Invalid` when covered,
/// `NotFound` when uncovered) at receive time, on RIB admission revalidation,
/// and across both delta and full VRP cache updates.
#[tokio::test]
async fn ebgp_empty_as_path_is_invalid_for_own_prefix_on_receive_and_revalidation() {
    use rustbgpd_rpki::{ValidationSnapshot, VrpEntry, VrpTable};

    let own_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let uncovered_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let own_vrp = VrpEntry {
        prefix: IpAddr::V4(own_prefix.addr),
        prefix_len: 24,
        max_len: 24,
        origin_asn: 65001,
    };
    let table = Arc::new(VrpTable::new(vec![own_vrp.clone()]));

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    // Transparent route-server eBGP sessions exempt the first-AS check
    // (`first_as_check_exempt`), so an empty AS_PATH reaches RPKI validation.
    session.config.peer.local_role = Some(rustbgpd_wire::BgpRole::RouteServerClient);
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let (_snapshot_tx, snapshot_rx) =
        tokio::sync::watch::channel(ValidationSnapshot::new(Some(Arc::clone(&table)), None));
    session.validation_rx = Some(snapshot_rx);

    let nlri = [own_prefix, uncovered_prefix].map(|prefix| Ipv4NlriEntry { path_id: 0, prefix });
    let attrs = [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    session
        .process_update(UpdateMessage::build(
            &nlri,
            &[],
            &attrs,
            true,
            false,
            Ipv4UnicastMode::Body,
        ))
        .await;

    let mut update = rib_rx.try_recv().expect("route update");
    let (peer, session_id) = match &mut update {
        RibUpdate::RoutesReceived {
            peer,
            session_id,
            announced,
            validated_with,
            ..
        } => {
            assert_ebgp_empty_path_verdicts(announced, own_prefix, uncovered_prefix, "receive");
            // Strip validated_with so the RIB admission backstop revalidates.
            *validated_with = None;
            (*peer, *session_id)
        }
        _ => panic!("expected RoutesReceived"),
    };

    let (tx, rx) = mpsc::channel(16);
    let (_, query_rx) = mpsc::channel(1);
    let manager = rustbgpd_rib::RibManager::new(rx, query_rx, None, None, BgpMetrics::new())
        .with_local_as(65001);
    let actor = tokio::spawn(manager.run());
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::RpkiTableUpdate::new(Arc::clone(&table), None).into(),
        admission: None,
    })
    .await
    .unwrap();
    register_test_source(&tx, peer, session_id).await;
    tx.send(update).await.unwrap();
    assert_ebgp_empty_path_verdicts(
        &received_validation_routes(&tx, session.peer_ip).await,
        own_prefix,
        uncovered_prefix,
        "RIB admission backstop",
    );

    for (label, delta) in [
        ("VRP delta update", Some(vec![own_vrp])),
        ("VRP full reset", None),
    ] {
        tx.send(RibUpdate::ValidationTables {
            update: rustbgpd_rpki::RpkiTableUpdate::new(Arc::clone(&table), delta).into(),
            admission: None,
        })
        .await
        .unwrap();
        assert_ebgp_empty_path_verdicts(
            &received_validation_routes(&tx, session.peer_ip).await,
            own_prefix,
            uncovered_prefix,
            label,
        );
    }
    drop(tx);
    actor.await.unwrap();
}

/// Build an IPv4 unicast wire UPDATE from an RFC 6793 OLD speaker (two-octet
/// `AS_PATH`, optional four-octet `AS4_PATH` type 17).
fn old_speaker_update(
    prefix: Ipv4Prefix,
    as_path_2byte: &[u16],
    as4_path_4byte: Option<&[u32]>,
) -> UpdateMessage {
    let mut attrs = vec![
        0x40, 1, 1, 0, // ORIGIN = IGP
    ];
    // AS_PATH (type 2), single AS_SEQUENCE (type 2) of 2-octet ASNs.
    let as_path_val_len = 2 + as_path_2byte.len() * 2;
    attrs.extend_from_slice(&[
        0x40,
        2,
        u8::try_from(as_path_val_len).unwrap(),
        2,
        u8::try_from(as_path_2byte.len()).unwrap(),
    ]);
    for &asn in as_path_2byte {
        attrs.extend_from_slice(&asn.to_be_bytes());
    }
    // NEXT_HOP = 10.0.0.2
    attrs.extend_from_slice(&[0x40, 3, 4, 10, 0, 0, 2]);
    // Optional+Transitive AS4_PATH (type 17), single AS_SEQUENCE of 4-octet ASNs.
    if let Some(as4) = as4_path_4byte {
        let as4_val_len = 2 + as4.len() * 4;
        attrs.extend_from_slice(&[
            0xC0,
            17,
            u8::try_from(as4_val_len).unwrap(),
            2,
            u8::try_from(as4.len()).unwrap(),
        ]);
        for &asn in as4 {
            attrs.extend_from_slice(&asn.to_be_bytes());
        }
    }
    let mut nlri = vec![prefix.len];
    let prefix_bytes = usize::from(prefix.len.div_ceil(8));
    nlri.extend_from_slice(&prefix.addr.octets()[..prefix_bytes]);
    UpdateMessage {
        withdrawn_routes: Bytes::new(),
        path_attributes: Bytes::from(attrs),
        nlri: Bytes::from(nlri),
    }
}

async fn established_old_session(
    peer_asn: u32,
    aspa_table: Option<Arc<rustbgpd_rpki::AspaTable>>,
) -> (PeerSession, mpsc::Receiver<RibUpdate>) {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, peer_asn);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, peer_asn).await;
    while rib_rx.try_recv().is_ok() {}
    let mut negotiated = negotiated_session(peer_asn, false);
    negotiated.four_octet_as = false;
    install_test_negotiated_session(&mut session, negotiated);
    if let Some(table) = aspa_table {
        let (_tx, rx) = watch::channel(rustbgpd_rpki::ValidationSnapshot::new(None, Some(table)));
        session.validation_rx = Some(rx);
    }
    (session, rib_rx)
}

#[tokio::test]
async fn rfc_rule_rov_distinguishes_reconstructed_origin_from_low_word() {
    use rustbgpd_rpki::{ValidationSnapshot, VrpEntry, VrpTable};
    use rustbgpd_wire::{RpkiValidation, constants::AS_TRANS};

    let (mut session, mut rx) = established_old_session(65002, None).await;
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let origin = (1 << 16) + 65003;
    let (_tx, snapshot) = watch::channel(ValidationSnapshot::new(
        Some(Arc::new(VrpTable::new(vec![VrpEntry {
            prefix: IpAddr::V4(prefix.addr),
            prefix_len: 24,
            max_len: 24,
            origin_asn: origin,
        }]))),
        None,
    ));
    session.validation_rx = Some(snapshot);
    for (wire_origin, as4, expected) in [
        (AS_TRANS, Some([65002, origin]), RpkiValidation::Valid),
        (65003, None, RpkiValidation::Invalid),
    ] {
        session
            .process_update(old_speaker_update(
                prefix,
                &[65002, wire_origin],
                as4.as_ref().map(<[_; 2]>::as_slice),
            ))
            .await;
        let RibUpdate::RoutesReceived { announced, .. } = rx.try_recv().unwrap() else {
            panic!("expected route update");
        };
        assert_eq!(announced.len(), 1);
        assert_eq!(announced[0].validation_state, expected);
    }
}

/// A 4-byte-ASN peer that turns off the 4-octet AS capability negotiates
/// `AS_TRANS` (23456) and sends `AS_PATH [23456, 65003]` with
/// `AS4_PATH [4200000001, 65003]`. The first-AS check must accept the
/// matching received `AS_TRANS` before AS4 reconstruction, deliver the
/// reconstructed path to the RIB, and treat the neighbor ASN as unknown to
/// ASPA (rather than verifying the reconstructed path against 23456).
#[tokio::test]
async fn as_trans_peer_without_as4_capability_accepts_reconstructed_path_and_verifies_aspa() {
    use rustbgpd_rpki::{AspaRecord, AspaTable, aspa_verify};
    use rustbgpd_wire::AspaValidation;
    use rustbgpd_wire::constants::AS_TRANS;

    let as_trans = u32::from(AS_TRANS);
    let table = Arc::new(AspaTable::new(vec![
        AspaRecord {
            customer_asn: 65003,
            provider_asns: vec![4_200_000_001],
        },
        AspaRecord {
            customer_asn: 65004,
            provider_asns: vec![65099],
        },
    ]));
    let (mut session, mut rib_rx) =
        established_old_session(as_trans, Some(Arc::clone(&table))).await;

    // Before/after ASPA check: with neighbor_asn = Some(23456), verifying the
    // reconstructed path [4200000001, 65003] returns Invalid (precondition
    // mismatch against placeholder 23456). With neighbor_asn = None (unknown),
    // ASPA verifies the reconstructed path against the table -> Valid.
    let reconstructed = AsPath {
        segments: vec![AsPathSegment::AsSequence(vec![4_200_000_001, 65003])],
    };
    assert_eq!(
        aspa_verify::verify_detailed(
            &reconstructed,
            &table,
            aspa_verify::validation_context(as_trans, None),
        )
        .state,
        AspaValidation::Invalid,
        "verifying against placeholder AS_TRANS (23456) falsely marks the route Invalid"
    );
    let session_ctx = session.aspa_validation_context();
    assert_eq!(
        session_ctx.neighbor_asn, None,
        "AS_TRANS without 4-octet AS capability leaves the neighbor's real ASN unknown to ASPA"
    );
    assert_eq!(
        aspa_verify::verify_detailed(&reconstructed, &table, session_ctx).state,
        AspaValidation::Valid
    );

    // Authorized hop: 65003 -> 4200000001 => accepted and ASPA Valid.
    let valid_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    session
        .process_update(old_speaker_update(
            valid_prefix,
            &[AS_TRANS, 65003],
            Some(&[4_200_000_001, 65003]),
        ))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("reconstructed route from AS_TRANS peer must reach the RIB")
    else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(withdrawn.len(), 0);
    assert_eq!(announced[0].prefix, Prefix::V4(valid_prefix));
    assert_eq!(announced[0].aspa_state, AspaValidation::Valid);
    assert_eq!(
        announced[0].attributes.iter().find_map(|a| match a {
            PathAttribute::AsPath(p) => Some(p.clone()),
            _ => None,
        }),
        Some(reconstructed)
    );

    // Unauthorized hop: 65004 only authorizes 65099 => accepted at first-AS
    // check, evaluated as ASPA Invalid on the reconstructed hop.
    let invalid_prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 128), 25);
    session
        .process_update(old_speaker_update(
            invalid_prefix,
            &[AS_TRANS, 65004],
            Some(&[4_200_000_001, 65004]),
        ))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].aspa_state, AspaValidation::Invalid);

    // Unattested origin 65005 => accepted at first-AS check, ASPA Unknown.
    let unknown_prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    session
        .process_update(old_speaker_update(
            unknown_prefix,
            &[AS_TRANS, 65005],
            Some(&[4_200_000_001, 65005]),
        ))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].aspa_state, AspaValidation::Unknown);
}

/// Comparing against the received 2-octet `AS_PATH` before `AS4_PATH` merge
/// keeps the first-AS check active: a path from an `AS_TRANS` peer that does
/// not start with `AS_TRANS` (23456) on the wire is still refused.
#[tokio::test]
async fn as_trans_peer_without_as4_capability_still_refuses_wrong_received_first_as() {
    use rustbgpd_wire::constants::AS_TRANS;

    let (mut session, mut rib_rx) = established_old_session(u32::from(AS_TRANS), None).await;
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);

    // First install a valid route so a subsequent treat-as-withdraw emits a withdrawal.
    session
        .process_update(old_speaker_update(
            prefix,
            &[AS_TRANS, 65003],
            Some(&[4_200_000_001, 65003]),
        ))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib_rx.try_recv().unwrap() else {
        panic!("expected initial RoutesReceived");
    };
    assert_eq!(announced.len(), 1);

    // Replacement whose wire AS_PATH starts with 65099 instead of AS_TRANS (23456).
    session
        .process_update(old_speaker_update(
            prefix,
            &[65099, 65003],
            Some(&[4_200_000_001, 65003]),
        ))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib_rx
        .try_recv()
        .expect("wrong wire first-AS must be treated as withdraw")
    else {
        panic!("expected withdraw RoutesReceived");
    };
    assert_eq!(announced.len(), 0);
    assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

/// The accepted `AS_PATH` of the only route in the next delivery, or `None`
/// if nothing was announced.
fn delivered_as_path(rib_rx: &mut mpsc::Receiver<RibUpdate>) -> Option<Vec<AsPathSegment>> {
    let mut paths = Vec::new();
    while let Ok(update) = rib_rx.try_recv() {
        if let RibUpdate::RoutesReceived { announced, .. } = update {
            paths.extend(
                announced
                    .iter()
                    .map(|route| route.as_path().unwrap().segments.clone()),
            );
        }
    }
    assert!(paths.len() <= 1, "{paths:?}");
    paths.pop()
}

/// RFC 9324 local replay of one retained route with its effective path.
async fn replay_route(session: &mut PeerSession, prefix: Ipv4Prefix, as_path: Vec<u32>) {
    let mut parsed = rustbgpd_wire::ParsedUpdate::default();
    parsed.attributes = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(as_path)],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    parsed.announced = vec![Ipv4NlriEntry { path_id: 0, prefix }];
    session
        .process_local_replay(parsed, &std::collections::HashMap::new())
        .await;
}

/// The first-AS check of an `AS_TRANS` peer on literal attribute bytes, and the
/// path that reaches the RIB.
#[tokio::test]
async fn as_trans_peer_first_as_check_reads_the_received_as_path() {
    use rustbgpd_wire::constants::AS_TRANS;

    // Name, AS_PATH, AS4_PATH, accepted path.
    type Case<'a> = (&'a str, &'a [u8], &'a [u8], &'a Option<Vec<u32>>);

    const AS4: &[u8] = &[0xC0, 17, 10, 2, 2, 0xFA, 0x56, 0xEA, 1, 0, 0, 0xFD, 0xEB];
    const AS4_LONGER: &[u8] = &[
        0xC0, 17, 14, 2, 3, 0xFA, 0x56, 0xEA, 1, 0, 0, 0xFD, 0xEB, 0, 0, 0xFD, 0xEC,
    ];
    let merged = Some(vec![4_200_000_001, 65003]);
    let as_received = Some(vec![u32::from(AS_TRANS), 65003]);
    let cases: [Case; 8] = [
        (
            "no AS4_PATH",
            &[0x40, 2, 6, 2, 2, 0x5B, 0xA0, 0xFD, 0xEB],
            &[],
            &as_received,
        ),
        (
            // RFC 6793 section 4.2.3: the longer AS4_PATH is ignored.
            "longer AS4_PATH",
            &[0x40, 2, 6, 2, 2, 0x5B, 0xA0, 0xFD, 0xEB],
            AS4_LONGER,
            &as_received,
        ),
        (
            "extended length",
            &[0x50, 2, 0, 6, 2, 2, 0x5B, 0xA0, 0xFD, 0xEB],
            AS4,
            &merged,
        ),
        (
            "extended length, wrong first AS",
            &[0x50, 2, 0, 6, 2, 2, 0xFE, 0x4B, 0xFD, 0xEB],
            AS4,
            &None,
        ),
        (
            "two segments",
            &[0x40, 2, 8, 2, 1, 0x5B, 0xA0, 2, 1, 0xFD, 0xEB],
            AS4,
            &merged,
        ),
        ("empty AS_PATH", &[0x40, 2, 0], &[], &None),
        ("empty AS_PATH with AS4_PATH", &[0x40, 2, 0], AS4, &None),
        (
            "empty first segment",
            &[0x40, 2, 8, 2, 0, 2, 2, 0x5B, 0xA0, 0xFD, 0xEB],
            AS4,
            &None,
        ),
    ];
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    for (name, as_path, as4_path, expected) in cases {
        let (mut session, mut rib_rx) = established_old_session(u32::from(AS_TRANS), None).await;
        let attrs = [
            &[0x40, 1, 1, 0][..],
            as_path,
            &[0x40, 3, 4, 10, 0, 0, 2],
            as4_path,
        ]
        .concat();
        session
            .process_update(rfc7606_update(attrs, &[prefix]))
            .await;
        let delivered = delivered_as_path(&mut rib_rx)
            .map(|segments| AsPath { segments }.asns().collect::<Vec<_>>());
        assert_eq!(&delivered, expected, "{name}");
        assert_eq!(session.fsm.state(), SessionState::Established, "{name}");
        if expected.is_none() {
            assert_single_malformed_disposition(&session, "treat_as_withdraw");
        }
    }

    // Neither an empty first segment nor an AS_SET supplies a first AS.
    let (mut session, mut rib_rx) = established_old_session(u32::from(AS_TRANS), None).await;
    for raw in [
        &[0x40, 2, 8, 2, 0, 2, 2, 0x5B, 0xA0, 0xFD, 0xEB][..],
        &[0x40, 2, 4, 1, 1, 0x5B, 0xA0],
    ] {
        assert_eq!(
            session.aspa_first_as_mismatch(true, true, &[], Some(raw)),
            Some((None, u32::from(AS_TRANS))),
            "{raw:02x?}"
        );
    }

    // A retained route passed the check on arrival; its replay is not compared
    // with AS_TRANS.
    replay_route(&mut session, prefix, vec![4_200_000_001, 65003]).await;
    assert!(delivered_as_path(&mut rib_rx).is_some());
}

/// `MP_REACH_NLRI` announcements take the same check.
#[tokio::test]
async fn as_trans_peer_first_as_check_covers_ipv6() {
    use rustbgpd_wire::constants::AS_TRANS;

    for (first_as, accepted) in [(AS_TRANS, true), (65099, false)] {
        let (mut session, mut rib_rx) = established_old_session(u32::from(AS_TRANS), None).await;
        let mut negotiated = negotiated_session(u32::from(AS_TRANS), false);
        negotiated.four_octet_as = false;
        negotiated.negotiated_families = vec![(Afi::Ipv6, Safi::Unicast)];
        install_test_negotiated_session(&mut session, negotiated);
        let body = old_speaker_update(
            Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0),
            &[first_as, 65003],
            Some(&[4_200_000_001, 65003]),
        );
        // 2001:db8::/32
        let mp_reach = rfc7606_mp_reach(&[32, 0x20, 0x01, 0x0d, 0xb8]);
        session
            .process_update(rfc7606_update(
                [&body.path_attributes[..], &mp_reach].concat(),
                &[],
            ))
            .await;
        assert_eq!(
            delivered_as_path(&mut rib_rx),
            accepted.then(|| vec![AsPathSegment::AsSequence(vec![4_200_000_001, 65003])]),
            "{first_as}"
        );
    }
}

/// An OLD peer with its own two-octet ASN is checked on the effective path: it
/// cannot use `AS4_PATH` to remove its ASN. A live UPDATE and the replay of the
/// same path get the same answer.
#[tokio::test]
async fn two_octet_peer_cannot_hide_its_asn_in_as4_path() {
    use rustbgpd_wire::constants::AS_TRANS;

    // AS_PATH, AS4_PATH, effective path, accepted.
    type Case<'a> = (&'a [u16], &'a [u32], Vec<u32>, bool);

    let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let cases: [Case; 4] = [
        (
            &[65002, AS_TRANS],
            &[4_200_000_001],
            vec![65002, 4_200_000_001],
            true,
        ),
        (
            &[65099, AS_TRANS],
            &[4_200_000_001],
            vec![65099, 4_200_000_001],
            false,
        ),
        (&[65002], &[64999], vec![64999], false),
        (
            &[65002, AS_TRANS],
            &[64999, 4_200_000_001],
            vec![64999, 4_200_000_001],
            false,
        ),
    ];
    for (as_path, as4_path, effective, accepted) in cases {
        let expected = accepted.then(|| vec![AsPathSegment::AsSequence(effective.clone())]);
        let (mut session, mut rib_rx) = established_old_session(65002, None).await;
        assert_eq!(session.aspa_validation_context().neighbor_asn, Some(65002));
        session
            .process_update(old_speaker_update(prefix, as_path, Some(as4_path)))
            .await;
        assert_eq!(delivered_as_path(&mut rib_rx), expected, "{effective:?}");
        replay_route(&mut session, prefix, effective.clone()).await;
        assert_eq!(
            delivered_as_path(&mut rib_rx),
            expected,
            "replay of {effective:?}"
        );
    }
}

/// Rules 1 & 2 for `local_asn_mode = "prepend-both"`:
/// - First-AS check, loop check, RPKI origin, and ASPA initial check all see
///   the wire path sent by the neighbor (without added `local_asn`).
/// - Import policy and stored RIB `Route.attributes` see `[local_asn, ...]`.
/// - `Route.received_as_path` preserves the wire path (shared `Arc` per UPDATE)
///   with no new field on `Route`, so RIB ASPA revalidation on ASPA table
///   changes ignores `local_asn` and tracks the neighbor's real path.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "end-to-end prepend-both verification covering wire checks, import policy, and live RIB ASPA revalidation"
)]
async fn prepend_both_checks_use_wire_path_and_rib_aspa_revalidates_wire_path() {
    use rustbgpd_rpki::{AspaRecord, AspaTable, ValidationSnapshot, VrpEntry, VrpTable};
    use rustbgpd_wire::{AspaValidation, RpkiValidation};

    let v4_prefix = Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24);
    let v6_prefix = Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32);
    let vrp_table = Arc::new(VrpTable::new(vec![
        VrpEntry {
            prefix: IpAddr::V4(v4_prefix.addr),
            prefix_len: 24,
            max_len: 24,
            origin_asn: 65003,
        },
        VrpEntry {
            prefix: IpAddr::V6(v6_prefix.addr),
            prefix_len: 32,
            max_len: 32,
            origin_asn: 65003,
        },
    ]));
    let valid_table = Arc::new(AspaTable::new(vec![AspaRecord {
        customer_asn: 65003,
        provider_asns: vec![65002],
    }]));

    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    session.config.peer = session
        .config
        .peer
        .clone()
        .with_local_asn(65100)
        .with_local_asn_mode(rustbgpd_fsm::LocalAsnMode::PrependBoth);
    session.config.peer.local_role = Some(rustbgpd_wire::BgpRole::Provider);
    let mut negotiated = negotiated_session(65002, false);
    negotiated
        .negotiated_families
        .push((Afi::Ipv6, Safi::Unicast));
    install_test_negotiated_session(&mut session, negotiated);
    let (_snapshot_tx, snapshot_rx) = tokio::sync::watch::channel(ValidationSnapshot::new(
        Some(vrp_table),
        Some(Arc::clone(&valid_table)),
    ));
    session.validation_rx = Some(snapshot_rx);

    // Import policy checks that it sees the prepended local_asn (`^65100_`)
    // AND that RPKI + ASPA validation saw the wire path (`[65002, 65003]`).
    let file = rustbgpd_policy::rpol::RpolFile::parse(
        r#"as-path-set has_local { "^65100_" } policy ingress { term ok { if route.as-path in has_local && route.rpki == valid && route.aspa == valid { accept } else { reject } } }"#,
    )
    .unwrap();
    let compiled = file
        .compile_policy("ingress", &[], &mut rustbgpd_policy::sets::SetStore::new())
        .unwrap();
    session.install_import_policy(Some(PolicyChain::from_named(vec![
        rustbgpd_policy::NamedPolicy::from_rpol("ingress".into(), Arc::new(compiled)),
    ])));

    let build_v4_v6 = |asns: Vec<u32>| {
        UpdateMessage::build(
            &[Ipv4NlriEntry {
                path_id: 0,
                prefix: v4_prefix,
            }],
            &[],
            &[
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(asns)],
                }),
                PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
                PathAttribute::MpReachNlri(Box::new(rustbgpd_wire::MpReachNlri::unicast(
                    Afi::Ipv6,
                    "2001:db8::1".parse().unwrap(),
                    vec![rustbgpd_wire::NlriEntry {
                        path_id: 0,
                        prefix: Prefix::V6(v6_prefix),
                    }],
                ))),
            ],
            true,
            false,
            Ipv4UnicastMode::Body,
        )
    };

    // First-AS mismatch (65009 != 65002) is rejected before prepend.
    session
        .process_update(build_v4_v6(vec![65009, 65003]))
        .await;
    assert!(
        rib_rx.try_recv().is_err(),
        "wrong first-AS must be rejected"
    );

    // Loop containing local_asn (65100) or global_asn (65001) is rejected.
    session
        .process_update(build_v4_v6(vec![65002, 65100]))
        .await;
    assert!(
        rib_rx.try_recv().is_err(),
        "local_asn loop must be rejected"
    );
    session
        .process_update(build_v4_v6(vec![65002, 65001]))
        .await;
    assert!(
        rib_rx.try_recv().is_err(),
        "global_asn loop must be rejected"
    );

    // Valid wire path [65002, 65003]: passes first-AS, loop, RPKI, ASPA, and
    // import policy `^65100_`.
    session
        .process_update(build_v4_v6(vec![65002, 65003]))
        .await;
    let update = rib_rx
        .try_recv()
        .expect("valid prepend-both UPDATE must reach RIB");
    let RibUpdate::RoutesReceived { announced, .. } = &update else {
        panic!("expected RoutesReceived");
    };
    assert_eq!(announced.len(), 2);
    assert!(
        announced
            .iter()
            .all(|r| r.validation_state == RpkiValidation::Valid
                && r.aspa_state == AspaValidation::Valid)
    );
    for route in announced {
        assert_eq!(
            route.as_path().unwrap().asns().collect::<Vec<_>>(),
            vec![65100, 65002, 65003],
            "stored route must prepend local_asn"
        );
    }
    let received = announced[0]
        .received_as_path
        .as_ref()
        .expect("prepend-both must populate received_as_path");
    assert!(
        Arc::ptr_eq(received, announced[1].received_as_path.as_ref().unwrap()),
        "IPv4 and IPv6 routes from the same UPDATE must share one received_as_path Arc"
    );
    assert_eq!(
        received
            .as_ref()
            .as_ref()
            .unwrap()
            .asns()
            .collect::<Vec<_>>(),
        vec![65002, 65003]
    );

    // Rule 2: RIB ASPA table changes revalidate against the wire path (without 65100).
    let (tx, rx) = mpsc::channel(16);
    let (_, query_rx) = mpsc::channel(1);
    let manager = rustbgpd_rib::RibManager::new(rx, query_rx, None, None, BgpMetrics::new())
        .with_local_as(65001);
    let actor = tokio::spawn(manager.run());
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate::new(Arc::clone(&valid_table), None).into(),
        admission: None,
    })
    .await
    .unwrap();
    register_test_source(&tx, session.rib_peer(), session.session_identity.id).await;
    tx.send(update).await.unwrap();
    assert_eq!(
        received_validation_routes(&tx, session.peer_ip)
            .await
            .iter()
            .map(|r| r.aspa_state)
            .collect::<Vec<_>>(),
        vec![AspaValidation::Valid; 2]
    );

    // Changing ASPA for local_asn (65100) must NOT flip the routes.
    let with_local_asn_record = Arc::new(AspaTable::new(vec![
        AspaRecord {
            customer_asn: 65003,
            provider_asns: vec![65002],
        },
        AspaRecord {
            customer_asn: 65100,
            provider_asns: vec![65099],
        },
    ]));
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate::new(
            with_local_asn_record,
            Some([65100].into_iter().collect()),
        )
        .into(),
        admission: None,
    })
    .await
    .unwrap();
    assert_eq!(
        received_validation_routes(&tx, session.peer_ip)
            .await
            .iter()
            .map(|r| r.aspa_state)
            .collect::<Vec<_>>(),
        vec![AspaValidation::Valid; 2],
        "ASPA record for added local_asn must not affect route verdict"
    );

    // Changing ASPA for customer 65003 flips both IPv4 and IPv6 routes to Invalid.
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate::new(
            Arc::new(AspaTable::new(vec![AspaRecord {
                customer_asn: 65003,
                provider_asns: vec![65099],
            }])),
            Some([65003].into_iter().collect()),
        )
        .into(),
        admission: None,
    })
    .await
    .unwrap();
    assert_eq!(
        received_validation_routes(&tx, session.peer_ip)
            .await
            .iter()
            .map(|r| r.aspa_state)
            .collect::<Vec<_>>(),
        vec![AspaValidation::Invalid; 2]
    );

    // Restoring 65003 -> 65002 flips both routes back to Valid.
    tx.send(RibUpdate::ValidationTables {
        update: rustbgpd_rpki::AspaTableUpdate::new(
            valid_table,
            Some([65003].into_iter().collect()),
        )
        .into(),
        admission: None,
    })
    .await
    .unwrap();
    assert_eq!(
        received_validation_routes(&tx, session.peer_ip)
            .await
            .iter()
            .map(|r| r.aspa_state)
            .collect::<Vec<_>>(),
        vec![AspaValidation::Valid; 2]
    );

    drop(tx);
    actor.await.unwrap();
}
