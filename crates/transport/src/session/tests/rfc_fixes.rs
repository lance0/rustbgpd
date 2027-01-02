use super::notification::capture_session_logs;
use super::rfc7606::malformed_cause_rows;
use super::*;

async fn established() -> (PeerSession, mpsc::Receiver<RibUpdate>, TcpStream) {
    let (mut session, mut rx) = make_test_session_with_rib(65001, 65002);
    let (client, server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    install_dual_stack_session(&mut session, false);
    rfc7606_drain(&mut rx);
    (session, rx, server)
}

#[tokio::test]
async fn rfc_fix_classic_eor_requires_empty_wire_attributes() {
    let (mut session, mut rx, _server) = established().await;
    session
        .process_update(rfc7606_update(vec![0x80, 254, 1, 42], &[]))
        .await;
    assert!(session.received_eor_families.is_empty());
    assert!(rx.try_recv().is_err());
    session.process_update(rfc7606_update(vec![], &[])).await;
    assert!(matches!(
        rx.try_recv(),
        Ok(RibUpdate::EndOfRib { afi: Afi::Ipv4, .. })
    ));
}

#[tokio::test]
async fn rfc_fix_replay_never_completes_ipv4() {
    let (mut session, mut rx, _server) = established().await;
    let empty = rfc7606_update(vec![], &[])
        .parse_revised(true, false, false, &[])
        .unwrap();
    session
        .process_local_replay(empty.update, &HashMap::new())
        .await;
    assert!(session.received_eor_families.is_empty());
    assert!(rx.try_recv().is_err());
}

fn runtime() -> tokio::runtime::Runtime {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap()
}

#[test]
fn rfc_fix_self_hop_withdraws_only_its_family_and_warns_once() {
    let rt = runtime();
    for local in ["192.0.2.1", "2001:db8::1"] {
        let (mut session, mut rx, _server) = rt.block_on(established());
        let local = local.parse::<IpAddr>().unwrap();
        let stamp = session.connection.as_mut().unwrap();
        stamp.local.set_ip(local);
        stamp.remote.set_ip(session.peer_ip);
        let v4 = Prefix::V4(v4_prefix(9));
        let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));
        let (bad, good) = if local.is_ipv4() { (v4, v6) } else { (v6, v4) };
        assert!(session.remember_known_path(bad, 0));
        let mut attrs = rfc7606_attr_bytes(&[]);
        attrs[16..20].copy_from_slice(&[192, 0, 2, 1]);
        attrs.extend(rfc7606_mp_reach(&[32, 0x20, 1, 0x0d, 0xb8]));
        let update = rfc7606_update(attrs, &[v4_prefix(9)]);
        let logs = capture_session_logs(|| {
            for _ in 0..2 {
                rt.block_on(session.process_update(update.clone()));
            }
        });
        for i in 0..2 {
            let RibUpdate::RoutesReceived {
                announced,
                withdrawn,
                ..
            } = rx.try_recv().unwrap()
            else {
                panic!("expected replacement");
            };
            assert_eq!(announced.len(), 1);
            assert_eq!(announced[0].prefix, good);
            if i == 0 {
                assert_eq!(withdrawn, vec![(bad, 0)]);
            }
        }
        assert_eq!(
            logs.iter()
                .filter(|e| e.get("next_hop") == Some(&local.to_string()))
                .count(),
            1
        );
        assert_eq!(update_malformed_count(&session, "treat_as_withdraw"), 2);
        let expected_type = if local.is_ipv4() { "3" } else { "14" };
        assert_eq!(
            malformed_cause_rows(&session),
            vec![(
                expected_type.into(),
                "invalid_next_hop".into(),
                "treat_as_withdraw".into(),
                2.0
            )],
            "local address {local}"
        );
        assert_eq!(session.fsm.state(), SessionState::Established);
    }
}

/// A self-hop UPDATE is not a malformed UPDATE: it must not spend the
/// connection's malformed-withdrawal warning schedule.
#[test]
fn rfc_fix_self_hop_does_not_spend_the_malformed_warning_schedule() {
    let rt = runtime();
    let (mut session, _rx, _server) = rt.block_on(established());
    set_local(&mut session, "192.0.2.1");
    let prefix = v4_prefix(9);
    for _ in 0..2 {
        rt.block_on(session.process_update(rfc7606_update(self_hop_attrs(), &[prefix])));
    }
    let mut invalid_origin = rfc7606_attr_bytes(&[]);
    invalid_origin[3] = 9;
    let events = capture_session_logs(|| {
        rt.block_on(session.process_update(rfc7606_update(invalid_origin, &[prefix])));
    });
    assert_eq!(
        events
            .iter()
            .filter(|e| e.contains_key("decoder_disposition"))
            .count(),
        1,
        "the malformed UPDATE's warning must still log: {events:?}"
    );
}

#[tokio::test]
async fn rfc_fix_vpn_self_hop_withdraws_exact_path() {
    let (mut session, mut rx, _server) = established().await;
    let family = (Afi::Ipv4, Safi::MplsVpn);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.negotiated_families = vec![family];
    negotiated
        .add_path_families
        .insert(family, AddPathMode::Both);
    install_test_negotiated_session(&mut session, negotiated);
    let local = "192.0.2.1".parse().unwrap();
    let stamp = session.connection.as_mut().unwrap();
    stamp.local.set_ip(local);
    stamp.remote.set_ip(session.peer_ip);
    let mut reach = empty_nonunicast_reach(family.0, family.1, session.peer_ip);
    reach.vpn_announced.push(rustbgpd_wire::VpnNlriEntry {
        path_id: 13,
        nlri: make_vpn_rib_route(3).nlri,
    });
    session
        .process_update(nonunicast_update(
            nonunicast_accepted_attrs(),
            reach.clone(),
            None,
            true,
        ))
        .await;
    let RibUpdate::VpnRoutesReceived { announced, .. } = rx.try_recv().unwrap() else {
        panic!("expected VPN announcement");
    };
    let key = announced[0].key();
    assert_eq!(key.path_id, 13);
    reach.next_hop = local;
    session
        .process_update(nonunicast_update(
            nonunicast_accepted_attrs(),
            reach,
            None,
            true,
        ))
        .await;
    let RibUpdate::VpnRoutesReceived {
        announced,
        withdrawn,
        ..
    } = rx.try_recv().unwrap()
    else {
        panic!("expected VPN withdrawal");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![key]);
}

#[tokio::test]
async fn rfc_fix_invalid_replacement_retires_policy_denial() {
    use rustbgpd_telemetry::reason_labels::ImportRejectReason;
    let chain = PolicyChain::new(vec![Policy {
        entries: vec![],
        default_action: PolicyAction::Deny,
    }]);
    let (mut session, _) = retention_session_with_chain(Some(chain), |_| {});
    session.connection = Some(super::super::ConnectionStamp {
        local: "192.0.2.1:179".parse().unwrap(),
        remote: session.config.remote_addr,
        vrf: None,
        carrier: None,
    });
    let prefix = v4_prefix(20);
    session
        .process_update(retention_update(&[prefix], &[]))
        .await;
    assert_eq!(
        session.rejected_routes.snapshot()[0].1.reason,
        ImportRejectReason::PolicyReject
    );
    let mut attrs = rfc7606_attr_bytes(&[]);
    attrs[16..20].copy_from_slice(&[192, 0, 2, 1]);
    session
        .process_update(rfc7606_update(attrs, &[prefix]))
        .await;
    let entries = session.rejected_routes.snapshot();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].0, retention_key(prefix));
    assert_eq!(entries[0].1.reason, ImportRejectReason::TreatAsWithdraw);
    assert_eq!(entries[0].1.detail.as_deref(), Some("local_next_hop"));
    assert_eq!(
        entries[0].1.next_hop,
        Some("192.0.2.1".parse::<IpAddr>().unwrap())
    );
}

/// The listing names the next hop that caused the rejection: of the body, of
/// `MP_REACH_NLRI`, or its link-local companion. A multicast prefix with a
/// good next hop keeps its own reason.
#[tokio::test]
async fn rfc_fix_rejected_routes_name_the_offending_next_hop() {
    let body: IpAddr = "192.0.2.1".parse().unwrap();
    let global: IpAddr = "2001:db8::1".parse().unwrap();
    let companion: IpAddr = "fe80::1".parse().unwrap();
    let peer: IpAddr = "10.0.0.2".parse().unwrap();
    let group = Ipv4Prefix::new(Ipv4Addr::new(224, 0, 0, 0), 4);
    let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));
    let group6 = Prefix::V6(Ipv6Prefix::new("ff00::".parse().unwrap(), 8));
    let (local_hop, multicast) = ("local_next_hop", "multicast_destination");
    for (local, body_hop, link_local, expected) in [
        (
            body,
            body,
            false,
            vec![
                (Prefix::V4(v4_prefix(9)), local_hop, body),
                (Prefix::V4(group), local_hop, body),
                (group6, multicast, global),
            ],
        ),
        (
            global,
            peer,
            false,
            vec![
                (Prefix::V4(group), multicast, peer),
                (v6, local_hop, global),
                (group6, local_hop, global),
            ],
        ),
        (
            companion,
            peer,
            true,
            vec![
                (Prefix::V4(group), multicast, peer),
                (v6, local_hop, companion),
                (group6, local_hop, companion),
            ],
        ),
    ] {
        let (mut session, _) = retention_session_with_chain(None, |_| {});
        install_dual_stack_session(&mut session, false);
        session.connection = Some(super::super::ConnectionStamp {
            local: SocketAddr::new(local, 179),
            remote: session.config.remote_addr,
            vrf: None,
            carrier: None,
        });
        let IpAddr::V4(hop) = body_hop else {
            panic!("an IPv4 body has an IPv4 next hop")
        };
        let mut attrs = rfc7606_attr_bytes(&[]);
        attrs[16..20].copy_from_slice(&hop.octets());
        let mut mp = rfc7606_mp_reach(&[32, 0x20, 1, 0x0d, 0xb8, 8, 0xff]);
        if link_local {
            let IpAddr::V6(companion) = companion else {
                unreachable!()
            };
            mp[2] += 16;
            mp[6] = 32;
            mp.splice(23..23, companion.octets());
        }
        attrs.extend(mp);
        session
            .process_update(rfc7606_update(attrs, &[v4_prefix(9), group]))
            .await;
        let mut listed: Vec<_> = (session.rejected_routes.snapshot().into_iter())
            .map(|(key, entry)| (key.prefix, entry.detail.unwrap(), entry.next_hop.unwrap()))
            .collect();
        let mut expected: Vec<_> = (expected.into_iter())
            .map(|(prefix, detail, hop)| (prefix, detail.to_owned(), hop))
            .collect();
        listed.sort_by_key(|row| row.0.to_string());
        expected.sort_by_key(|row| row.0.to_string());
        assert_eq!(listed, expected, "local address {local}");
    }
}

#[tokio::test]
async fn rfc_fix_same_address_session_allows_peer_hop() {
    let (mut session, mut rx, _server) = established().await;
    let stamp = session.connection.as_mut().unwrap();
    stamp.local.set_ip(session.peer_ip);
    stamp.remote.set_ip(session.peer_ip);
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&[]), &[v4_prefix(9)]))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rx.try_recv().unwrap() else {
        panic!("expected announcement");
    };
    assert_eq!(announced[0].next_hop, session.peer_ip);
}

#[test]
fn rfc_fix_multicast_withdraws_old_keys_and_keeps_unicast_siblings() {
    let rt = runtime();
    let (mut session, mut rx, _server) = rt.block_on(established());
    let group = Ipv4Prefix::new(Ipv4Addr::new(224, 0, 0, 0), 4);
    let group6 = Ipv6Prefix::new("ff00::".parse().unwrap(), 8);
    let wide = Ipv4Prefix::new(Ipv4Addr::new(224, 0, 0, 0), 3);
    assert!(session.remember_known_path(Prefix::V4(group), 0));
    assert!(session.remember_known_path(Prefix::V6(group6), 0));
    let mp = rfc7606_mp_reach(&[8, 0xff, 32, 0x20, 1, 0x0d, 0xb8]);
    let update = rfc7606_update(rfc7606_attr_bytes(&mp), &[group, wide, v4_prefix(3)]);
    let logs = capture_session_logs(|| {
        for _ in 0..4 {
            rt.block_on(session.process_update(update.clone()));
        }
    });
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rx.try_recv().unwrap()
    else {
        panic!("expected mixed update");
    };
    assert_eq!(withdrawn.len(), 2);
    assert!(withdrawn.contains(&(Prefix::V4(group), 0)));
    assert!(withdrawn.contains(&(Prefix::V6(group6), 0)));
    assert_eq!(announced.len(), 3);
    for prefix in [
        Prefix::V4(wide),
        Prefix::V4(v4_prefix(3)),
        Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32)),
    ] {
        assert!(announced.iter().any(|route| route.prefix == prefix));
    }
    let warnings = logs
        .iter()
        .filter(|e| e.get("message").is_some_and(|m| m.contains("multicast")))
        .count();
    assert_eq!(warnings, 3, "first warning and then powers of two");
    assert_eq!(session.known_prefix_count(), 3);
}

#[test]
fn rfc_fix_fatal_attribute_dump_includes_independent_add_path_nlri() {
    let rt = runtime();
    let (mut session, _rx, _server) = rt.block_on(established());
    install_dual_stack_session(&mut session, true);
    let update = UpdateMessage {
        withdrawn_routes: Bytes::from_static(&[0, 0, 0, 7, 24, 192, 0, 2]),
        path_attributes: Bytes::from(rfc7606_attr_bytes(&[
            0x80, 15, 8, 0, 2, 1, 32, 0x20, 1, 0x0d, 0xb8, // independent MP withdrawal
            0x80, 14, 2, 0, 1, // truncated MP_REACH
        ])),
        nlri: Bytes::from_static(&[0, 0, 0, 9, 24, 203, 0, 113]),
    };
    let hex = super::inbound::full_update_hex(&update);
    let logs = super::notification::capture_session_logs_with_dumps(|| {
        rt.block_on(session.process_update(update));
    });
    assert_ne!(session.fsm.state(), SessionState::Established);
    let dump = logs
        .iter()
        .find(|e| e.get("update_message_hex") == Some(&hex))
        .expect("missing RFC 7606 dump");
    assert_eq!(dump["level"], "DEBUG");
    assert!(dump["nlri_involved"].contains("192.0.2.0/24 path-id 7"));
    assert!(dump["nlri_involved"].contains("203.0.113.0/24 path-id 9"));
    assert!(dump["nlri_involved"].contains("2001:db8::/32"));
}

fn addpath_update(attrs: Vec<u8>, announced: &[u8], withdrawn: &[u8]) -> UpdateMessage {
    UpdateMessage {
        withdrawn_routes: Bytes::copy_from_slice(withdrawn),
        path_attributes: Bytes::from(attrs),
        nlri: Bytes::copy_from_slice(announced),
    }
}

fn set_local(session: &mut PeerSession, local: &str) {
    let stamp = session.connection.as_mut().unwrap();
    stamp.local.set_ip(local.parse().unwrap());
    stamp.remote.set_ip(session.peer_ip);
}

fn self_hop_attrs() -> Vec<u8> {
    let mut attrs = rfc7606_attr_bytes(&[]);
    attrs[16..20].copy_from_slice(&[192, 0, 2, 1]);
    attrs
}

/// One Add-Path identity goes, its sibling and the prefix count stay. An
/// explicit withdrawal in the same UPDATE is not delivered twice.
#[tokio::test]
async fn rfc_fix_add_path_self_hop_retires_one_identity_once() {
    for local_refresh in [false, true] {
        let (mut session, mut rx, _server) = established().await;
        install_dual_stack_session(&mut session, true);
        set_local(&mut session, "192.0.2.1");
        let both = [0, 0, 0, 1, 24, 203, 0, 9, 0, 0, 0, 2, 24, 203, 0, 9];
        let one = &both[..8];
        for (round, explicit) in [&[][..], one].into_iter().enumerate() {
            session
                .process_update(addpath_update(rfc7606_attr_bytes(&[]), &both, &[]))
                .await;
            rfc7606_drain(&mut rx);
            if local_refresh && round == 0 {
                session.begin_refresh_accounting(Afi::Ipv4, Safi::Unicast);
            }
            session
                .process_update(addpath_update(self_hop_attrs(), one, explicit))
                .await;
            let RibUpdate::RoutesReceived {
                announced,
                withdrawn,
                ..
            } = rx.try_recv().unwrap()
            else {
                panic!("expected a withdrawal");
            };
            assert!(announced.is_empty());
            assert_eq!(withdrawn, vec![(Prefix::V4(v4_prefix(9)), 1)]);
            assert!(rx.try_recv().is_err());
            assert_eq!(session.known_prefix_count(), 1, "path 2 still counts");
        }
        session
            .process_update(addpath_update(vec![], &[], &both[8..]))
            .await;
        assert_eq!(session.known_prefix_count(), 0);
    }
}

/// `MP_UNREACH` and `MP_REACH` name one prefix, and the hop is ours.
#[tokio::test]
async fn rfc_fix_mp_withdraw_and_self_hop_is_one_withdrawal() {
    let (mut session, mut rx, _server) = established().await;
    set_local(&mut session, "2001:db8::1");
    let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));
    assert!(session.remember_known_path(v6, 0));
    let mut extra = vec![0x80, 15, 8, 0, 2, 1, 32, 0x20, 1, 0x0d, 0xb8];
    extra.extend(rfc7606_mp_reach(&[32, 0x20, 1, 0x0d, 0xb8]));
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&extra), &[]))
        .await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rx.try_recv().unwrap()
    else {
        panic!("expected routes");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn, vec![(v6, 0)]);
    assert_eq!(session.known_prefix_count(), 0);
}

/// An attribute-only UPDATE without NLRI is neither End-of-RIB nor an error.
#[tokio::test]
async fn rfc_fix_attributes_without_nlri_are_not_end_of_rib() {
    let (mut session, mut rx, _server) = established().await;
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&[]), &[]))
        .await;
    assert!(session.received_eor_families.is_empty());
    assert!(!matches!(rx.try_recv(), Ok(RibUpdate::EndOfRib { .. })));
    assert_eq!(session.fsm.state(), SessionState::Established);
}

/// A reflector or an external peer can return our own route with our next
/// hop. That is a loop, not a malformed UPDATE worth a warning or an alert.
#[test]
fn rfc_fix_looped_route_with_own_hop_is_not_malformed() {
    let rt = runtime();
    for reflected in [false, true] {
        let (mut session, mut rx, _server) = rt.block_on(established());
        let mut attrs = self_hop_attrs();
        if reflected {
            session.config.peer.remote_asn = 65001;
            let mut negotiated = negotiated_session(65001, false);
            negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast)];
            install_test_negotiated_session(&mut session, negotiated);
            attrs.extend([0x40, 5, 4, 0, 0, 0, 100]); // LOCAL_PREF
            attrs.extend([0x80, 9, 4]); // ORIGINATOR_ID is this router
            attrs.extend(session.config.peer.local_router_id.octets());
        } else {
            // AS_PATH [65002, 65001]: the peer sends our route back.
            attrs[6] = 10;
            attrs[8] = 2;
            attrs.splice(13..13, [0, 0, 0xFD, 0xE9]);
        }
        set_local(&mut session, "192.0.2.1");
        let prefix = v4_prefix(9);
        assert!(session.remember_known_path(Prefix::V4(prefix), 0));
        let logs = capture_session_logs(|| {
            rt.block_on(session.process_update(rfc7606_update(attrs, &[prefix])));
        });
        assert!(logs.iter().all(|event| !event.contains_key("next_hop")));
        assert_eq!(
            update_malformed_count(&session, "treat_as_withdraw"),
            0,
            "reflected: {reflected}"
        );
        let RibUpdate::RoutesReceived { withdrawn, .. } = rx.try_recv().unwrap() else {
            panic!("expected a withdrawal");
        };
        assert_eq!(withdrawn, vec![(Prefix::V4(prefix), 0)]);
    }
}
