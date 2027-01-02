use super::*;

async fn established() -> (PeerSession, mpsc::Receiver<RibUpdate>, TcpStream) {
    let (mut session, mut rib) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    rfc7606_drain(&mut rib);
    assert!(matches!(
        read_single_bgp_message(&mut server).await,
        Message::Open(_)
    ));
    assert_eq!(
        read_single_bgp_message(&mut server).await,
        Message::Keepalive
    );
    (session, rib, server)
}

async fn receive(session: &mut PeerSession, message: Message) {
    session
        .read_buf
        .buf
        .extend_from_slice(&rustbgpd_wire::encode_message(&message).unwrap());
    session.process_read_buffer().await;
}

async fn install_v4(
    session: &mut PeerSession,
    rib: &mut mpsc::Receiver<RibUpdate>,
    prefix: Ipv4Prefix,
) {
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&[]), &[prefix]))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib.try_recv().unwrap() else {
        panic!("expected clean announcement");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, Prefix::V4(prefix));
}

#[tokio::test]
async fn rfc_rule_malformed_replacement_keeps_explicit_mp_withdrawal() {
    let (mut session, mut rib, _server) = established().await;
    install_dual_stack_session(&mut session, false);
    let v4 = v4_prefix(113);
    install_v4(&mut session, &mut rib, v4).await;
    let v6 = Prefix::V6(Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32));
    let reach = rfc7606_mp_reach(&[32, 0x20, 1, 0x0d, 0xb8]);
    session
        .process_update(rfc7606_update(rfc7606_attr_bytes(&reach), &[]))
        .await;
    let RibUpdate::RoutesReceived { announced, .. } = rib.try_recv().unwrap() else {
        panic!("expected IPv6 announcement");
    };
    assert_eq!(announced.len(), 1);
    assert_eq!(announced[0].prefix, v6);

    let attrs = rfc7606_attr_bytes(&[
        0x80, 15, 8, 0, 2, 1, 32, 0x20, 1, 0x0d, 0xb8, // MP_UNREACH
        0x80, 4, 3, 0, 0, 1, // short MED
    ]);
    session.process_update(rfc7606_update(attrs, &[v4])).await;
    let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = rib.try_recv().unwrap()
    else {
        panic!("expected explicit and synthetic withdrawals");
    };
    assert!(announced.is_empty());
    assert_eq!(withdrawn.len(), 2);
    assert!(withdrawn.contains(&(v6, 0)));
    assert!(withdrawn.contains(&(Prefix::V4(v4), 0)));
    assert_eq!(session.known_prefix_count(), 0);
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert_single_malformed_disposition(&session, "treat_as_withdraw");
}

#[tokio::test]
async fn rfc_rule_body_replacement_uses_total_attribute_length_and_withdraws() {
    let prefix = v4_prefix(113);
    let mandatory = rfc7606_attr_bytes(&[]);
    for attrs in [
        mandatory[..13].to_vec(), // ORIGIN and AS_PATH only: missing NEXT_HOP
        vec![],                   // both section lengths zero, but still a /24
        rfc7606_attr_bytes(&[0x80, 4, 4, 0]), // MED length runs into the /24
    ] {
        let (mut session, mut rib, _server) = established().await;
        install_v4(&mut session, &mut rib, prefix).await;
        receive(
            &mut session,
            Message::Update(rfc7606_update(attrs, &[prefix])),
        )
        .await;
        let RibUpdate::RoutesReceived {
            announced,
            withdrawn,
            ..
        } = rib.try_recv().unwrap()
        else {
            panic!("expected withdrawal for malformed replacement");
        };
        assert!(announced.is_empty());
        assert_eq!(withdrawn, [(Prefix::V4(prefix), 0)]);
        assert!(rib.try_recv().is_err());
        assert!(session.received_eor_families.is_empty());
        assert_eq!(session.fsm.state(), SessionState::Established);
        assert_single_malformed_disposition(&session, "treat_as_withdraw");
    }
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_attributes_alone_renew_hold_without_end_of_rib() {
    let (mut session, mut rib, _server) = established().await;
    let before = session.timers.hold.as_ref().unwrap().deadline();
    tokio::time::advance(Duration::from_secs(10)).await;
    let attrs = rfc7606_attr_bytes(&[])[..13].to_vec(); // ORIGIN and AS_PATH
    receive(&mut session, Message::Update(rfc7606_update(attrs, &[]))).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert!(session.timers.hold.as_ref().unwrap().deadline() > before);
    assert!(session.received_eor_families.is_empty());
    assert!(rib.try_recv().is_err());
}

#[tokio::test]
async fn rfc_rule_semantic_next_hop_errors_never_reset_or_notify() {
    for hop in [[10, 0, 0, 1], [192, 0, 2, 99]] {
        let (mut session, mut rib, _server) = established().await;
        // Model a directly connected eBGP session rather than the loopback
        // socket used to carry the fixture's OPEN and KEEPALIVE.
        session.connection = Some(super::super::ConnectionStamp {
            local: "10.0.0.1:179".parse().unwrap(),
            remote: "10.0.0.2:41234".parse().unwrap(),
            vrf: None,
            carrier: None,
        });
        let prefix = v4_prefix(113);
        install_v4(&mut session, &mut rib, prefix).await;
        let mut attrs = rfc7606_attr_bytes(&[]);
        attrs[16..20].copy_from_slice(&hop);
        receive(
            &mut session,
            Message::Update(rfc7606_update(attrs, &[prefix])),
        )
        .await;
        assert_eq!(session.fsm.state(), SessionState::Established);
        assert_eq!(session.config.neighbor_counters.notifications_sent(), 0);
        // Acceptance versus withdrawal is a separate rule. Either way, a
        // subsequent good route must reach the RIB on this same session.
        rfc7606_drain(&mut rib);
        install_v4(&mut session, &mut rib, v4_prefix(114)).await;
    }
}

async fn assert_update_reset(attrs: Vec<u8>, body: &[Ipv4Prefix], subcode: u8, data: &[u8]) {
    let (mut session, _rib, mut server) = established().await;
    receive(&mut session, Message::Update(rfc7606_update(attrs, body))).await;
    assert_eq!(session.fsm.state(), SessionState::Idle);
    let notification = read_until_notification(&mut server).await;
    assert_eq!(
        (notification.code.as_u8(), notification.subcode),
        (3, subcode)
    );
    assert_eq!(notification.data.as_ref(), data);
}

#[tokio::test]
async fn rfc_rule_duplicate_mp_reach_and_short_final_mp_prefix_reset() {
    let reach = rfc7606_mp_reach(&[]);
    let body = [v4_prefix(113)];
    assert_update_reset(rfc7606_attr_bytes(&reach.repeat(2)), &body, 1, &[]).await;
    // Complete attribute values: the last /64 has only seven prefix octets.
    let short = [64, 0x20, 1, 0x0d, 0xb8, 0, 1, 0];
    let mut unreach = vec![0x80, 15, 11, 0, 2, 1];
    unreach.extend(short);
    for attr in [rfc7606_mp_reach(&short), unreach] {
        assert_update_reset(rfc7606_attr_bytes(&attr), &body, 9, &attr).await;
    }
}

#[tokio::test]
async fn rfc_rule_no_reachable_nlri_reset_returns_exact_attribute_data() {
    let mandatory = rfc7606_attr_bytes(&[]);
    for (present, missing) in [(&mandatory[4..13], 1), (&mandatory[..4], 2)] {
        let mut attrs = rfc7606_mp_reach(&[]);
        attrs.extend_from_slice(present);
        assert_update_reset(attrs, &[], 3, &[missing]).await;
    }
    for (attr, subcode) in [
        (&[0x40, 99, 1, 42][..], 2),
        (&[0x50, 99, 0, 1, 42], 2),
        (&[0x40, 1, 1, 5], 6),
    ] {
        assert_update_reset(attr.to_vec(), &[], subcode, attr).await;
    }
}

#[tokio::test]
async fn rfc_rule_higher_open_version_returns_supported_version() {
    let (mut session, _rib) = make_test_session_with_rib(65001, 65002);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    let mut open = notification_gr_open(false);
    open.version = 5;
    receive(&mut session, Message::Open(open)).await;
    assert_eq!(session.fsm.state(), SessionState::Idle);
    let notification = read_until_notification(&mut server).await;
    assert_eq!((notification.code.as_u8(), notification.subcode), (2, 1));
    assert_eq!(notification.data.as_ref(), &[0, 4]);
}

#[test]
fn rfc_rule_received_invalid_shutdown_utf8_warns() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let (mut session, _rib, _server) = runtime.block_on(established());
    let shutdown =
        NotificationMessage::new(NotificationCode::Cease, 2, Bytes::from_static(&[1, 0xff]));
    let logs = notification::capture_session_logs(|| {
        runtime.block_on(receive(&mut session, Message::Notification(shutdown)));
    });
    assert!(logs.iter().any(|log| {
        log.get("error_category")
            .is_some_and(|value| value == "invalid_utf8")
            && log["level"] == "WARN"
            && log["direction"] == "received"
            && log["peer"] == session.peer_label
    }));
}

#[test]
fn rfc_rule_unknown_notification_closes_silently_and_reports_cause() {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    for (code, subcode) in [(255, 255), (6, 42)] {
        let (mut session, _rib, mut server) = runtime.block_on(established());
        let (tx, mut events) = mpsc::channel(2);
        session.session_event_tx = Some(tx);
        let message =
            NotificationMessage::new(NotificationCode::from_u8(code), subcode, Bytes::new());
        let logs = notification::capture_session_logs(|| {
            runtime.block_on(receive(&mut session, Message::Notification(message)));
        });
        assert_eq!(session.fsm.state(), SessionState::Idle);
        assert_eq!(session.config.neighbor_counters.notifications_sent(), 0);
        let event = events.try_recv().unwrap();
        assert_eq!(event.direction, SessionNotificationDirection::Received);
        assert_eq!((event.code, event.subcode), (code, subcode));
        let description = format!("unassigned({code}/{subcode})");
        assert!(logs.iter().any(|log| {
            log.get("description") == Some(&description)
                && log["direction"] == "received"
                && log["code"] == code.to_string()
                && log["subcode"] == subcode.to_string()
                && log["peer"] == session.peer_label
        }));
        runtime.block_on(async {
            let (reply, state) = oneshot::channel();
            let _ = session
                .handle_command(PeerCommand::QueryState { reply })
                .await;
            assert_eq!(
                state.await.unwrap().last_error,
                format!("received NOTIFICATION {code}/{subcode} ({description})")
            );
            session.join_closed_writer().await;
            assert_eq!(
                server.read(&mut [0]).await.unwrap(),
                0,
                "expected EOF without a reply"
            );
        });
        let samples = counter_samples(&session.metrics, "bgp_notifications_received_total");
        let expected_code = if code == 6 { "6" } else { "other" };
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].0["code"], expected_code);
        assert_eq!(samples[0].0["subcode"], "other");
        assert!((samples[0].1 - 1.0).abs() < f64::EPSILON);
    }
}

#[test]
fn wire_metric_label_mappers_match_iana_registries() {
    use rustbgpd_telemetry::{
        WIRE_OTHER_LABEL, evpn_route_type_label, malformed_update_type_code_label,
        notification_received_labels,
    };

    const ATTR_DOC: &str = include_str!("../../../../../docs/reference/path-attribute-registry.md");

    // Pin all 65,536 BGP NOTIFICATION (code, subcode) pairs against
    // rustbgpd_wire::notification::description (pinned to notification-registry.md).
    for code in 0u8..=255 {
        for subcode in 0u8..=255 {
            let desc =
                rustbgpd_wire::notification::description(NotificationCode::from_u8(code), subcode);
            let (code_label, subcode_label) = notification_received_labels(code, subcode);
            match desc {
                "Unknown Error Code" => {
                    assert_eq!(
                        (code_label, subcode_label),
                        (WIRE_OTHER_LABEL, WIRE_OTHER_LABEL)
                    );
                }
                // Reserved today, but older speakers sent Cease without a reason.
                "Unknown" if (code, subcode) == (6, 0) => {
                    assert_eq!((code_label, subcode_label), ("6", "0"));
                }
                "Unknown" => {
                    assert_eq!(code_label, code.to_string());
                    assert_eq!(subcode_label, WIRE_OTHER_LABEL);
                }
                _ => {
                    assert_eq!(code_label, code.to_string());
                    assert_eq!(subcode_label, subcode.to_string());
                }
            }
        }
    }

    // Pin all 256 path attribute type codes against docs/reference/path-attribute-registry.md.
    assert_eq!(malformed_update_type_code_label(None), "none");
    let census = ATTR_DOC
        .split_once("<!-- registry-census:start -->")
        .unwrap()
        .1
        .split_once("<!-- registry-census:end -->")
        .unwrap()
        .0;
    let mut seen = [false; 256];
    for line in census.lines().filter(|l| l.starts_with('|')).skip(2) {
        let cells: Vec<_> = line.trim_matches('|').split('|').map(str::trim).collect();
        let code_cell = cells[0];
        let name = cells[1];
        let assigned = !(name == "Unassigned" || name.starts_with("Reserved"));
        let (start, end): (u8, u8) = if let Some((a, b)) = code_cell.split_once('–') {
            (a.parse().unwrap(), b.parse().unwrap())
        } else if let Some((a, b)) = code_cell.split_once('-') {
            (a.parse().unwrap(), b.parse().unwrap())
        } else {
            let v = code_cell.parse().unwrap();
            (v, v)
        };
        for code in start..=end {
            seen[usize::from(code)] = true;
            let got = malformed_update_type_code_label(Some(code));
            if assigned {
                assert_eq!(got, code.to_string(), "code {code} ({name})");
            } else {
                assert_eq!(got, WIRE_OTHER_LABEL, "code {code} ({name})");
            }
        }
    }
    assert!(seen.iter().all(|&b| b), "census must cover 0..=255");

    // Pin EVPN route types 0..=255 (IANA assigned: 1..=11).
    for route_type in 0u8..=255 {
        let got = evpn_route_type_label(route_type);
        if (1..=11).contains(&route_type) {
            assert_eq!(got, route_type.to_string());
        } else {
            assert_eq!(got, WIRE_OTHER_LABEL);
        }
    }
}
