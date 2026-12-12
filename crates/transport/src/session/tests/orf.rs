use super::*;

#[tokio::test]
async fn inbound_orf_emits_peer_orf_update_when_negotiated() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));
    let rr = orf_rr(OrfType::AddressPrefix, one_permit_entry());
    let (handled, update) = drive_inbound_orf(&mut session, &mut rib_rx, &rr);
    assert!(handled, "accepted ORF must be handled by the RIB");
    assert_eq!((update.afi, update.safi), (Afi::Ipv4, Safi::Unicast));
    assert_eq!(update.when, WhenToRefresh::Immediate);
    assert_eq!(update.groups[0].len(), 1);
}

#[tokio::test]
async fn inbound_orf_preserves_defer_when_negotiated() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));
    let rr = orf_rr_with_when(
        WhenToRefresh::Defer,
        OrfType::AddressPrefix,
        one_permit_entry(),
    );
    let (handled, update) = drive_inbound_orf(&mut session, &mut rib_rx, &rr);
    assert!(handled, "accepted ORF must be handled by the RIB");
    assert_eq!(update.when, WhenToRefresh::Defer);
    assert_eq!(update.groups[0].len(), 1);
}

#[tokio::test]
async fn inbound_orf_ignored_when_family_not_negotiated() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    // negotiated_session() leaves negotiated_orf_recv empty.
    session.negotiated = Some(Arc::new(negotiated_session(65002, false)));
    let rr = orf_rr(OrfType::AddressPrefix, one_permit_entry());
    let handled = session.process_inbound_orf(Afi::Ipv4, Safi::Unicast, &rr);
    assert!(!handled, "ORF for an un-negotiated family is ignored");
    assert!(
        rib_rx.try_recv().is_err(),
        "no PeerOrfUpdate should be emitted"
    );
}

#[tokio::test]
async fn inbound_orf_ignores_legacy_type_128() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));
    // Family negotiated, but the legacy type 128 is never negotiated by us.
    let rr = orf_rr(OrfType::AddressPrefixLegacy, one_permit_entry());
    let handled = session.process_inbound_orf(Afi::Ipv4, Safi::Unicast, &rr);
    assert!(!handled, "legacy type 128 is not a negotiated type");
    assert!(rib_rx.try_recv().is_err());
}

#[tokio::test]
async fn inbound_orf_malformed_group_resets_via_remove_all() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));
    // A malformed Address-Prefix group → RFC 5291 §6 reset (REMOVE-ALL).
    let rr = orf_rr(
        OrfType::AddressPrefix,
        OrfEntries::Malformed(Bytes::from_static(&[0x40])),
    );
    let (handled, update) = drive_inbound_orf(&mut session, &mut rib_rx, &rr);
    assert!(handled);
    assert_eq!(update.groups[0].len(), 1);
    assert_eq!(update.groups[0][0].action, OrfAction::RemoveAll);
}

#[tokio::test]
async fn inbound_orf_not_submitted_when_rib_is_gone() {
    let (mut session, inbox) = make_test_session_with_rib(65001, 65002);
    drop(inbox);
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));
    let rr = orf_rr(OrfType::AddressPrefix, one_permit_entry());
    assert!(!session.process_inbound_orf(Afi::Ipv4, Safi::Unicast, &rr));
}

/// The RIB owns a submitted ORF whatever becomes of it, and the session does
/// not wait to hear: no plain refresh follows one that is refused, dropped
/// or never answered, for DEFER as for IMMEDIATE (RFC 5291).
#[tokio::test]
async fn submitted_orf_is_one_rib_command_and_no_plain_refresh() {
    for when in [WhenToRefresh::Immediate, WhenToRefresh::Defer] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        establish_with_orf(&mut session);
        session.read_buf.buf.extend_from_slice(&orf_pdu(when, 1));
        session.process_read_buffer().await;
        assert!(matches!(
            rib_rx.try_recv(),
            Ok(RibUpdate::PeerOrfUpdate { when: sent, .. }) if sent == when
        ));
        assert!(
            matches!(rib_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
            "submitted ORF queued a second RIB command"
        );
    }
}

/// A refresh queued ahead of a filter is answered without that filter, so
/// it cannot also answer the refresh behind it. Nothing paces this session,
/// as when a hold expiry admits a frame past a closed gate.
/// Red proof: with the request ahead of the filter still open for merging,
/// the second refresh is never sent.
#[tokio::test]
async fn refresh_behind_an_orf_is_not_merged_into_one_ahead_of_it() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    establish_with_orf(&mut session);
    let refresh = RouteRefreshMessage::new(Afi::Ipv4, Safi::Unicast);
    let refresh = rustbgpd_wire::encode_message(&Message::RouteRefresh(refresh))
        .unwrap()
        .to_vec();
    let frames = [
        refresh.clone(),
        refresh.clone(),
        orf_pdu(WhenToRefresh::Defer, 1),
        refresh.clone(),
        refresh,
    ];
    session.read_buf.buf.extend_from_slice(&frames.concat());
    session.process_read_buffer().await;
    let sent: Vec<_> = std::iter::from_fn(|| rib_rx.try_recv().ok())
        .map(|update| match update {
            RibUpdate::RouteRefreshRequest { .. } => "refresh",
            RibUpdate::PeerOrfUpdate { .. } => "filter",
            _ => "other",
        })
        .collect();
    assert_eq!(sent, ["refresh", "filter", "refresh"]);
}

#[tokio::test]
async fn inbound_orf_backlogged_unknown_when_leaves_reset_to_the_rib() {
    let (mut session, _inbox, _) = backpressure_test_session(1);
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));
    session
        .rib_tx
        .try_send(placeholder_routes_received())
        .unwrap();
    session.send_to_rib(placeholder_routes_received()).unwrap();
    assert!(!session.rib_backlog.is_empty());
    let rr = orf_rr_with_when(
        WhenToRefresh::Unknown(3),
        OrfType::AddressPrefix,
        one_permit_entry(),
    );
    let handled = session.process_inbound_orf(Afi::Ipv4, Safi::Unicast, &rr);
    assert!(matches!(
        session.rib_backlog.back(),
        Some((
            RibUpdate::PeerOrfUpdate {
                when: WhenToRefresh::Unknown(3),
                ..
            },
            _
        ))
    ));
    assert!(
        handled,
        "session requested a plain refresh while the reset was still queued"
    );
}

fn permit_group(sequence: u32) -> OrfEntryGroup {
    let OrfEntries::AddressPrefix(mut entries) = one_permit_entry() else {
        unreachable!("one_permit_entry is an Address-Prefix list");
    };
    entries[0].sequence = sequence;
    OrfEntryGroup {
        orf_type: OrfType::AddressPrefix,
        entries: OrfEntries::AddressPrefix(entries),
    }
}

/// One ROUTE-REFRESH is one RIB command carrying its negotiated-type groups
/// in wire order: a malformed group as its REMOVE-ALL reset in place, an
/// un-negotiated type left out.
#[tokio::test]
async fn inbound_orf_groups_travel_in_one_rib_command_in_wire_order() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));
    let mut rr = orf_rr_with_groups(vec![
        permit_group(1),
        OrfEntryGroup {
            orf_type: OrfType::AddressPrefixLegacy,
            entries: one_permit_entry(),
        },
        OrfEntryGroup {
            orf_type: OrfType::AddressPrefix,
            entries: OrfEntries::Malformed(Bytes::from_static(&[0x40])),
        },
        OrfEntryGroup {
            orf_type: OrfType::AddressPrefix,
            entries: OrfEntries::AddressPrefix(vec![]),
        },
        permit_group(2),
    ]);
    rr.orf.as_mut().unwrap().when_to_refresh = WhenToRefresh::Defer;
    let (handled, update) = drive_inbound_orf(&mut session, &mut rib_rx, &rr);
    assert!(handled);
    assert_eq!(update.when, WhenToRefresh::Defer);
    let shape: Vec<Vec<(OrfAction, u32)>> = update
        .groups
        .iter()
        .map(|group| group.iter().map(|e| (e.action, e.sequence)).collect())
        .collect();
    assert_eq!(
        shape,
        vec![
            vec![(OrfAction::Add, 1)],
            vec![(OrfAction::RemoveAll, 0)],
            vec![],
            vec![(OrfAction::Add, 2)],
        ]
    );
    assert!(rib_rx.try_recv().is_err(), "one message is one RIB command");
}

/// The group count does not multiply the RIB commands.
#[tokio::test]
async fn inbound_orf_group_count_does_not_multiply_commands() {
    for groups in [1_u32, 8, 1357] {
        let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
        let mut neg = negotiated_session(65002, false);
        neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
        session.negotiated = Some(Arc::new(neg));
        let rr = orf_rr_with_groups(
            (0..groups)
                .map(|_| OrfEntryGroup {
                    orf_type: OrfType::AddressPrefix,
                    entries: OrfEntries::AddressPrefix(vec![]),
                })
                .collect(),
        );
        assert!(session.process_inbound_orf(Afi::Ipv4, Safi::Unicast, &rr));
        assert_eq!(rib_rx.len(), 1, "{groups} groups");
        drop(rib_rx.try_recv());
    }
}

/// An ORF speaker need not advertise Route Refresh (RFC 5291 §6). Its
/// immediate refresh is authorized by OUR advertisement and must reach ORF
/// processing, not be dropped as an unnegotiated peer capability.
#[tokio::test]
async fn inbound_orf_without_peer_route_refresh_reaches_the_rib() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    enter_test_fsm_established(&mut session);
    let mut neg = negotiated_session(65002, false);
    neg.peer_route_refresh = false;
    neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));
    let rr = orf_rr(OrfType::AddressPrefix, one_permit_entry());
    session
        .read_buf
        .buf
        .extend_from_slice(&rustbgpd_wire::encode_message(&Message::RouteRefresh(rr)).unwrap());
    session.process_read_buffer().await;
    let msg = rib_rx.try_recv().expect("PeerOrfUpdate should be emitted");
    assert!(
        matches!(msg.unmetered(), RibUpdate::PeerOrfUpdate { .. }),
        "expected PeerOrfUpdate"
    );
}

/// An ORF speaker need not advertise Route Refresh (RFC 5291 §6). Its
/// immediate refresh is authorized by OUR advertisement and must reach ORF
/// processing, not be dropped as an unnegotiated peer capability.
#[tokio::test]
async fn inbound_orf_without_peer_route_refresh_reaches_the_rib() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    enter_test_fsm_established(&mut session);
    let mut neg = negotiated_session(65002, false);
    neg.peer_route_refresh = false;
    neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));
    let rr = orf_rr(OrfType::AddressPrefix, one_permit_entry());
    session
        .read_buf
        .buf
        .extend_from_slice(&rustbgpd_wire::encode_message(&Message::RouteRefresh(rr)).unwrap());
    let process = session.process_read_buffer();
    tokio::pin!(process);
    let msg = tokio::select! {
        msg = rib_rx.recv() => msg.expect("PeerOrfUpdate should be emitted"),
        handled = &mut process => panic!("process_read_buffer returned before RIB reply: {handled:?}"),
    };
    let RibUpdate::PeerOrfUpdate { reply, .. } = msg else {
        panic!("expected PeerOrfUpdate");
    };
    reply.send(Ok(())).expect("ORF caller waits for the RIB");
    process.await;
}
