use super::*;

#[tokio::test]
async fn inbound_orf_emits_peer_orf_update_when_negotiated() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));
    let rr = orf_rr(OrfType::AddressPrefix, one_permit_entry());
    let (handled, update) =
        drive_inbound_orf_with_reply(&mut session, &mut rib_rx, &rr, Ok(())).await;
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
    let (handled, update) =
        drive_inbound_orf_with_reply(&mut session, &mut rib_rx, &rr, Ok(())).await;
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
    let handled = session
        .process_inbound_orf(Afi::Ipv4, Safi::Unicast, &rr)
        .await;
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
    let handled = session
        .process_inbound_orf(Afi::Ipv4, Safi::Unicast, &rr)
        .await;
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
        OrfEntries::Malformed(Bytes::from_static(&[0xC0])),
    );
    let (handled, update) =
        drive_inbound_orf_with_reply(&mut session, &mut rib_rx, &rr, Ok(())).await;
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
    assert!(
        !session
            .process_inbound_orf(Afi::Ipv4, Safi::Unicast, &rr)
            .await
    );
}

enum RibReply {
    Reject(String),
    Drop,
    Hold,
}

/// Observe the caller's RIB queue, not just `process_inbound_orf`'s return.
async fn assert_one_orf_command(outcome: RibReply) {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut neg = negotiated_session(65002, false);
    neg.peer_route_refresh = true;
    neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    install_test_negotiated_session(&mut session, neg);
    enter_test_fsm_established(&mut session);
    let rr = orf_rr(OrfType::AddressPrefix, one_permit_entry());
    let frame = rustbgpd_wire::encode_message(&Message::RouteRefresh(rr)).unwrap();
    session.read_buf.buf.extend_from_slice(&frame);
    let process = session.process_read_buffer();
    tokio::pin!(process);
    let msg = tokio::select! {
        msg = rib_rx.recv() => msg.unwrap(),
        () = &mut process => panic!("ORF did not wait for the RIB"),
    };
    let RibUpdate::PeerOrfUpdate { reply, .. } = msg else {
        panic!("expected PeerOrfUpdate");
    };
    let held_reply = match outcome {
        RibReply::Reject(err) => {
            reply.send(Err(err)).unwrap();
            None
        }
        RibReply::Drop => {
            drop(reply);
            None
        }
        RibReply::Hold => Some(reply),
    };
    process.await;
    drop(held_reply);
    assert!(
        matches!(rib_rx.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "submitted ORF queued a second RIB command"
    );
}

/// Rejecting work from an old session is a RIB decision, not a request to replay.
#[tokio::test]
async fn inbound_orf_rejection_queues_no_plain_refresh() {
    assert_one_orf_command(RibReply::Reject("stale ORF update".to_owned())).await;
}

/// A capacity refusal may deliberately leave the initial advertisement gate closed.
#[tokio::test]
async fn inbound_orf_capacity_refusal_queues_no_plain_refresh() {
    let family = (Afi::Ipv4, Safi::Unicast);
    let (mut registered, inbox) = make_test_session_with_rib(65001, 65002);
    let (_queries, query_rx) = mpsc::channel(8);
    let actor = tokio::spawn(
        rustbgpd_rib::RibManager::new(inbox, query_rx, None, None, BgpMetrics::new()).run(),
    );
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_orf_recv = vec![family];
    registered
        .execute_actions(vec![Action::SessionEstablished(Box::new(neg))])
        .await;
    let OrfEntries::AddressPrefix(template) = one_permit_entry() else {
        unreachable!()
    };
    let (reply, result) = oneshot::channel();
    registered
        .rib_tx
        .send(RibUpdate::PeerOrfUpdate {
            peer: registered.rib_peer(),
            session_id: registered.session_identity.id,
            afi: family.0,
            safi: family.1,
            when: WhenToRefresh::Immediate,
            groups: vec![
                (0..=4096)
                    .map(|sequence| AddressPrefixOrf {
                        sequence,
                        ..template[0]
                    })
                    .collect(),
            ],
            reply,
        })
        .await
        .unwrap();
    let reason = result.await.unwrap().unwrap_err();
    assert!(
        reason.contains("entry limit") && reason.contains("retained"),
        "{reason}"
    );
    actor.abort();
    assert!(actor.await.unwrap_err().is_cancelled());

    assert_one_orf_command(RibReply::Reject(reason)).await;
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
    let handled = session
        .process_inbound_orf(Afi::Ipv4, Safi::Unicast, &rr)
        .await;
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
            entries: OrfEntries::Malformed(Bytes::from_static(&[0xC0])),
        },
        OrfEntryGroup {
            orf_type: OrfType::AddressPrefix,
            entries: OrfEntries::AddressPrefix(vec![]),
        },
        permit_group(2),
    ]);
    rr.orf.as_mut().unwrap().when_to_refresh = WhenToRefresh::Defer;
    let (handled, update) =
        drive_inbound_orf_with_reply(&mut session, &mut rib_rx, &rr, Ok(())).await;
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

/// The group count multiplies neither the RIB commands nor the time the
/// session spends waiting on a RIB that does not answer.
#[tokio::test(start_paused = true)]
async fn inbound_orf_group_count_does_not_multiply_commands_or_reply_wait() {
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
        let started = tokio::time::Instant::now();
        let process = session.process_inbound_orf(Afi::Ipv4, Safi::Unicast, &rr);
        tokio::pin!(process);
        // Hold every reply open: the RIB never answers.
        let mut commands = Vec::new();
        let handled = loop {
            tokio::select! {
                msg = rib_rx.recv() => commands.push(msg.expect("RIB channel open")),
                handled = &mut process => break handled,
            }
        };
        assert!(handled, "the RIB still owns the unanswered request");
        assert_eq!(
            (commands.len(), started.elapsed()),
            (1, Duration::from_millis(500)),
            "{groups} groups"
        );
    }
}

/// Losing the reply does not undo a filter install or a replay already started by the RIB.
#[tokio::test]
async fn inbound_orf_dropped_reply_queues_no_plain_refresh() {
    assert_one_orf_command(RibReply::Drop).await;
}

/// The bounded reply wait can expire before the original ORF is processed.
#[tokio::test(start_paused = true)]
async fn inbound_orf_reply_timeout_queues_no_plain_refresh() {
    assert_one_orf_command(RibReply::Hold).await;
}

/// RFC 5291: an unanswered DEFER update is still applied in order by the RIB
/// and must not turn into a plain refresh that re-advertises early.
#[tokio::test(start_paused = true)]
async fn inbound_orf_defer_reply_timeout_takes_no_plain_refresh() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));
    let rr = orf_rr_with_when(
        WhenToRefresh::Defer,
        OrfType::AddressPrefix,
        one_permit_entry(),
    );
    let process = session.process_inbound_orf(Afi::Ipv4, Safi::Unicast, &rr);
    tokio::pin!(process);
    let msg = tokio::select! {
        msg = rib_rx.recv() => msg.expect("PeerOrfUpdate should be emitted"),
        handled = &mut process => panic!("process_inbound_orf returned before RIB reply: {handled}"),
    };
    let RibUpdate::PeerOrfUpdate { reply, .. } = msg else {
        panic!("expected RibUpdate::PeerOrfUpdate");
    };
    let _keep_reply_open = reply;
    assert!(
        process.await,
        "an unanswered DEFER update must not fall back to a plain refresh"
    );
}

struct WarnCapture(Arc<std::sync::Mutex<Vec<String>>>);

impl tracing::Subscriber for WarnCapture {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() <= tracing::Level::WARN
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, event: &tracing::Event<'_>) {
        let mut visitor = MessageVisitor::default();
        event.record(&mut visitor);
        self.0.lock().unwrap().push(visitor.message);
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

#[derive(Default)]
struct MessageVisitor {
    message: String,
}

impl tracing::field::Visit for MessageVisitor {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        if field.name() == "message" {
            self.message = format!("{value:?}");
        }
    }
    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        if field.name() == "message" {
            self.message = value.to_string();
        }
    }
}

#[tokio::test]
async fn orf_reply_warnings_count_only_failed_replies() {
    let (mut session, mut rib_rx) = make_test_session_with_rib(65001, 65002);
    let mut neg = negotiated_session(65002, false);
    neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(neg));
    let captured = Arc::new(std::sync::Mutex::new(Vec::new()));
    let _guard = tracing::subscriber::set_default(WarnCapture(Arc::clone(&captured)));
    let rr = orf_rr(OrfType::AddressPrefix, one_permit_entry());
    // Warm the callsite under this subscriber.
    let (mut warm, mut warm_rx) = make_test_session_with_rib(65001, 65002);
    let mut warm_neg = negotiated_session(65002, false);
    warm_neg.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    warm.negotiated = Some(Arc::new(warm_neg));
    let _ = drive_inbound_orf_with_reply(&mut warm, &mut warm_rx, &rr, Err("warm".into())).await;
    tracing::callsite::rebuild_interest_cache();
    captured.lock().unwrap().clear();

    for _ in 0..2 {
        let (handled, _) =
            drive_inbound_orf_with_reply(&mut session, &mut rib_rx, &rr, Ok(())).await;
        assert!(handled);
    }
    assert!(
        captured.lock().unwrap().is_empty(),
        "accepted replies do not consume the failure schedule"
    );
    for _ in 0..3 {
        let (handled, _) =
            drive_inbound_orf_with_reply(&mut session, &mut rib_rx, &rr, Err("rejected".into()))
                .await;
        assert!(handled);
    }
    let messages = captured.lock().unwrap();
    assert_eq!(
        messages
            .iter()
            .filter(|m| m.contains("RIB rejected ORF update"))
            .count(),
        2,
        "first and second failed replies log; the third does not: {messages:?}"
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
