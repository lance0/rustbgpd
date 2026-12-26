//! An ORF update spends the session's whole ingest budget, so the session
//! has one unfinished at a time and never waits for the RIB's answer.
use super::*;

async fn metered_orf_session() -> Metered {
    let mut metered = metered_session().await;
    negotiate_orf(&mut metered.session);
    metered
}

fn negotiate_orf(session: &mut PeerSession) {
    let mut negotiated = (**session.negotiated.as_ref().unwrap()).clone();
    negotiated.peer_route_refresh = true;
    negotiated.negotiated_orf_recv = vec![(Afi::Ipv4, Safi::Unicast)];
    session.negotiated = Some(Arc::new(negotiated));
}

fn filter(sequence: u32) -> Vec<u8> {
    orf_pdu(WhenToRefresh::Immediate, sequence)
}

/// What the RIB was sent: a filter by its sequence, an UPDATE by its block.
#[derive(Debug, PartialEq, Eq)]
enum Sent {
    Filter(u32),
    Update(u8),
    Refresh,
    ExportReport,
    Ipv6Unlock,
    Other,
}

fn sent(update: &RibUpdate) -> Sent {
    match update.unmetered() {
        RibUpdate::PeerOrfUpdate { groups, .. } => Sent::Filter(groups[0][0].sequence),
        RibUpdate::RouteRefreshRequest { .. } => Sent::Refresh,
        RibUpdate::SetPeerSessionExportPolicy { .. } => Sent::ExportReport,
        RibUpdate::PeerFamilySendable { .. } => Sent::Ipv6Unlock,
        _ => burst_block(update).map_or(Sent::Other, |(block, _)| Sent::Update(block)),
    }
}

/// One read holds filters with an UPDATE and refreshes between them. The
/// session sends the RIB input up to and including a filter, then stops
/// until the RIB has finished that filter. It goes on by itself: the peer
/// writes nothing after the first burst.
/// Red proof: with filters uncharged all of them are queued at once.
#[tokio::test]
async fn filters_in_one_read_are_finished_one_at_a_time_in_stream_order() {
    let Metered {
        mut session,
        mut rib_rx,
        mut server,
        commands,
        budget,
    } = metered_orf_session().await;
    let refresh = refresh_pdu(Afi::Ipv4, RouteRefreshSubtype::Normal);
    let frames = [
        filter(1),
        block_pdu(30, 1, 24),
        filter(2),
        filter(3),
        refresh.clone(),
        orf_pdu(WhenToRefresh::Defer, 4),
        refresh,
    ];
    server.write_all(&frames.concat()).await.unwrap();
    let run = session.run();
    let steps = tokio::time::timeout(Duration::from_secs(10), async {
        for expected in [
            vec![Sent::Filter(1)],
            vec![Sent::Update(30), Sent::Filter(2)],
            vec![Sent::Filter(3)],
            vec![Sent::Refresh, Sent::Filter(4)],
            vec![Sent::Refresh],
        ] {
            let mut held = Vec::new();
            for _ in &expected {
                held.push(rib_rx.recv().await.unwrap());
            }
            // Each turn is a chance for input behind the filter to pass it.
            for _ in 0..64 {
                run_loop_turn(&commands).await;
            }
            assert_eq!(held.iter().map(sent).collect::<Vec<_>>(), expected);
            assert!(rib_rx.try_recv().is_err(), "behind {expected:?}");
        }
    });
    tokio::select! {
        result = run => panic!("run() ended: {result:?}"),
        steps = steps => steps.expect("the session goes on once the RIB finished a filter"),
    }
    assert_eq!(budget.unfinished(), 0);
}

/// However the filter ends, the KEEPALIVE behind it is processed.
async fn assert_reads_on(session: &mut PeerSession, case: &str) {
    session.reopen_ingest_gate().await;
    assert!(!session.ingest_gate_closed, "{case}");
    assert!(session.read_buf.buf.is_empty(), "{case}: input left unread");
}

/// The RIB drops a filter it applied, refused or discarded alike; a RIB that
/// is gone drops what was queued, and refuses what is sent after it.
#[tokio::test]
async fn a_filter_that_ended_never_leaves_the_session_unread() {
    let frames = [filter(1), keepalive_pdu()];
    for case in ["finished", "queued in a RIB that ends", "RIB gone"] {
        let Metered {
            mut session,
            mut rib_rx,
            budget,
            commands: _commands,
            server: _server,
        } = metered_orf_session().await;
        if case == "RIB gone" {
            drop(rib_rx);
            buffer_and_process(&mut session, &frames).await;
        } else {
            buffer_and_process(&mut session, &frames).await;
            assert_eq!(budget.unfinished(), INGEST_BUDGET_ROUTES, "{case}");
            assert_eq!(session.read_buf.buf.len(), keepalive_pdu().len(), "{case}");
            if case == "finished" {
                drop(rib_rx.try_recv().unwrap());
            } else {
                drop(rib_rx);
            }
        }
        assert_eq!(budget.unfinished(), 0, "{case}");
        assert_reads_on(&mut session, case).await;
    }
}

/// A filter that met a full mailbox counts as one hold, is delivered from
/// the backlog with its charge, and the session reads on once the RIB has
/// finished it.
#[tokio::test]
async fn a_filter_held_for_a_full_mailbox_returns_its_charge() {
    let Metered {
        mut session,
        mut rib_rx,
        budget,
        commands: _commands,
        server: _server,
    } = metered_orf_session().await;
    let fillers = fill_rib_channel(&session);
    buffer_and_process(&mut session, &[filter(1), keepalive_pdu()]).await;
    assert_eq!(session.rib_backlog.len(), 1);
    let holds = rib_park::counter(
        &session.metrics,
        "bgp_inbound_rib_backpressure_total",
        &[("peer", &session.peer_label), ("cause", "channel_full")],
    );
    assert_eq!(holds, 1.0);
    for _ in 0..fillers {
        drop(rib_rx.try_recv().unwrap());
    }
    session.advance_rib_backlog(Err(())).await;
    let held = rib_rx.try_recv().unwrap();
    assert_eq!(sent(&held), Sent::Filter(1));
    session.reopen_ingest_gate().await;
    assert!(session.ingest_gate_closed, "the RIB has not finished it");
    assert_eq!(budget.unfinished(), INGEST_BUDGET_ROUTES);
    drop(held);
    assert_reads_on(&mut session, "held").await;
}

/// Give the session its first IPv6 next hop.
async fn unlock_ipv6(
    session: &mut PeerSession,
    refusable: bool,
) -> Result<bool, crate::PeerCommandError> {
    let next_hop = Some("2001:db8::1".parse().unwrap());
    let config = next_hop::local_ipv6_nexthop_update(session, next_hop);
    let (reply, mut answer) = oneshot::channel();
    let command = PeerCommand::UpdateRuntimeConfig {
        refusable,
        config: Box::new(config),
        ticket: crate::CommandTicket::default(),
        reply,
    };
    assert!(session.handle_command(command).await.is_continue());
    answer.try_recv().expect("answered before the handler ends")
}

/// A held filter is peer input: a refusable edit is refused, and the export
/// report and IPv6 unlock queued meanwhile stay behind it even once the
/// mailbox has room. The other way round those two are no peer input, so
/// nothing is refused, and a filter that arrives later stays behind them.
#[tokio::test]
async fn a_held_filter_keeps_its_place_among_held_export_updates() {
    for filter_first in [true, false] {
        let Metered {
            mut session,
            mut rib_rx,
            commands: _commands,
            server: _server,
            ..
        } = metered_orf_session().await;
        let mut negotiated = (**session.negotiated.as_ref().unwrap()).clone();
        negotiated
            .negotiated_families
            .push((Afi::Ipv6, Safi::Unicast));
        session.negotiated = Some(Arc::new(negotiated));
        session.ipv6_unicast_withheld = true;
        let fillers = fill_rib_channel(&session);
        let make_room = |rib_rx: &mut mpsc::Receiver<RibUpdate>| {
            for _ in 0..fillers {
                drop(rib_rx.try_recv().unwrap());
            }
        };
        let expected = if filter_first {
            buffer_and_process(&mut session, &[filter(1)]).await;
            assert!(session.holds_for_rib());
            assert_eq!(
                unlock_ipv6(&mut session, true).await,
                Err(crate::PeerCommandError::PendingRibAdmission)
            );
            make_room(&mut rib_rx);
            export_policy::answer_export_update(&mut session, None)
                .await
                .unwrap();
            // The later step of an edit the session already took part of.
            assert_eq!(unlock_ipv6(&mut session, false).await, Ok(true));
            [Sent::Filter(1), Sent::ExportReport, Sent::Ipv6Unlock]
        } else {
            export_policy::answer_export_update(&mut session, None)
                .await
                .unwrap();
            assert_eq!(unlock_ipv6(&mut session, true).await, Ok(true));
            buffer_and_process(&mut session, &[filter(1)]).await;
            assert!(!session.holds_for_rib());
            make_room(&mut rib_rx);
            [Sent::ExportReport, Sent::Ipv6Unlock, Sent::Filter(1)]
        };
        assert!(rib_rx.try_recv().is_err(), "filter first {filter_first}");
        session.advance_rib_backlog(Err(())).await;
        let order: Vec<_> = std::iter::from_fn(|| rib_rx.try_recv().ok())
            .map(|update| sent(&update))
            .collect();
        assert_eq!(order, expected);
    }
}

/// A session that ends with its filter still queued, in the mailbox or in
/// its own backlog, starts the next connection unpaced, and the old charge
/// returns to the old budget.
#[tokio::test]
async fn a_filter_queued_at_the_session_end_does_not_pace_the_next_connection() {
    for full in [false, true] {
        let Metered {
            mut session,
            mut rib_rx,
            budget,
            commands: _commands,
            server: _server,
        } = metered_orf_session().await;
        if full {
            fill_rib_channel(&session);
        }
        buffer_and_process(&mut session, &[filter(1)]).await;
        assert_eq!(session.rib_backlog.len(), usize::from(full));
        session.drive_fsm(Event::ManualStop { reason: None }).await;
        session.reopen_ingest_gate().await;
        assert!(!session.ingest_gate_closed, "full mailbox {full}");
        assert_eq!(
            session.ingest_budget.as_ref().unwrap().unfinished(),
            0,
            "full mailbox {full}"
        );
        let mut order = Vec::new();
        let drain = async {
            while let Some(update) = rib_rx.recv().await {
                match update.unmetered() {
                    RibUpdate::PeerOrfUpdate { .. } => order.push("filter"),
                    RibUpdate::PeerDown { .. } => {
                        order.push("end");
                        break;
                    }
                    _ => {}
                }
            }
        };
        tokio::join!(session.flush_rib_backlog(), drain);
        assert_eq!(order, ["filter", "end"], "full mailbox {full}");
        assert_eq!(budget.unfinished(), 0, "full mailbox {full}");
    }
}

/// Hold expiries behind a filter the RIB never finishes: the peer's unread
/// KEEPALIVEs earn the session exactly as long as they do behind UPDATEs
/// that spent the budget.
#[tokio::test]
async fn hold_expiries_behind_a_filter_are_those_behind_spent_updates() {
    let mut traces = Vec::new();
    for spend in [vec![filter(1)], vec![burst_pdu(10), burst_pdu(20)]] {
        let Metered {
            mut session,
            mut rib_rx,
            commands: _commands,
            server: _server,
            ..
        } = metered_orf_session().await;
        buffer_and_process(&mut session, &spend).await;
        assert!(session.ingest_gate_closed);
        let _held: Vec<_> = std::iter::from_fn(|| rib_rx.try_recv().ok()).collect();
        session
            .read_buf
            .buf
            .extend_from_slice(&keepalive_pdu().repeat(20));
        let mut trace = Vec::new();
        while hold_expiry(&mut session).await {
            trace.push((session.read_buf.buf.len(), session.parked_hold_renewals));
        }
        traces.push(trace);
    }
    assert_eq!(traces[0], traces[1]);
    assert_eq!(traces[0].len(), usize::from(MAX_GATE_HOLD_ADMISSIONS) + 1);
}

/// Through the run loop: with a filter unfinished for longer than two hold
/// times our KEEPALIVEs keep going out, and the peer's, unread in the
/// socket, keep the session up. Commands are answered at once throughout.
/// Red proof: with a 500 ms wait for the RIB's reply the first command is
/// answered 500 ms late.
#[tokio::test(start_paused = true)]
async fn keepalives_flow_both_ways_behind_an_unfinished_filter() {
    let Metered {
        mut session,
        mut rib_rx,
        mut server,
        commands,
        ..
    } = metered_orf_session().await;
    let (metrics, peer) = (session.metrics.clone(), session.peer_label.clone());
    let keepalives = || {
        let labels = [("peer", peer.as_str()), ("type", "keepalive")];
        counter(&metrics, "bgp_messages_sent_total", &labels)
    };
    let before = keepalives();
    server.write_all(&filter(1)).await.unwrap();
    let run = session.run();
    let steps = async {
        let _held = rib_rx.recv().await.unwrap();
        for _ in 0..7 {
            let asked = tokio::time::Instant::now();
            run_loop_turn(&commands).await;
            assert_eq!(asked.elapsed(), Duration::ZERO);
            server.write_all(&keepalive_pdu()).await.unwrap();
            tokio::time::sleep(Duration::from_secs(30)).await;
        }
    };
    tokio::select! {
        result = run => panic!("run() ended behind a filter: {result:?}"),
        () = steps => {}
    }
    assert!(keepalives() - before >= 6.0, "{}", keepalives() - before);
    assert_eq!(session.fsm.state(), SessionState::Established);
    for code in ["4", "6"] {
        assert_eq!(notifications_sent(&session, code), 0.0);
    }
}
