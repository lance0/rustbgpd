use super::*;

// The pacing fixtures model staged eBGP announcements. Their MED distinguishes
// frames on the wire, including when the selected value is zero.
fn set_pacing_med(attrs: &mut Arc<AttrSet>, med: u32) {
    let modifications = rustbgpd_policy::RouteModifications {
        set_med: Some(med),
        ..Default::default()
    };
    assert!(AttrSet::apply_export_modifications(attrs, &modifications).is_none());
}

fn pacing_routes(count: u32, distinct: bool) -> Vec<Route> {
    (0..count)
        .map(|index| {
            let mut route = make_route(100);
            route.prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from((20 << 24) | index), 32));
            set_pacing_med(&mut route.attributes, if distinct { index } else { 0 });
            route
        })
        .collect()
}

fn pacing_update(session: &PeerSession, routes: Vec<Route>) -> OutboundRouteUpdate {
    OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        announce: routes.into(),
        end_of_rib: vec![(Afi::Ipv4, Safi::Unicast)],
        ..OutboundRouteUpdate::default()
    }
}

/// A current-thread runtime cannot drain the writer during synchronous encode.
/// Both the terminal and the next envelope must follow every distinct group.
#[tokio::test]
async fn outbound_pacing_drains_more_than_writer_capacity_in_order() {
    let (mut session, commands, mut rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, mut server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    recv_peer_up_after_export_context(&mut rib_rx).await;
    read_single_bgp_message(&mut server).await;
    read_single_bgp_message(&mut server).await;
    let outbound = session.outbound_tx.clone();
    outbound
        .try_send(pacing_update(&session, pacing_routes(5_000, true)))
        .unwrap();
    let mut sentinel = pacing_routes(5_001, true).pop().unwrap();
    sentinel.prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32));
    let sentinel_prefix = sentinel.prefix;
    outbound
        .try_send(pacing_update(&session, vec![sentinel]))
        .unwrap();
    let actor = tokio::spawn(async move { session.run().await });
    let mut seen = std::collections::HashSet::new();
    let mut eors = 0;
    while eors < 2 {
        let Message::Update(message) = read_single_bgp_message(&mut server).await else {
            panic!("unexpected non-UPDATE during paced replay");
        };
        let parsed = message.parse(true, false, &[]).unwrap();
        if parsed.announced.is_empty() {
            eors += 1;
            assert_eq!(seen.len(), if eors == 1 { 5_000 } else { 5_001 });
            continue;
        }
        assert_eq!(
            parsed.announced.len(),
            1,
            "distinct MED requires one frame per prefix"
        );
        let prefix = parsed.announced[0].prefix;
        if Prefix::V4(prefix) == sentinel_prefix {
            assert_eq!(eors, 1, "second envelope overtook first EoR");
        } else {
            assert_eq!(eors, 0);
        }
        assert!(seen.insert(prefix), "duplicate prefix {prefix}");
        let expected = if Prefix::V4(prefix) == sentinel_prefix {
            5_000
        } else {
            u32::from(prefix.addr) & 0x00ff_ffff
        };
        assert!(parsed.attributes.contains(&PathAttribute::Med(expected)));
    }
    let (reply, response) = oneshot::channel();
    commands
        .send(PeerCommand::QueryState { reply })
        .await
        .unwrap();
    assert_eq!(response.await.unwrap().fsm_state, SessionState::Established);
    commands.send(PeerCommand::Shutdown).await.unwrap();
    actor.await.unwrap().unwrap();
}

/// A held one-slot writer is deterministic and does not depend on TCP window
/// tuning. Snapshots and a head-of-FIFO shutdown still run while admission waits.
#[tokio::test(start_paused = true)]
async fn outbound_pacing_full_writer_services_snapshot_and_shutdown() {
    let (mut session, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    session.writer_join.take().unwrap().abort();
    let (bulk, _held) = mpsc::channel(1);
    bulk.try_send(Bytes::from_static(b"held")).unwrap();
    session.writer_bulk_tx = Some(bulk);
    let update = pacing_update(&session, pacing_routes(5_000, true));
    session.handle_outbound_route_update(update).await;
    assert!(session.pending_outbound.is_some());
    let actor = tokio::spawn(async move {
        session.run().await.unwrap();
        // Shutdown abandons the envelope: at most its inventory release remains.
        assert!(
            session
                .pending_outbound
                .as_ref()
                .is_none_or(super::outbound::PendingOutbound::retiring)
        );
        assert!(session.outbound_admission_timer.is_none());
    });
    let (reply, response) = oneshot::channel();
    commands
        .send(PeerCommand::QueryState { reply })
        .await
        .unwrap();
    assert_eq!(response.await.unwrap().fsm_state, SessionState::Established);
    commands.send(PeerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

/// Terminal shutdown with the session as last owner of a large unsent
/// inventory: the session task exits without waiting for the release, and
/// dropping the session hands the remainder to the paced release, which
/// frees it one slice per step off the session turn.
#[tokio::test(start_paused = true)]
async fn outbound_pacing_session_exit_hands_inventory_to_paced_release() {
    const SLICE: usize = super::shared_group::PROGRESSIVE_SLICE_ROUTES;
    let (mut session, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    session.writer_join.take().unwrap().abort();
    // A full one-slot writer queue keeps every route unsent.
    let (bulk, _held) = mpsc::channel(1);
    bulk.try_send(Bytes::from_static(b"held")).unwrap();
    session.writer_bulk_tx = Some(bulk);
    let held = make_route(100).attributes;
    let base = Arc::strong_count(&held);
    let live = || Arc::strong_count(&held) - base;
    let total = 5 * SLICE;
    let routes = (0..u32::try_from(total).unwrap())
        .map(|index| Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from((20 << 24) | index), 32)),
            attributes: Arc::clone(&held),
            ..make_route(100)
        })
        .collect();
    session
        .handle_outbound_route_update(pacing_update(&session, routes))
        .await;
    assert_eq!(live(), total, "nothing was sent");

    commands.send(PeerCommand::Shutdown).await.unwrap();
    // Poll the session task by hand, so each recorded release is one
    // synchronous step: a single poll of the session, or one clock advance
    // (paused time) in which any other task (the paced release) runs once.
    let mut released = Vec::new();
    let started = tokio::time::Instant::now();
    {
        let mut run = std::pin::pin!(session.run());
        loop {
            let before = live();
            let polled =
                std::future::poll_fn(|cx| std::task::Poll::Ready(run.as_mut().poll(cx))).await;
            released.push(before - live());
            if let std::task::Poll::Ready(result) = polled {
                result.unwrap();
                break;
            }
            let before = live();
            tokio::time::advance(std::time::Duration::from_millis(1)).await;
            released.push(before - live());
        }
    }
    assert!(
        started.elapsed() <= 2 * super::writer::CLOSE_FLUSH_BUDGET,
        "the session task exits on its close budget, not after the release"
    );
    assert!(live() > 0, "the exit does not wait for the release");
    let before = live();
    drop(session);
    released.push(before - live());
    for _ in 0..2 * total / SLICE {
        let before = live();
        tokio::task::yield_now().await;
        released.push(before - live());
    }
    assert_eq!(live(), 0, "every route is released: {released:?}");
    assert!(
        released.iter().all(|&batch| batch <= SLICE),
        "one step released more than a slice: {released:?}"
    );
}

/// An Established session whose full writer queue keeps `total` routes
/// unsent, each sharing `held`, with what keeps its channels open.
struct Parked {
    session: PeerSession,
    _commands: mpsc::Sender<PeerCommand>,
    _rib_rx: mpsc::Receiver<RibUpdate>,
    _server: TcpStream,
    _held_rx: mpsc::Receiver<Bytes>,
}

async fn parked_session(held: &Arc<AttrSet>, total: usize) -> Parked {
    let (mut session, commands, rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    session.writer_join.take().unwrap().abort();
    let (bulk, held_rx) = mpsc::channel(1);
    bulk.try_send(Bytes::from_static(b"held")).unwrap();
    session.writer_bulk_tx = Some(bulk);
    let routes = (0..u32::try_from(total).unwrap())
        .map(|index| Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from((20 << 24) | index), 32)),
            attributes: Arc::clone(held),
            ..make_route(100)
        })
        .collect();
    session
        .handle_outbound_route_update(pacing_update(&session, routes))
        .await;
    Parked {
        session,
        _commands: commands,
        _rib_rx: rib_rx,
        _server: server,
        _held_rx: held_rx,
    }
}

/// A session dropped while its task unwinds skips the hand-off, so the drop
/// cannot panic again mid-unwind; the inventory is freed in that turn.
/// Mutation-red: handing off while panicking leaves the routes alive after
/// the join, held by the release task.
#[tokio::test(start_paused = true)]
async fn outbound_pacing_unwinding_session_skips_the_hand_off() {
    const SLICE: usize = super::shared_group::PROGRESSIVE_SLICE_ROUTES;
    let held = make_route(100).attributes;
    let base = Arc::strong_count(&held);
    let parked = parked_session(&held, 5 * SLICE).await;
    let (fail, failure) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let _parked = parked;
        failure.await.unwrap();
        panic!("session owner panicked");
    });
    tokio::task::yield_now().await;
    fail.send(()).unwrap();
    assert!(task.await.unwrap_err().is_panic());
    assert_eq!(Arc::strong_count(&held) - base, 0);
}

/// A session dropped on a thread without a runtime cannot spawn the paced
/// release; it frees the inventory in that turn instead of panicking.
/// Mutation-red: handing off without a runtime panics in `tokio::spawn`.
#[tokio::test(start_paused = true)]
async fn outbound_pacing_session_dropped_off_runtime_does_not_panic() {
    const SLICE: usize = super::shared_group::PROGRESSIVE_SLICE_ROUTES;
    let held = make_route(100).attributes;
    let base = Arc::strong_count(&held);
    let parked = parked_session(&held, 5 * SLICE).await;
    let joined = std::thread::spawn(move || drop(parked)).join();
    assert!(joined.is_ok(), "dropping off the runtime must not panic");
    assert_eq!(Arc::strong_count(&held) - base, 0);
}

/// An aborted session task never returns from `run()`, as on the
/// transport-safety abort and a shutdown deadline's expiry. Dropping its
/// session still hands a large unsent inventory to the paced release.
/// Mutation-red: handing off only when `run()` returns frees it all in the
/// abort's turn.
#[tokio::test(start_paused = true)]
async fn outbound_pacing_aborted_session_hands_inventory_to_paced_release() {
    const SLICE: usize = super::shared_group::PROGRESSIVE_SLICE_ROUTES;
    let held = make_route(100).attributes;
    let base = Arc::strong_count(&held);
    let live = || Arc::strong_count(&held) - base;
    let total = 5 * SLICE;
    let Parked {
        mut session,
        _commands,
        _rib_rx,
        _server,
        _held_rx,
    } = parked_session(&held, total).await;
    assert_eq!(live(), total, "nothing was sent");

    // Cancel the way an abort does: drop the parked `run()` future, then the
    // session it borrowed, each as one synchronous step.
    let mut released = Vec::new();
    {
        let mut run = std::pin::pin!(session.run());
        let before = live();
        let polled = std::future::poll_fn(|cx| std::task::Poll::Ready(run.as_mut().poll(cx))).await;
        assert!(polled.is_pending(), "the session is parked in its run loop");
        released.push(before - live());
    }
    let before = live();
    drop(session);
    released.push(before - live());
    for _ in 0..2 * total / SLICE {
        let before = live();
        tokio::task::yield_now().await;
        released.push(before - live());
    }
    assert_eq!(live(), 0, "every route is released: {released:?}");
    assert!(
        released.iter().all(|&batch| batch <= SLICE),
        "one step released more than a slice: {released:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn outbound_pacing_resource_deadline_is_finite_with_send_hold_disabled() {
    let (mut session, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    session.config.peer.hold_time = 0;
    session.config.peer.send_hold_time = 0;
    session.writer_join.take().unwrap().abort();
    let (bulk, _held) = mpsc::channel(1);
    bulk.try_send(Bytes::from_static(b"held")).unwrap();
    session.writer_bulk_tx = Some(bulk);
    let (priority, mut priority_rx) = mpsc::unbounded_channel();
    session.writer_priority_tx = Some(priority);
    let update = pacing_update(&session, pacing_routes(2, true));
    session.handle_outbound_route_update(update).await;
    let deadline = session
        .outbound_admission_timer
        .as_ref()
        .unwrap()
        .deadline();
    assert_eq!(
        deadline - tokio::time::Instant::now(),
        Duration::from_secs(u64::from(rustbgpd_fsm::default_send_hold_time(0)))
    );
    let actor = tokio::spawn(async move {
        session.run().await.unwrap();
        assert!(session.pending_outbound.is_none());
    });
    tokio::time::advance(
        (deadline - tokio::time::Instant::now())
            .checked_sub(Duration::from_millis(1))
            .unwrap(),
    )
    .await;
    let (reply, response) = oneshot::channel();
    commands
        .send(PeerCommand::QueryState { reply })
        .await
        .unwrap();
    response.await.unwrap();
    assert!(
        priority_rx.try_recv().is_err(),
        "resource timeout fired early"
    );
    tokio::time::advance(Duration::from_millis(1)).await;
    let mut encoded = priority_rx
        .recv()
        .await
        .expect("finite Cease/8 admission expiry");
    let message =
        rustbgpd_wire::decode_message(&mut encoded, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap();
    assert!(matches!(
        message,
        Message::Notification(NotificationMessage {
            code: NotificationCode::Cease,
            subcode: 8,
            ..
        })
    ));
    commands.send(PeerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

const QUEUE_SLICE: usize = super::shared_group::PROGRESSIVE_SLICE_ROUTES;
const QUEUED_ROUTES: usize = 5 * QUEUE_SLICE;

/// Counts the live entries of queued envelopes: routes by their shared
/// attribute set, byte payloads by the owner `marker` they share.
struct QueuedInventory {
    held: Arc<AttrSet>,
    base: usize,
    marker: Arc<()>,
}

impl QueuedInventory {
    fn live(&self) -> usize {
        Arc::strong_count(&self.held) - self.base + Arc::strong_count(&self.marker) - 1
    }

    fn marked(&self) -> Bytes {
        // Held only so the payload's drop releases it.
        struct Marked {
            _owner: Arc<()>,
        }
        impl AsRef<[u8]> for Marked {
            fn as_ref(&self) -> &[u8] {
                b"marked"
            }
        }
        Bytes::from_owner(Marked {
            _owner: Arc::clone(&self.marker),
        })
    }

    /// `per_family` entries of every heap-owning payload outside the
    /// announce families, each counted by [`Self::live`] except the
    /// `FlowSpec` withdrawals, whose keys own no shared handle to count.
    fn add_other_families(&self, update: &mut OutboundRouteUpdate, per_family: usize) {
        let bgpls = make_bgpls_route(1);
        update.flowspec_announce = (0..per_family)
            .map(|_| FlowSpecRoute {
                attributes: AttrSet::new(vec![PathAttribute::Unknown(
                    rustbgpd_wire::RawAttribute {
                        flags: 0xc0,
                        type_code: 250,
                        data: self.marked(),
                    },
                )]),
                ..make_flowspec_route()
            })
            .collect();
        update.flowspec_withdraw = (0..per_family)
            .map(|_| FlowSpecKey {
                afi: Afi::Ipv4,
                rd: None,
                rule: make_flowspec_route().rule,
            })
            .collect();
        update.bgpls_announce = (0..per_family)
            .map(|_| rustbgpd_rib::BgpLsRibRoute {
                attributes: Arc::clone(&self.held),
                ..bgpls.clone()
            })
            .collect();
        update.bgpls_withdraw = (0..per_family)
            .map(|_| {
                let mut nlri = bgpls.nlri.key();
                nlri.payload = self.marked();
                rustbgpd_rib::BgpLsRouteKey {
                    family: bgpls.family,
                    nlri,
                    path_id: 0,
                }
            })
            .collect();
        update.rtc_announce = (0..per_family)
            .map(|_| rustbgpd_rib::RtcRibRoute {
                attributes: Arc::clone(&self.held),
                ..make_rtc_rib_route(1)
            })
            .collect();
        update.otc_blocked = (0..per_family)
            .map(|_| Route {
                attributes: Arc::clone(&self.held),
                ..make_route(100)
            })
            .collect();
    }
}

/// An Established session whose active envelope waits on a full writer
/// queue, so it cannot finish within the close-drain budget, and a second
/// full-table envelope, not yet queued, that is the last owner of its
/// routes. The returned writer receiver keeps that queue full, and the
/// returned peer end of the connection keeps it open, so only the close
/// under test ends the session.
async fn queued_last_owner_session() -> (
    PeerSession,
    TcpStream,
    mpsc::Sender<PeerCommand>,
    mpsc::Receiver<RibUpdate>,
    mpsc::Receiver<Bytes>,
    OutboundRouteUpdate,
    QueuedInventory,
) {
    let (mut session, commands, rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, peer) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    session.writer_join.take().unwrap().abort();
    let (bulk, writer) = mpsc::channel(1);
    bulk.try_send(Bytes::from_static(b"held")).unwrap();
    session.writer_bulk_tx = Some(bulk);
    // The stand-in writer reports no completed writes, so only its one-slot
    // frame queue paces admission here, not the byte budget.
    session.writer_completed = None;
    session
        .handle_outbound_route_update(pacing_update(&session, pacing_routes(5_000, true)))
        .await;

    let held = make_route(100).attributes;
    let base = Arc::strong_count(&held);
    let routes = (0..u32::try_from(QUEUED_ROUTES).unwrap())
        .map(|index| Route {
            prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from((20 << 24) | index), 32)),
            attributes: Arc::clone(&held),
            ..make_route(100)
        })
        .collect();
    let envelope = pacing_update(&session, routes);
    let inventory = QueuedInventory {
        held,
        base,
        marker: Arc::new(()),
    };
    assert_eq!(inventory.live(), QUEUED_ROUTES);
    (session, peer, commands, rib_rx, writer, envelope, inventory)
}

/// Poll the session task by hand, so each recorded release is one
/// synchronous step: a single poll of the session, or one clock advance
/// (paused time) in which any other task (the paced release) runs once.
/// Returns the time `run()` took to exit.
async fn run_by_step(
    session: &mut PeerSession,
    inventory: &QueuedInventory,
    released: &mut Vec<usize>,
) -> std::time::Duration {
    let started = tokio::time::Instant::now();
    let mut run = std::pin::pin!(session.run());
    loop {
        let before = inventory.live();
        let polled = std::future::poll_fn(|cx| std::task::Poll::Ready(run.as_mut().poll(cx))).await;
        released.push(before - inventory.live());
        if let std::task::Poll::Ready(result) = polled {
            result.unwrap();
            return started.elapsed();
        }
        let before = inventory.live();
        tokio::time::advance(std::time::Duration::from_millis(1)).await;
        released.push(before - inventory.live());
    }
}

/// The Shutdown command closed the session with its Cease NOTIFICATION,
/// not through a remote disconnect.
fn assert_administrative_close(session: &PeerSession) {
    assert_eq!(
        session.config.neighbor_counters.notifications_sent(),
        1,
        "the administrative close, not a remote disconnect, ended the session"
    );
}

/// Drop the session, then give the paced release room to finish, recording
/// each step; every queued route must be freed, no step above one slice.
async fn finish_queued_release(
    session: PeerSession,
    inventory: &QueuedInventory,
    mut released: Vec<usize>,
) {
    let before = inventory.live();
    drop(session);
    released.push(before - inventory.live());
    for _ in 0..4 * QUEUED_ROUTES / QUEUE_SLICE {
        let before = inventory.live();
        tokio::task::yield_now().await;
        released.push(before - inventory.live());
    }
    let nonzero: Vec<_> = released
        .iter()
        .copied()
        .enumerate()
        .filter(|(_, batch)| *batch > 0)
        .collect();
    assert_eq!(
        inventory.live(),
        0,
        "queued routes are all released: {nonzero:?}"
    );
    assert!(
        released.iter().all(|&batch| batch <= QUEUE_SLICE),
        "one step released more than {QUEUE_SLICE} queued routes; nonzero steps: {nonzero:?}"
    );
}

/// Session teardown discards the RIB-to-session queue unsent, and a queued
/// envelope may hold the last reference to its inventory: the release is
/// paced like the active envelope's, never one synchronous drop, and the
/// teardown neither waits for it nor runs past the close-drain budget.
#[tokio::test(start_paused = true)]
async fn outbound_pacing_session_down_paces_queued_inventory_release() {
    let (mut session, _peer, commands, _rib_rx, _writer, envelope, inventory) =
        queued_last_owner_session().await;
    session.outbound_tx.try_send(envelope).unwrap();
    commands.send(PeerCommand::Shutdown).await.unwrap();
    let mut released = Vec::new();
    let elapsed = run_by_step(&mut session, &inventory, &mut released).await;
    assert_administrative_close(&session);
    assert!(
        elapsed <= 2 * super::writer::CLOSE_FLUSH_BUDGET,
        "the session task exits on its close budget, not after the release"
    );
    assert!(
        inventory.live() > 0,
        "the teardown does not wait for the release"
    );
    finish_queued_release(session, &inventory, released).await;
}

/// T11 (transport), with a real operation latch. A queued envelope's latch
/// and credit charge stay held while its inventory is queued, active and
/// retiring, and both are released once it finishes: after its completion
/// and after a shutdown abort. Red if the session dropped either guard on
/// taking the envelope: the latch or the credit reads released while routes
/// remain.
#[tokio::test(start_paused = true)]
async fn outbound_pacing_queued_latch_and_credit_release_after_completion_and_abort() {
    for abort in [false, true] {
        let (mut session, _peer, commands, _rib_rx, mut writer, mut envelope, inventory) =
            queued_last_owner_session().await;
        let credit = Arc::new(rustbgpd_rib::OutboundCredit::default());
        envelope.credit = Some(rustbgpd_rib::OutboundCharge::new(&credit, 7));
        let latch = Arc::new(rustbgpd_rib::OperationLatch::new(Arc::default()));
        let weak = Arc::downgrade(&latch);
        envelope.latch = Some(latch);
        session.outbound_tx.try_send(envelope).unwrap();
        let held = || weak.strong_count() == 1 && credit.rows() == 7;
        let mut intermediate = 0;
        if abort {
            commands.send(PeerCommand::Shutdown).await.unwrap();
            let mut released = Vec::new();
            run_by_step(&mut session, &inventory, &mut released).await;
            assert!(held(), "held while its inventory is queued");
            drop(session);
            for _ in 0..4 * QUEUED_ROUTES / QUEUE_SLICE {
                if inventory.live() > 0 && inventory.live() < QUEUED_ROUTES {
                    assert!(held(), "held mid-retirement");
                    intermediate += 1;
                }
                tokio::task::yield_now().await;
            }
        } else {
            let mut run = std::pin::pin!(session.run());
            for _ in 0..1_000_000 {
                if inventory.live() == 0 && weak.strong_count() == 0 {
                    break;
                }
                let polled =
                    std::future::poll_fn(|cx| std::task::Poll::Ready(run.as_mut().poll(cx))).await;
                assert!(polled.is_pending(), "the session stays up");
                while writer.try_recv().is_ok() {}
                if inventory.live() > 0 && inventory.live() < QUEUED_ROUTES {
                    assert!(held(), "held while its inventory is active");
                    intermediate += 1;
                }
                tokio::time::advance(std::time::Duration::from_millis(1)).await;
            }
        }
        assert!(intermediate > 0, "abort {abort}: observed mid-way");
        assert_eq!(inventory.live(), 0, "abort {abort}");
        assert_eq!(weak.strong_count(), 0, "abort {abort}: latch released");
        assert_eq!(credit.rows(), 0, "abort {abort}: credit released");
    }
}

/// A session task can exit while Established, without the teardown that
/// discards the queue (here every command sender is gone). The queue still
/// drops with the session, so the exit hands it to the paced release too.
#[tokio::test(start_paused = true)]
async fn outbound_pacing_exit_without_session_down_paces_queued_inventory_release() {
    let (mut session, _peer, commands, _rib_rx, _writer, envelope, inventory) =
        queued_last_owner_session().await;
    session.outbound_tx.try_send(envelope).unwrap();
    drop(commands);
    let mut released = Vec::new();
    run_by_step(&mut session, &inventory, &mut released).await;
    assert_eq!(
        session.fsm.state(),
        SessionState::Established,
        "this exit never tore the session down"
    );
    assert!(
        inventory.live() > 0,
        "the exit does not wait for the release"
    );
    finish_queued_release(session, &inventory, released).await;
}

/// A sender that reserved its permit before the teardown (the RIB reserves
/// before it commits) still delivers after the queue is closed. That
/// envelope is paced as well, not stranded in the old channel and freed
/// whole by whichever handle to it drops last.
#[tokio::test(start_paused = true)]
async fn outbound_pacing_permit_reserved_before_teardown_is_paced() {
    let (mut session, _peer, commands, rib_rx, _writer, envelope, inventory) =
        queued_last_owner_session().await;
    let permit = session.outbound_tx.clone().try_reserve_owned().unwrap();
    commands.send(PeerCommand::Shutdown).await.unwrap();
    let mut released = Vec::new();
    run_by_step(&mut session, &inventory, &mut released).await;
    assert_administrative_close(&session);
    let sender = permit.send(envelope);
    assert!(sender.is_closed(), "the old queue is closed");
    assert_eq!(inventory.live(), QUEUED_ROUTES);
    // The RIB still holds senders to the old queue (its registration is
    // buffered in `rib_rx`); dropping them is its PeerDown turn.
    let before = inventory.live();
    drop(rib_rx);
    drop(sender);
    released.push(before - inventory.live());
    finish_queued_release(session, &inventory, released).await;
}

/// `FlowSpec`, BGP-LS, RT-Constrain and OTC-blocked payloads stay in the
/// envelope while it sends. A queued envelope holding only those is
/// retired as well, a slice per step, not dropped whole.
#[tokio::test(start_paused = true)]
async fn outbound_pacing_session_down_paces_queued_other_family_release() {
    let (mut session, _peer, commands, _rib_rx, _writer, envelope, inventory) =
        queued_last_owner_session().await;
    drop(envelope);
    let mut update = pacing_update(&session, Vec::new());
    inventory.add_other_families(&mut update, QUEUE_SLICE + 1);
    session.outbound_tx.try_send(update).unwrap();
    commands.send(PeerCommand::Shutdown).await.unwrap();
    let mut released = Vec::new();
    run_by_step(&mut session, &inventory, &mut released).await;
    assert_administrative_close(&session);
    assert!(
        inventory.live() > 0,
        "the teardown does not wait for the release"
    );
    finish_queued_release(session, &inventory, released).await;
}

/// A mixed envelope shares one slice budget across its unicast routes and
/// every other family: its last unicast slice must not carry the rest out
/// in the same step.
#[tokio::test(start_paused = true)]
async fn outbound_pacing_session_down_paces_queued_mixed_family_release() {
    let (mut session, _peer, commands, _rib_rx, _writer, mut envelope, inventory) =
        queued_last_owner_session().await;
    inventory.add_other_families(&mut envelope, QUEUE_SLICE / 2);
    session.outbound_tx.try_send(envelope).unwrap();
    commands.send(PeerCommand::Shutdown).await.unwrap();
    let mut released = Vec::new();
    run_by_step(&mut session, &inventory, &mut released).await;
    assert_administrative_close(&session);
    assert!(
        inventory.live() > 0,
        "the teardown does not wait for the release"
    );
    finish_queued_release(session, &inventory, released).await;
}

#[tokio::test]
async fn outbound_pacing_samples_backlog_before_envelope_completion() {
    let (mut session, _commands, mut rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    recv_peer_up_after_export_context(&mut rib_rx).await;
    while let Ok(update) = rib_rx.try_recv() {
        assert!(!matches!(update, RibUpdate::PeerSlowState { .. }));
    }
    session.writer_join.take().unwrap().abort();
    session.config.slow_peer_duration = 60;
    session.config.slow_peer_threshold_pct = 50;
    session.config.slow_peer_isolation = true;
    let (bulk, mut held) = mpsc::channel(2);
    session.writer_bulk_tx = Some(bulk);

    let update = pacing_update(&session, pacing_routes(3, true));
    session.handle_outbound_route_update(update).await;
    assert!(session.pending_outbound.is_some());
    assert_eq!(session.writer_bulk_tx.as_ref().unwrap().capacity(), 0);
    assert_eq!(
        session
            .metrics
            .peer_outbound_queue_depth(&session.peer_label),
        2
    );
    let since = session.slow_peer_backlog_since.unwrap();
    assert!(session.slow_peer_timer.is_some());

    for _ in 0..3 {
        session.advance_pending_outbound();
        assert!(session.pending_outbound.is_some());
        assert_eq!(session.slow_peer_backlog_since, Some(since));
        assert!(!session.slow_peer);
        assert_eq!(session.metrics.peer_slow(&session.peer_label), 0);
        assert!(rib_rx.try_recv().is_err());
    }

    // The detector uses elapsed wall-clock time, not an observation count.
    // Seed its private episode timestamp to avoid sleeping in the regression.
    session.slow_peer_backlog_since = Some(
        std::time::Instant::now()
            .checked_sub(Duration::from_secs(61))
            .unwrap(),
    );
    session.evaluate_slow_peer();
    session.evaluate_slow_peer();
    assert!(session.slow_peer);
    assert_eq!(session.metrics.peer_slow(&session.peer_label), 1);
    assert!(matches!(
        rib_rx.try_recv().unwrap(),
        RibUpdate::PeerSlowState { slow: true, .. }
    ));
    assert!(
        rib_rx.try_recv().is_err(),
        "one isolation event per transition"
    );

    held.try_recv().unwrap();
    held.try_recv().unwrap();
    session.sample_outbound_queue_depth();
    assert!(session.pending_outbound.is_some());
    assert_eq!(
        session
            .metrics
            .peer_outbound_queue_depth(&session.peer_label),
        0
    );
    assert!(!session.slow_peer);
    assert_eq!(session.metrics.peer_slow(&session.peer_label), 0);
    assert!(session.slow_peer_backlog_since.is_none());
    assert!(session.slow_peer_timer.is_none());
    assert!(matches!(
        rib_rx.try_recv().unwrap(),
        RibUpdate::PeerSlowState { slow: false, .. }
    ));
    session.evaluate_slow_peer();
    assert!(
        rib_rx.try_recv().is_err(),
        "one recovery event per transition"
    );
}

#[tokio::test]
async fn outbound_pacing_exact_capacity_finishes_without_waiting_for_drain() {
    let (mut session, _wire) = shared_group_member(65001).await;
    session.writer_join.take().unwrap().abort();
    let (bulk, _held) = mpsc::channel(1);
    session.writer_bulk_tx = Some(bulk);
    let mut update = pacing_update(&session, pacing_routes(1, true));
    update.end_of_rib.clear();
    session.handle_outbound_route_update(update).await;
    assert!(session.pending_outbound.is_none());
    assert!(session.outbound_admission_timer.is_none());
}

#[tokio::test(start_paused = true)]
async fn outbound_pacing_releases_deadline_after_filtered_slice() {
    use super::super::shared_group::{ProgressiveGroupEncode, StreamTerminal};

    for shared_fallback in [false, true] {
        let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
        let (client, _wire) = connected_stream_pair().await;
        session.config.route_server_client = true;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        session.writer_join.take().unwrap().abort();
        session.config.peer.send_hold_time = 1;
        let (bulk, mut receiver) = mpsc::channel(1);
        bulk.try_send(Bytes::from_static(b"held")).unwrap();
        session.writer_bulk_tx = Some(bulk);

        let excluded = Ipv4Addr::new(10, 0, 0, 2);
        let mut routes = pacing_routes(3, true);
        for route in &mut routes[1..] {
            route.peer = PeerId::from_addr(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 3)));
        }
        let update = if shared_fallback {
            let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
            let update = shared_group_envelope(&session, &shared, excluded, &Arc::new(routes));
            let encode = ProgressiveGroupEncode::test_new(
                (*session.publish_export_profile()).clone(),
                &update,
            );
            encode.test_finish(StreamTerminal::Failed);
            assert!(
                shared
                    .cell
                    .set(Arc::new(encode) as Arc<dyn std::any::Any + Send + Sync>)
                    .is_ok()
            );
            update
        } else {
            let mut update = pacing_update(&session, routes);
            update.end_of_rib.clear();
            update.announce_source_exclusion = Some(PeerId::from_addr(IpAddr::V4(excluded)));
            update
        };
        session.handle_outbound_route_update(update).await;
        let original_deadline = session
            .outbound_admission_timer
            .as_ref()
            .unwrap()
            .deadline();

        receiver.try_recv().unwrap();
        let admitted = session.writer_bulk_admitted;
        session.advance_pending_outbound();
        assert!(session.pending_outbound.is_some());
        assert_eq!(
            session.writer_bulk_admitted, admitted,
            "excluded slice admits no frame"
        );
        assert_eq!(session.writer_bulk_tx.as_ref().unwrap().capacity(), 1);
        assert!(
            session.outbound_admission_timer.is_none(),
            "available capacity ends the admission stall even without a frame"
        );

        tokio::time::advance(Duration::from_secs(2)).await;
        session.advance_pending_outbound();
        let renewed_deadline = session
            .outbound_admission_timer
            .as_ref()
            .unwrap()
            .deadline();
        assert!(renewed_deadline > original_deadline);
        assert_eq!(
            renewed_deadline - tokio::time::Instant::now(),
            Duration::from_secs(1)
        );
        assert!(session.pending_outbound.is_some());
        session.advance_pending_outbound();
        assert_eq!(
            session
                .outbound_admission_timer
                .as_ref()
                .unwrap()
                .deadline(),
            renewed_deadline
        );

        receiver.try_recv().unwrap();
        session.advance_pending_outbound();
        assert!(session.pending_outbound.is_none());
        assert!(session.outbound_admission_timer.is_none());
        assert_eq!(session.fsm.state(), SessionState::Established);
        assert_eq!(session.config.neighbor_counters.notifications_sent(), 0);
    }
}

#[tokio::test]
async fn outbound_pacing_shared_encoder_full_does_not_truncate_group() {
    use super::super::shared_group::{ProgressiveGroupEncode, StreamTerminal};
    let (mut encoder, _wire) = shared_group_member(65001).await;
    encoder.writer_join.take().unwrap().abort();
    let (bulk, mut own) = mpsc::channel(1);
    encoder.writer_bulk_tx = Some(bulk);
    let (mut consumer, _wire) = shared_group_member(65001).await;
    consumer.writer_join.take().unwrap().abort();
    let (bulk, mut other) = mpsc::channel(5_001);
    consumer.writer_bulk_tx = Some(bulk);
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let routes = pacing_routes(5_000, true);
    let excluded = Ipv4Addr::new(192, 0, 2, 254);
    let routes = Arc::new(routes);
    let update = shared_group_envelope(&encoder, &shared, excluded, &routes);
    encoder.handle_outbound_route_update(update).await;
    assert!(encoder.pending_outbound.is_some());
    let published = shared
        .cell
        .get()
        .unwrap()
        .downcast_ref::<ProgressiveGroupEncode>()
        .unwrap();
    assert_eq!(
        published.test_snapshot(),
        (5_000, Some(StreamTerminal::Complete))
    );
    let update = shared_group_envelope(&consumer, &shared, excluded, &routes);
    consumer.handle_outbound_route_update(update).await;
    while consumer.pending_outbound.is_some() {
        consumer.advance_pending_outbound();
    }
    assert_eq!(
        other.len(),
        5_000,
        "healthy consumer receives complete publication while elected member remains full"
    );
    let mut seen = std::collections::HashSet::new();
    for _ in 0..5_000 {
        let mine = own
            .try_recv()
            .expect("first unsent cursor resumes each frame");
        let theirs = other.try_recv().unwrap();
        assert_eq!(mine, theirs);
        let mut bytes = mine;
        let Message::Update(message) =
            rustbgpd_wire::decode_message(&mut bytes, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("expected UPDATE")
        };
        let parsed = message.parse(true, false, &[]).unwrap();
        assert_eq!(parsed.announced.len(), 1);
        assert!(seen.insert(parsed.announced[0].prefix));
        encoder.advance_pending_outbound();
    }
    assert_eq!(seen.len(), 5_000);
    assert!(encoder.pending_outbound.is_none());
    assert!(own.is_empty());
}

#[tokio::test]
async fn outbound_pacing_slice_frame_count_preserves_grouping() {
    for distinct in [false, true] {
        let (mut session, _wire) = shared_group_member(65001).await;
        session.writer_join.take().unwrap().abort();
        let (bulk, mut receiver) = mpsc::channel(6_000);
        session.writer_bulk_tx = Some(bulk);
        let mut update = pacing_update(&session, pacing_routes(5_000, distinct));
        update.end_of_rib.clear();
        session.handle_outbound_route_update(update).await;
        while session.pending_outbound.is_some() {
            session.advance_pending_outbound();
        }
        let sliced = receiver.len();
        while receiver.try_recv().is_ok() {}
        let mut update = pacing_update(&session, pacing_routes(5_000, distinct));
        update.end_of_rib.clear();
        session.send_route_update(update);
        let unsliced = receiver.len();
        eprintln!("distinct={distinct}: sliced={sliced}, unsliced={unsliced}");
        if distinct {
            assert_eq!((sliced, unsliced), (5_000, 5_000));
        } else {
            assert!(
                sliced <= unsliced + 2,
                "at most one extra frame per slice boundary"
            );
        }
    }
}

#[tokio::test(start_paused = true)]
async fn outbound_pacing_stalled_writer_keeps_policy_apply_restore_fifo() {
    let (mut session, commands, mut rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _wire) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    recv_peer_up_after_export_context(&mut rib_rx).await;
    session.writer_join.take().unwrap().abort();
    let (bulk, _held) = mpsc::channel(1);
    bulk.try_send(Bytes::from_static(b"held")).unwrap();
    session.writer_bulk_tx = Some(bulk);
    let update = pacing_update(&session, pacing_routes(2, true));
    session.handle_outbound_route_update(update).await;
    while rib_rx.try_recv().is_ok() {}
    let actor = tokio::spawn(async move { session.run().await });
    let (reply, lost_ack) = oneshot::channel();
    drop(lost_ack);
    commands
        .send(PeerCommand::UpdateExportPolicy {
            policy: Some(Box::new(PolicyChain::new(vec![Policy {
                entries: vec![],
                default_action: PolicyAction::Deny,
            }]))),
            reply,
        })
        .await
        .unwrap();
    tokio::time::timeout(
        Duration::from_millis(500),
        crate::PeerHandle::update_export_policy_via(commands.clone(), None),
    )
    .await
    .expect("restore must not wait for pending writer capacity")
    .unwrap();
    for expected_present in [true, false] {
        let RibUpdate::SetPeerSessionExportPolicy { export_policy, .. } =
            rib_rx.recv().await.unwrap()
        else {
            panic!("expected FIFO policy replay record")
        };
        assert_eq!(
            export_policy.is_some(),
            expected_present,
            "lost ACK must not erase admitted mutation"
        );
    }
    commands.send(PeerCommand::Shutdown).await.unwrap();
    actor.await.unwrap().unwrap();
}

#[tokio::test]
async fn outbound_pacing_keeps_original_snapshot_across_config_publication() {
    let (mut session, _wire) = shared_group_member(65001).await;
    session.writer_join.take().unwrap().abort();
    let (bulk, mut receiver) = mpsc::channel(1);
    session.writer_bulk_tx = Some(bulk);
    let update = pacing_update(&session, pacing_routes(2, true));
    session.handle_outbound_route_update(update).await;
    let (reply, response) = oneshot::channel();
    let _ = session
        .handle_command(PeerCommand::UpdateGracefulShutdown {
            enabled: true,
            reply,
        })
        .await;
    response.await.unwrap().unwrap();
    let mut captured = vec![receiver.try_recv().unwrap()];
    while session.pending_outbound.is_some() {
        session.advance_pending_outbound();
        while let Ok(frame) = receiver.try_recv() {
            captured.push(frame);
        }
    }
    let update = pacing_update(&session, pacing_routes(1, true));
    session.handle_outbound_route_update(update).await;
    while session.pending_outbound.is_some() {
        while let Ok(frame) = receiver.try_recv() {
            captured.push(frame);
        }
        session.advance_pending_outbound();
    }
    while let Ok(frame) = receiver.try_recv() {
        captured.push(frame);
    }
    assert_eq!(captured.len(), 5, "old routes, old EoR, new route, new EoR");
    for (index, mut frame) in captured.into_iter().enumerate() {
        let Message::Update(message) =
            rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("expected UPDATE")
        };
        let parsed = message.parse(true, false, &[]).unwrap();
        let has_gshut = parsed.attributes.iter().any(|attr| matches!(attr, PathAttribute::Communities(values) if values.contains(&0xffff_0000)));
        assert_eq!(
            has_gshut,
            index == 3,
            "only next envelope uses newly published graceful shutdown profile"
        );
    }
}

#[tokio::test]
async fn outbound_pacing_mixed_family_markers_and_overrides_fit_one_slot() {
    let (mut session, _wire) = shared_group_member(65001).await;
    session.writer_join.take().unwrap().abort();
    let mut negotiated = session.negotiated.as_deref().unwrap().clone();
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    negotiated.peer_route_refresh = true;
    negotiated.peer_enhanced_route_refresh = true;
    session.negotiated = Some(Arc::new(negotiated));
    let (bulk, mut receiver) = mpsc::channel(1);
    session.writer_bulk_tx = Some(bulk);
    let v4 = make_route(100);
    let v6 = make_v6_unicast_route("2001:db8::1".parse().unwrap());
    let override_v4 = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 20));
    let override_v6 = IpAddr::V6("2001:db8::20".parse().unwrap());
    let update = OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        withdraw: vec![(v4.prefix, 0), (v6.prefix, 0)],
        announce: vec![v4, v6].into(),
        next_hop_override: vec![
            Some(rustbgpd_policy::NextHopAction::Specific(override_v4)),
            Some(rustbgpd_policy::NextHopAction::Specific(override_v6)),
        ]
        .into(),
        request_refresh_all_negotiated: true,
        refresh_markers: vec![
            (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::BoRR),
            (Afi::Ipv4, Safi::Unicast, RouteRefreshSubtype::EoRR),
        ],
        end_of_rib: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
        ..OutboundRouteUpdate::default()
    };
    session.handle_outbound_route_update(update).await;
    let mut messages = Vec::new();
    loop {
        while let Ok(mut bytes) = receiver.try_recv() {
            messages.push(
                rustbgpd_wire::decode_message(&mut bytes, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap(),
            );
        }
        if session.pending_outbound.is_none() {
            break;
        }
        session.advance_pending_outbound();
    }
    assert_eq!(
        messages.len(),
        9,
        "two requests, BoRR, both withdrawals, both announcements, EoRR, IPv6 EoR"
    );
    for (index, expected) in [
        (0, RouteRefreshSubtype::Normal),
        (1, RouteRefreshSubtype::Normal),
        (2, RouteRefreshSubtype::BoRR),
        (7, RouteRefreshSubtype::EoRR),
    ] {
        assert!(
            matches!(&messages[index], Message::RouteRefresh(message) if message.subtype() == expected)
        );
    }
    let Message::Update(v4) = &messages[5] else {
        panic!("IPv4 announcement")
    };
    assert!(
        v4.parse(true, false, &[])
            .unwrap()
            .attributes
            .contains(&PathAttribute::NextHop(Ipv4Addr::new(192, 0, 2, 20)))
    );
    let Message::Update(v6) = &messages[6] else {
        panic!("IPv6 announcement")
    };
    assert!(
        v6.parse(true, false, &[]).unwrap().attributes.iter().any(
            |attr| matches!(attr, PathAttribute::MpReachNlri(mp) if mp.next_hop == override_v6)
        )
    );
    assert!(session.writer_bulk_tx.is_some());
}

#[tokio::test]
async fn outbound_pacing_closed_writer_retires_admission_deadline() {
    for expiry_first in [false, true] {
        let (mut session, _wire) = shared_group_member(65001).await;
        session.writer_join.take().unwrap().abort();
        let (bulk, held) = mpsc::channel(1);
        bulk.try_send(Bytes::from_static(b"held")).unwrap();
        session.writer_bulk_tx = Some(bulk);
        let update = pacing_update(&session, pacing_routes(2, true));
        session.handle_outbound_route_update(update).await;
        assert!(session.outbound_admission_timer.is_some());
        drop(held);
        if expiry_first {
            session.expire_outbound_admission();
        } else {
            session.advance_pending_outbound();
        }
        assert!(
            session.writer_bulk_tx.is_some(),
            "resource expiry must leave the writer-exit path to report its own cause"
        );
        assert!(session.pending_outbound.is_none());
        assert!(
            session.outbound_admission_timer.is_none(),
            "writer exit must retain its own failure cause"
        );
    }
}

/// Replace the writer with one the test drains and completes by hand: a
/// frame queue far deeper than any test fills, so only the byte budget can
/// hold admission, and a completion watermark the test advances.
fn hand_writer(
    session: &mut PeerSession,
) -> (mpsc::Receiver<Bytes>, tokio::sync::watch::Sender<u64>) {
    hand_writer_with(session, 1 << 16)
}

/// [`hand_writer`] with a frame queue of `slots`.
fn hand_writer_with(
    session: &mut PeerSession,
    slots: usize,
) -> (mpsc::Receiver<Bytes>, tokio::sync::watch::Sender<u64>) {
    session.writer_join.take().unwrap().abort();
    let (bulk, frames) = mpsc::channel(slots);
    let (completed_tx, completed) = tokio::sync::watch::channel(0);
    session.writer_bulk_tx = Some(bulk);
    session.writer_completed = Some(completed);
    session.writer_bytes = Some(Arc::new(super::super::writer::WriterBytes::new(
        session
            .metrics
            .outbound_writer_bytes_gauges(&session.peer_label),
    )));
    session.writer_bulk_admitted = 0;
    (frames, completed_tx)
}

/// Routes whose frames are large enough that a modest table crosses the
/// byte budget: one frame per route (distinct MED), each carrying 32
/// communities.
fn heavy_routes(count: u32) -> Vec<Route> {
    pacing_routes(count, true)
        .into_iter()
        .map(|mut route| {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities((0..32).collect()));
            });
            route
        })
        .collect()
}

/// Admit as the run loop does until the session stops on its own: the
/// envelope finishes, or admission waits for writer bytes that are still
/// held (a wait the writer has since satisfied resumes, as `ready` would).
fn admit_until_blocked(session: &mut PeerSession) {
    for _ in 0..10_000 {
        match session.pending_outbound.as_ref() {
            Some(pending) if !pending.bytes_blocked() => {
                session.advance_pending_outbound();
            }
            _ => return,
        }
    }
    panic!("admission never settled");
}

/// Drain every frame queued for the hand writer and report it written.
fn complete_all(
    session: &PeerSession,
    frames: &mut mpsc::Receiver<Bytes>,
    completed: &tokio::sync::watch::Sender<u64>,
    sink: &mut Vec<Bytes>,
) {
    while let Ok(frame) = frames.try_recv() {
        sink.push(frame);
    }
    completed.send_replace(session.writer_bulk_admitted);
    if let Some(bytes) = &session.writer_bytes {
        bytes.completed(session.writer_bulk_admitted);
    }
}

/// The peer's view of `frames`: each announced route's index, in order,
/// and `None` for an End-of-RIB.
fn delivered(frames: Vec<Bytes>) -> Vec<Option<u32>> {
    let mut seen = Vec::new();
    for mut frame in frames {
        let Message::Update(message) =
            rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("non-UPDATE bulk frame");
        };
        let parsed = message.parse(true, false, &[]).unwrap();
        if parsed.announced.is_empty() {
            seen.push(None);
        }
        for route in parsed.announced {
            seen.push(Some(u32::from(route.prefix.addr) & 0x00ff_ffff));
        }
    }
    seen
}

/// Whether the pending envelope's wait resolves within ten minutes of the
/// paused clock.
async fn envelope_wakes(session: &mut PeerSession) -> bool {
    let pending = session.pending_outbound.as_mut().unwrap();
    tokio::time::timeout(
        Duration::from_secs(600),
        pending.ready(session.writer_bulk_tx.as_ref()),
    )
    .await
    .is_ok()
}

const BYTE_BUDGET: u64 = super::super::writer::WRITER_BYTE_BUDGET;

/// A1, B1, A2 groups as A1/A2 then B1. Byte pressure inside A must keep
/// that membership order instead of rewinding the already-advanced source.
#[tokio::test(start_paused = true)]
async fn partial_attribute_group_resumes_before_later_groups_and_eor() {
    let (mut session, _wire) = shared_group_member(65001).await;
    let (mut frames, completed) = hand_writer(&mut session);
    let profile = session.publish_export_profile();
    let mut routes = pacing_routes(3, false);
    let mut attrs = routes[0].attributes.to_vec();
    attrs.push(PathAttribute::Unknown(rustbgpd_wire::RawAttribute {
        flags: 0xc0,
        type_code: 200,
        data: Bytes::from(vec![0; 4_000]),
    }));
    routes[0].attributes = AttrSet::new(attrs);
    let prepared = profile.prepare_unicast_candidate(&routes[0], None).unwrap();
    let export::PreparedUnicastCandidate::Ipv4Body { attrs, entry } = prepared else {
        panic!("IPv4 body fixture")
    };
    let initial = profile
        .build_ipv4_body(&[entry], &[], &attrs)
        .unwrap()
        .encoded_len();
    let payload = 4_000 + profile.max_message_len() - initial;
    AttrSet::edit(&mut routes[0].attributes, |attrs| {
        let PathAttribute::Unknown(raw) = attrs.last_mut().unwrap() else {
            panic!("raw attr")
        };
        raw.data = Bytes::from(vec![0; payload]);
    });
    routes[2].attributes = Arc::clone(&routes[0].attributes);
    routes[1].attributes = Arc::clone(&routes[0].attributes);
    AttrSet::edit(&mut routes[1].attributes, |attrs| {
        let PathAttribute::Unknown(raw) = attrs.last_mut().unwrap() else {
            panic!("raw attr")
        };
        raw.data = Bytes::from(vec![1; payload]);
    });
    session.writer_bulk_admitted = BYTE_BUDGET - u64::try_from(profile.max_message_len()).unwrap();
    session
        .handle_outbound_route_update(pacing_update(&session, routes))
        .await;
    let first = frames.try_recv().unwrap();
    assert_eq!(first.len(), profile.max_message_len());
    assert_eq!(delivered(vec![first]), vec![Some(0)]);
    assert!(frames.try_recv().is_err());
    assert!(session.pending_outbound.as_ref().unwrap().bytes_blocked());
    for _ in 0..4 {
        session.advance_pending_outbound();
    }
    assert!(frames.try_recv().is_err(), "no duplicate A1 while blocked");
    completed.send_replace(session.writer_bulk_admitted);
    admit_until_blocked(&mut session);
    let mut rest = Vec::new();
    while let Ok(frame) = frames.try_recv() {
        rest.push(frame);
    }
    assert_eq!(delivered(rest), vec![Some(2), Some(1), None]);
    assert!(session.pending_outbound.is_none());
    assert!(session.writer_bytes_held() <= BYTE_BUDGET);
}

#[tokio::test(start_paused = true)]
async fn resumed_groups_keep_original_override_indices_after_filtering_and_slicing() {
    let (mut session, _wire) = shared_group_member(65001).await;
    let negotiated = Arc::make_mut(session.negotiated.as_mut().unwrap());
    negotiated.negotiated_families = vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];
    negotiated
        .extended_nexthop_families
        .insert((Afi::Ipv4, Safi::Unicast), Afi::Ipv6);
    let (mut frames, completed) = hand_writer(&mut session);
    let mut routes = pacing_routes(7, false);
    routes[1] = make_v6_unicast_route("2001:db8::1".parse().unwrap());
    let excluded = PeerId::from_addr("192.0.2.99".parse().unwrap());
    routes[3].peer = excluded;
    let v4 = "192.0.2.20".parse::<IpAddr>().unwrap();
    let other_v4 = "192.0.2.30".parse::<IpAddr>().unwrap();
    let mp4 = "2001:db8::40".parse::<IpAddr>().unwrap();
    let v6 = "2001:db8::60".parse::<IpAddr>().unwrap();
    let prefixes: Vec<_> = routes.iter().map(|route| route.prefix).collect();
    let profile = session.publish_export_profile();
    let maximum = u64::try_from(profile.max_message_len()).unwrap();
    let update = OutboundRouteUpdate {
        exact_export_snapshot: Some(profile),
        announce: routes.into(),
        announce_source_exclusion: Some(excluded),
        next_hop_override: vec![
            None,
            Some(rustbgpd_policy::NextHopAction::Specific(v6)),
            Some(rustbgpd_policy::NextHopAction::Specific(v4)),
            None,
            Some(rustbgpd_policy::NextHopAction::Specific(mp4)),
            Some(rustbgpd_policy::NextHopAction::Specific(v4)),
            Some(rustbgpd_policy::NextHopAction::Specific(other_v4)),
        ]
        .into(),
        exempt_announce: 1,
        end_of_rib: vec![(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)],
        ..OutboundRouteUpdate::default()
    };
    session.writer_bulk_admitted = BYTE_BUDGET - maximum;
    session.handle_outbound_route_update(update).await;
    assert_eq!(delivered(vec![frames.try_recv().unwrap()]), vec![Some(0)]);
    completed.send_replace(session.writer_bulk_admitted);
    // A second slice starts at source index 1, with one frame's headroom.
    session.writer_bulk_admitted += BYTE_BUDGET - maximum;
    session.advance_pending_outbound();
    assert_eq!(
        delivered(vec![frames.try_recv().unwrap()]),
        vec![Some(2), Some(5)]
    );
    assert!(frames.try_recv().is_err());
    assert!(session.pending_outbound.as_ref().unwrap().bytes_blocked());
    completed.send_replace(session.writer_bulk_admitted);
    admit_until_blocked(&mut session);
    let mut seen = Vec::new();
    let mut eors = 0;
    while let Ok(mut frame) = frames.try_recv() {
        let Message::Update(message) =
            rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("UPDATE")
        };
        let parsed = message.parse(true, false, &[]).unwrap();
        for entry in parsed.announced {
            let next_hop = parsed
                .attributes
                .iter()
                .find_map(|attr| match attr {
                    PathAttribute::NextHop(ip) => Some(IpAddr::V4(*ip)),
                    _ => None,
                })
                .expect("body NEXT_HOP");
            seen.push((Prefix::V4(entry.prefix), next_hop));
        }
        for attr in parsed.attributes {
            match attr {
                PathAttribute::MpReachNlri(mp) => {
                    for entry in mp.announced {
                        seen.push((entry.prefix, mp.next_hop));
                    }
                }
                PathAttribute::MpUnreachNlri(mp) if mp.withdrawn.is_empty() => eors += 1,
                _ => {}
            }
        }
    }
    assert_eq!(
        seen,
        vec![
            (prefixes[6], other_v4),
            (prefixes[4], mp4),
            (prefixes[1], v6)
        ]
    );
    assert_eq!(
        eors, 1,
        "extended next hop suppresses the IPv4 empty-body EoR"
    );
    assert!(session.pending_outbound.is_none());
}

/// A resume is bounded by writer bytes, not routes, so it is cheap. It must
/// not undo the halving that an expensive fresh slice earned.
#[tokio::test(start_paused = true)]
async fn cheap_resumes_keep_fresh_slices_halving() {
    const SLICE: usize = super::shared_group::PROGRESSIVE_SLICE_ROUTES;
    let (mut session, _wire) = shared_group_member(65001).await;
    let (mut frames, completed) = hand_writer(&mut session);
    let maximum = u64::from(session.outbound_max_message_len());
    // Distinct MEDs: one group and one frame per route.
    let routes = pacing_routes(u32::try_from(3 * SLICE).unwrap(), true);
    session.writer_bulk_admitted = BYTE_BUDGET;
    session
        .handle_outbound_route_update(pacing_update(&session, routes))
        .await;
    assert!(
        frames.try_recv().is_err(),
        "no room before the cost is pinned"
    );
    session.pending_outbound.as_mut().unwrap().test_slice_cost =
        Some(super::outbound::SLICE_TIME_BUDGET + Duration::from_millis(1));
    let mut sizes = Vec::new();
    for _ in 0..3 {
        // Two frames of headroom park the fresh slice; a drained writer
        // then resumes the rest of it.
        completed.send_replace(session.writer_bulk_admitted);
        session.writer_bulk_admitted += BYTE_BUDGET - 2 * maximum;
        session.advance_pending_outbound();
        assert!(session.pending_outbound.as_ref().unwrap().slice_parked());
        completed.send_replace(session.writer_bulk_admitted);
        session.advance_pending_outbound();
        assert!(!session.pending_outbound.as_ref().unwrap().slice_parked());
        let mut sent = Vec::new();
        while let Ok(frame) = frames.try_recv() {
            sent.push(frame);
        }
        sizes.push(delivered(sent).len());
    }
    assert_eq!(sizes, [SLICE, SLICE / 2, SLICE / 4]);
}

/// The peer's view of `frames`: one entry per NLRI, refresh marker and
/// End-of-RIB, in wire order.
fn wire_items(frames: Vec<Bytes>) -> Vec<String> {
    let mut items = Vec::new();
    for mut frame in frames {
        let update = match rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN)
            .unwrap()
        {
            Message::Update(update) => update,
            Message::RouteRefresh(marker) => {
                items.push(format!("{marker:?}"));
                continue;
            }
            other => panic!("unexpected bulk frame {other:?}"),
        };
        let parsed = update.parse(true, false, &[]).unwrap();
        let before = items.len();
        macro_rules! push {
            ($kind:literal, $($list:expr),+) => {
                $(items.extend($list.iter().map(|nlri| format!("{} {nlri:?}", $kind)));)+
            };
        }
        push!("withdraw", parsed.withdrawn);
        push!("announce", parsed.announced);
        let mut family = None;
        for attr in parsed.attributes {
            match attr {
                PathAttribute::MpReachNlri(mp) => {
                    family = Some((mp.afi, mp.safi));
                    push!(
                        "announce",
                        mp.announced,
                        mp.flowspec_announced,
                        mp.evpn_announced,
                        mp.bgpls_announced,
                        mp.vpn_announced,
                        mp.labeled_announced,
                        mp.rtc_announced,
                        mp.vpn_flowspec_announced
                    );
                }
                PathAttribute::MpUnreachNlri(mp) => {
                    family = Some((mp.afi, mp.safi));
                    push!(
                        "withdraw",
                        mp.withdrawn,
                        mp.flowspec_withdrawn,
                        mp.evpn_withdrawn,
                        mp.bgpls_withdrawn,
                        mp.vpn_withdrawn,
                        mp.labeled_withdrawn,
                        mp.rtc_withdrawn,
                        mp.vpn_flowspec_withdrawn
                    );
                }
                _ => {}
            }
        }
        if items.len() == before {
            items.push(format!("EoR {family:?}"));
        }
    }
    items
}

/// Drain one envelope to completion and return the peer's view. Pressured,
/// every step starts with little more than one frame of writer headroom, so
/// slices park partway through a group and resume across many steps.
async fn drain_envelope(
    families: &[(Afi, Safi)],
    mut update: OutboundRouteUpdate,
    pressured: bool,
) -> Vec<String> {
    let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let negotiated = Arc::make_mut(session.negotiated.as_mut().unwrap());
    negotiated.peer_enhanced_route_refresh = true;
    for family in families {
        if !negotiated.negotiated_families.contains(family) {
            negotiated.negotiated_families.push(*family);
        }
    }
    session.timers.hold = None;
    if update.end_of_rib.is_empty() {
        update.end_of_rib = families.to_vec();
    }
    wire_items(drain_frames(&mut session, update, pressured).await.0)
}

/// [`drain_envelope`] on a prepared session, returning the frames as sent
/// and, for each, whether the resume of a parked slice sent it.
async fn drain_frames(
    session: &mut PeerSession,
    mut update: OutboundRouteUpdate,
    pressured: bool,
) -> (Vec<Bytes>, Vec<bool>) {
    let (mut frames, completed) = hand_writer(session);
    // One maximum frame plus two markers' worth: a full frame or two
    // markers per step.
    let headroom = u64::from(session.outbound_max_message_len()) + 40;
    update.exact_export_snapshot = Some(session.publish_export_profile());
    if pressured {
        session.writer_bulk_admitted = BYTE_BUDGET - headroom;
    }
    session.handle_outbound_route_update(update).await;
    let mut sink = Vec::new();
    let mut resumed = Vec::new();
    let (mut parked, mut resuming) = (false, false);
    for _ in 0..10_000 {
        assert!(session.writer_bytes_held() <= BYTE_BUDGET);
        while let Ok(frame) = frames.try_recv() {
            sink.push(frame);
            resumed.push(resuming);
        }
        // An admission step that starts with a parked slice only resumes it.
        resuming = session
            .pending_outbound
            .as_ref()
            .is_some_and(super::outbound::PendingOutbound::slice_parked);
        parked |= resuming;
        if session.pending_outbound.is_none() {
            break;
        }
        completed.send_replace(session.writer_bulk_admitted);
        if pressured {
            session.writer_bulk_admitted += BYTE_BUDGET - headroom;
            session.advance_pending_outbound();
        } else {
            admit_until_blocked(session);
        }
    }
    assert!(session.pending_outbound.is_none(), "envelope completed");
    assert!(session.writer_priority_tx.is_some(), "session remains up");
    assert_eq!(parked, pressured, "only the pressured drain parks a slice");
    (sink, resumed)
}

/// A slice parked mid-group and resumed in one-frame steps delivers exactly
/// what an unpressured drain of the same envelope does: every item once, in
/// order, with End-of-RIB last.
async fn assert_resume_matches_unpressured(
    families: &[(Afi, Safi)],
    update: impl Fn() -> OutboundRouteUpdate,
    expected: usize,
) {
    let reference = drain_envelope(families, update(), false).await;
    assert_eq!(
        reference.len(),
        expected,
        "{families:?}: complete reference"
    );
    let unique: std::collections::HashSet<_> = reference.iter().collect();
    assert_eq!(unique.len(), expected, "{families:?}: no duplicates");
    let eors = reference
        .iter()
        .filter(|item| item.starts_with("EoR"))
        .count();
    assert!(eors > 0, "{families:?}");
    assert!(
        reference[expected - eors..]
            .iter()
            .all(|item| item.starts_with("EoR")),
        "{families:?}: End-of-RIB follows every route"
    );
    let resumed = drain_envelope(families, update(), true).await;
    assert_eq!(resumed, reference, "{families:?}");
}

/// More rows than one 2,048-row slice, so the second slice resumes from a
/// nonzero source index.
const RESUME_ROWS: u32 = 3_000;

fn resume_rows<T: Clone>(template: &T, vary: impl Fn(&mut T, u32)) -> Vec<T> {
    (0..RESUME_ROWS)
        .map(|index| {
            let mut row = template.clone();
            vary(&mut row, index);
            row
        })
        .collect()
}

fn resume_vpn_routes() -> Vec<rustbgpd_rib::VpnRibRoute> {
    resume_rows(&make_vpn_rib_route(100), |route, index| {
        route.nlri.prefix = VpnPrefix::v4(Ipv4Addr::from(0x1400_0000 | index), 32).unwrap();
    })
}

fn resume_evpn_routes() -> Vec<rustbgpd_rib::EvpnRibRoute> {
    resume_rows(&make_smet_route(2), |route, index| {
        let EvpnRoute::Smet(nlri) = &mut route.route else {
            panic!("SMET")
        };
        nlri.originator_ip = IpAddr::V4(Ipv4Addr::from(0xc633_0000 | index));
    })
}

fn resume_bgpls_routes() -> Vec<rustbgpd_rib::BgpLsRibRoute> {
    resume_rows(&make_bgpls_route(1), |route, index| {
        route.nlri.payload = Bytes::copy_from_slice(&index.to_be_bytes());
    })
}

fn resume_labeled_routes() -> Vec<rustbgpd_rib::LabeledRibRoute> {
    resume_rows(&make_labeled_rib_route(100), |route, index| {
        route.nlri.prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x1400_0000 | index), 32));
    })
}

fn resume_rtc_routes() -> Vec<rustbgpd_rib::RtcRibRoute> {
    resume_rows(&make_rtc_rib_route(1), |route, index| {
        route.nlri =
            rustbgpd_wire::RtcNlri::new(65002, 0x0002_fdea_0000_0000 | u64::from(index), 96)
                .unwrap();
    })
}

fn resume_flowspec_routes(vpn_v6: bool) -> Vec<FlowSpecRoute> {
    (0..RESUME_ROWS as usize)
        .map(|index| small_flowspec_route(index, vpn_v6, false))
        .collect()
}

const RESUME_ITEMS: usize = RESUME_ROWS as usize + 1;

#[tokio::test(start_paused = true)]
async fn parked_end_of_rib_markers_resume_across_families() {
    let families = [
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv6, Safi::Unicast),
        (Afi::L2Vpn, Safi::Evpn),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::FlowSpec),
        (Afi::BgpLs, Safi::BgpLs),
    ];
    assert_resume_matches_unpressured(&families, OutboundRouteUpdate::default, families.len())
        .await;
}

#[tokio::test(start_paused = true)]
async fn parked_refresh_markers_resume_in_order() {
    let marked = [
        (Afi::Ipv4, Safi::Unicast),
        (Afi::Ipv6, Safi::Unicast),
        (Afi::Ipv4, Safi::MplsVpn),
    ];
    let families = [marked.as_slice(), &[(Afi::L2Vpn, Safi::Evpn)]].concat();
    assert_resume_matches_unpressured(
        &families,
        || OutboundRouteUpdate {
            refresh_markers: [RouteRefreshSubtype::BoRR, RouteRefreshSubtype::EoRR]
                .into_iter()
                .flat_map(|subtype| marked.map(|(afi, safi)| (afi, safi, subtype)))
                .collect(),
            end_of_rib: vec![(Afi::L2Vpn, Safi::Evpn)],
            ..OutboundRouteUpdate::default()
        },
        2 * marked.len() + 1,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn parked_unicast_withdrawals_resume_across_shared_and_own_rows() {
    for v6 in [false, true] {
        let rows: Vec<(Prefix, u32)> = (0..RESUME_ROWS)
            .map(|index| {
                let prefix = if v6 {
                    Prefix::V6(Ipv6Prefix::new(
                        Ipv6Addr::from((0x2001_0db8_u128 << 96) | u128::from(index)),
                        128,
                    ))
                } else {
                    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from((20 << 24) | index), 32))
                };
                (prefix, 0)
            })
            .collect();
        let (shared, own) = rows.split_at(RESUME_ROWS as usize / 2);
        let shared = Arc::new(shared.to_vec());
        let family = (if v6 { Afi::Ipv6 } else { Afi::Ipv4 }, Safi::Unicast);
        assert_resume_matches_unpressured(
            &[family],
            || OutboundRouteUpdate {
                shared_withdraw: SharedWithdrawals::from(Arc::clone(&shared)),
                withdraw: own.to_vec(),
                ..OutboundRouteUpdate::default()
            },
            RESUME_ITEMS,
        )
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn parked_flowspec_announcements_and_withdrawals_resume_in_order() {
    for vpn_v6 in [false, true] {
        let family = if vpn_v6 {
            (Afi::Ipv6, Safi::FlowSpecVpn)
        } else {
            (Afi::Ipv4, Safi::FlowSpec)
        };
        let routes = resume_flowspec_routes(vpn_v6);
        assert_resume_matches_unpressured(
            &[family],
            || OutboundRouteUpdate {
                flowspec_announce: routes.clone(),
                ..OutboundRouteUpdate::default()
            },
            RESUME_ITEMS,
        )
        .await;
        assert_resume_matches_unpressured(
            &[family],
            || OutboundRouteUpdate {
                flowspec_withdraw: routes.iter().map(FlowSpecRoute::selection_key).collect(),
                ..OutboundRouteUpdate::default()
            },
            RESUME_ITEMS,
        )
        .await;
    }
}

#[tokio::test(start_paused = true)]
async fn parked_vpn_withdrawals_resume_in_order() {
    let keys: Vec<_> = resume_vpn_routes()
        .iter()
        .map(rustbgpd_rib::VpnRibRoute::key)
        .collect();
    assert_resume_matches_unpressured(
        &[(Afi::Ipv4, Safi::MplsVpn)],
        || OutboundRouteUpdate {
            vpn_withdraw: keys.clone(),
            ..OutboundRouteUpdate::default()
        },
        RESUME_ITEMS,
    )
    .await;
}

/// An inventory another owner still holds stays in the envelope instead of
/// moving into the slice; resumption reads it by source index.
#[tokio::test(start_paused = true)]
async fn parked_shared_evpn_and_vpn_announcements_resume_in_order() {
    let evpn = Arc::new(resume_evpn_routes());
    assert_resume_matches_unpressured(
        &[(Afi::L2Vpn, Safi::Evpn)],
        || OutboundRouteUpdate {
            evpn_announce: Arc::clone(&evpn),
            ..OutboundRouteUpdate::default()
        },
        RESUME_ITEMS,
    )
    .await;
    let vpn = Arc::new(resume_vpn_routes());
    assert_resume_matches_unpressured(
        &[(Afi::Ipv4, Safi::MplsVpn)],
        || OutboundRouteUpdate {
            vpn_announce: Arc::clone(&vpn),
            ..OutboundRouteUpdate::default()
        },
        RESUME_ITEMS,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn parked_evpn_withdrawals_resume_in_order() {
    let keys: Vec<_> = resume_evpn_routes()
        .iter()
        .map(rustbgpd_rib::EvpnRibRoute::key)
        .collect();
    assert_resume_matches_unpressured(
        &[(Afi::L2Vpn, Safi::Evpn)],
        || OutboundRouteUpdate {
            evpn_withdraw: keys.clone(),
            ..OutboundRouteUpdate::default()
        },
        RESUME_ITEMS,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn parked_bgpls_announcements_and_withdrawals_resume_in_order() {
    let routes = resume_bgpls_routes();
    let family = [(Afi::BgpLs, Safi::BgpLs)];
    assert_resume_matches_unpressured(
        &family,
        || OutboundRouteUpdate {
            bgpls_announce: routes.clone(),
            ..OutboundRouteUpdate::default()
        },
        RESUME_ITEMS,
    )
    .await;
    assert_resume_matches_unpressured(
        &family,
        || OutboundRouteUpdate {
            bgpls_withdraw: routes
                .iter()
                .map(rustbgpd_rib::BgpLsRibRoute::key)
                .collect(),
            ..OutboundRouteUpdate::default()
        },
        RESUME_ITEMS,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn parked_labeled_withdrawals_resume_in_order() {
    let keys: Vec<_> = resume_labeled_routes()
        .iter()
        .map(rustbgpd_rib::LabeledRibRoute::key)
        .collect();
    assert_resume_matches_unpressured(
        &[(Afi::Ipv4, Safi::LabeledUnicast)],
        || OutboundRouteUpdate {
            labeled_withdraw: keys.clone(),
            ..OutboundRouteUpdate::default()
        },
        RESUME_ITEMS,
    )
    .await;
}

#[tokio::test(start_paused = true)]
async fn parked_rtc_announcements_and_withdrawals_resume_in_order() {
    let routes = resume_rtc_routes();
    let family = [(Afi::Ipv4, Safi::RtConstrain)];
    assert_resume_matches_unpressured(
        &family,
        || OutboundRouteUpdate {
            rtc_announce: routes.clone(),
            ..OutboundRouteUpdate::default()
        },
        RESUME_ITEMS,
    )
    .await;
    assert_resume_matches_unpressured(
        &family,
        || OutboundRouteUpdate {
            rtc_withdraw: routes.iter().map(rustbgpd_rib::RtcRibRoute::key).collect(),
            ..OutboundRouteUpdate::default()
        },
        RESUME_ITEMS,
    )
    .await;
}

/// Private families move source rows into the active slice. A paused slice
/// must retain those originals, release them under the same retirement budget,
/// and keep its credit/latch until both that slice and the remainder are gone.
#[tokio::test(start_paused = true)]
#[expect(
    clippy::too_many_lines,
    reason = "one ownership regression compares complete drain and abort for all moved source families"
)]
async fn moved_partial_slices_resume_and_retire_before_releasing_credit() {
    const ROWS: usize = 3 * QUEUE_SLICE;
    for family in [
        (Afi::L2Vpn, Safi::Evpn),
        (Afi::Ipv4, Safi::MplsVpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
    ] {
        for abort in [false, true] {
            let (mut session, _wire) = shared_group_member(65001).await;
            Arc::make_mut(session.negotiated.as_mut().unwrap())
                .negotiated_families
                .push(family);
            let (mut frames, completed) = hand_writer(&mut session);
            let attrs = make_smet_route(2).attributes;
            let credit = Arc::new(rustbgpd_rib::OutboundCredit::default());
            let latch = Arc::new(rustbgpd_rib::OperationLatch::new(Arc::default()));
            let weak = Arc::downgrade(&latch);
            let mut update = OutboundRouteUpdate {
                exact_export_snapshot: Some(session.publish_export_profile()),
                credit: Some(rustbgpd_rib::OutboundCharge::new(&credit, 7)),
                latch: Some(latch),
                end_of_rib: vec![family],
                ..OutboundRouteUpdate::default()
            };
            match family.1 {
                Safi::Evpn => {
                    update.evpn_announce = (0..ROWS)
                        .map(|row| {
                            let mut route = make_smet_route(2);
                            route.attributes = Arc::clone(&attrs);
                            let EvpnRoute::Smet(nlri) = &mut route.route else {
                                panic!("SMET")
                            };
                            nlri.originator_ip = IpAddr::V4(Ipv4Addr::from(
                                0xc633_0000 | u32::try_from(row).unwrap(),
                            ));
                            route
                        })
                        .collect::<Vec<_>>()
                        .into();
                }
                Safi::MplsVpn => {
                    update.vpn_announce = (0..ROWS)
                        .map(|row| {
                            let mut route = make_vpn_rib_route(100 + u32::try_from(row).unwrap());
                            route.attributes = Arc::clone(&attrs);
                            route.nlri.prefix = VpnPrefix::v4(
                                Ipv4Addr::from(0x1400_0000 | u32::try_from(row).unwrap()),
                                32,
                            )
                            .unwrap();
                            route
                        })
                        .collect::<Vec<_>>()
                        .into();
                }
                Safi::LabeledUnicast => {
                    update.labeled_announce = (0..ROWS)
                        .map(|row| {
                            let mut route =
                                make_labeled_rib_route(100 + u32::try_from(row).unwrap());
                            route.attributes = Arc::clone(&attrs);
                            route.nlri.prefix = Prefix::V4(Ipv4Prefix::new(
                                Ipv4Addr::from(0x1400_0000 | u32::try_from(row).unwrap()),
                                32,
                            ));
                            route
                        })
                        .collect();
                }
                _ => unreachable!(),
            }
            let live = || Arc::strong_count(&attrs) - 1;
            session.writer_bulk_admitted = BYTE_BUDGET - u64::from(rustbgpd_wire::MAX_MESSAGE_LEN);
            session.handle_outbound_route_update(update).await;
            assert!(session.pending_outbound.as_ref().unwrap().bytes_blocked());
            assert_eq!(frames.len(), 1, "{family:?}: first chunk sent");
            assert_eq!(
                live(),
                ROWS,
                "{family:?}: only original source owners remain parked"
            );
            assert_eq!(credit.rows(), 7);
            assert_eq!(weak.strong_count(), 1);
            if abort {
                let mut before = live();
                session.retire_pending_outbound();
                assert_eq!(
                    before - live(),
                    QUEUE_SLICE,
                    "moved and remaining rows share one release budget"
                );
                while session.pending_outbound.is_some() {
                    assert_eq!(credit.rows(), 7);
                    assert_eq!(weak.strong_count(), 1);
                    before = live();
                    session.advance_pending_outbound();
                    assert!(before - live() <= QUEUE_SLICE);
                }
                assert_eq!(frames.len(), 1, "teardown never resumes the partial group");
            } else {
                let mut seen = Vec::new();
                let mut eors = 0;
                for _ in 0..16 {
                    while let Ok(mut frame) = frames.try_recv() {
                        let Message::Update(message) = rustbgpd_wire::decode_message(
                            &mut frame,
                            rustbgpd_wire::MAX_MESSAGE_LEN,
                        )
                        .unwrap() else {
                            panic!("UPDATE")
                        };
                        for attr in message.parse(true, false, &[]).unwrap().attributes {
                            match attr {
                                PathAttribute::MpReachNlri(mp) => {
                                    for nlri in mp.evpn_announced {
                                        let EvpnRoute::Smet(nlri) = nlri else {
                                            panic!("SMET")
                                        };
                                        let IpAddr::V4(ip) = nlri.originator_ip else {
                                            panic!("v4 originator")
                                        };
                                        seen.push(u32::from(ip) & 0xffff);
                                    }
                                    seen.extend(
                                        mp.vpn_announced
                                            .into_iter()
                                            .map(|entry| entry.nlri.labels[0].label - 100),
                                    );
                                    seen.extend(
                                        mp.labeled_announced
                                            .into_iter()
                                            .map(|entry| entry.nlri.labels[0].label - 100),
                                    );
                                }
                                PathAttribute::MpUnreachNlri(_) => eors += 1,
                                _ => {}
                            }
                        }
                    }
                    if session.pending_outbound.is_none() {
                        break;
                    }
                    assert_eq!(credit.rows(), 7);
                    assert_eq!(weak.strong_count(), 1);
                    completed.send_replace(session.writer_bulk_admitted);
                    admit_until_blocked(&mut session);
                }
                assert_eq!(
                    seen,
                    (0..u32::try_from(ROWS).unwrap()).collect::<Vec<_>>(),
                    "{family:?}"
                );
                assert_eq!(eors, 1);
            }
            assert!(session.pending_outbound.is_none());
            assert_eq!(live(), 0);
            assert_eq!(credit.rows(), 0);
            assert_eq!(weak.strong_count(), 0);
        }
    }
}

#[tokio::test(start_paused = true)]
async fn extended_message_admission_stays_within_writer_byte_budget() {
    large_frame_admission_stays_within_budget(true).await;
}

#[tokio::test(start_paused = true)]
async fn standard_message_admission_stays_within_writer_byte_budget() {
    large_frame_admission_stays_within_budget(false).await;
}

#[tokio::test(start_paused = true)]
async fn marker_only_envelope_waits_for_complete_frame_capacity() {
    let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    let (mut frames, completed) = hand_writer(&mut session);
    session.writer_bulk_admitted = BYTE_BUDGET - 22;
    session
        .handle_outbound_route_update(OutboundRouteUpdate {
            end_of_rib: vec![(Afi::Ipv4, Safi::Unicast)],
            ..OutboundRouteUpdate::default()
        })
        .await;
    assert!(frames.try_recv().is_err(), "the 23-byte EoR cannot fit");
    assert!(session.pending_outbound.as_ref().unwrap().bytes_blocked());
    for _ in 0..8 {
        session.advance_pending_outbound();
    }
    assert!(
        frames.try_recv().is_err(),
        "waiting does not consume the marker"
    );
    completed.send_replace(session.writer_bulk_admitted);
    admit_until_blocked(&mut session);
    assert!(session.pending_outbound.is_none());
    assert_eq!(delivered(vec![frames.try_recv().unwrap()]), vec![None]);
    assert!(frames.try_recv().is_err(), "the marker is admitted once");
}

#[tokio::test(start_paused = true)]
async fn oversized_route_resumes_to_existing_post_commit_failure() {
    for communities in [1_100, 20_000] {
        let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        session.timers.hold = None;
        let (mut frames, completed) = hand_writer(&mut session);
        session.writer_bulk_admitted = BYTE_BUDGET - 1;
        let mut route = pacing_routes(1, true).pop().unwrap();
        AttrSet::edit(&mut route.attributes, |attrs| {
            attrs.push(PathAttribute::Communities((0..communities).collect()));
        });
        session
            .handle_outbound_route_update(pacing_update(&session, vec![route]))
            .await;
        assert!(session.pending_outbound.as_ref().unwrap().bytes_blocked());
        assert!(
            session.writer_priority_tx.is_some(),
            "waiting is not an error"
        );
        completed.send_replace(session.writer_bulk_admitted);
        admit_until_blocked(&mut session);
        assert!(
            session.writer_priority_tx.is_none(),
            "the live encoder rejects the oversized route"
        );
        assert!(
            frames.try_recv().is_err(),
            "no oversized frame or successful EoR"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn oversized_withdrawal_resumes_to_existing_post_commit_failure() {
    let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    Arc::make_mut(session.negotiated.as_mut().unwrap())
        .negotiated_families
        .push((Afi::BgpLs, Safi::BgpLs));
    session.timers.hold = None;
    let (mut frames, completed) = hand_writer(&mut session);
    session.writer_bulk_admitted = BYTE_BUDGET - 1;
    let mut route = make_bgpls_route(1);
    route.nlri.payload = Bytes::from(vec![0; 5_000]);
    session
        .handle_outbound_route_update(OutboundRouteUpdate {
            exact_export_snapshot: Some(session.publish_export_profile()),
            bgpls_withdraw: vec![route.key()],
            end_of_rib: vec![(Afi::BgpLs, Safi::BgpLs)],
            ..OutboundRouteUpdate::default()
        })
        .await;
    assert!(session.pending_outbound.as_ref().unwrap().bytes_blocked());
    completed.send_replace(session.writer_bulk_admitted);
    admit_until_blocked(&mut session);
    assert!(
        session.writer_priority_tx.is_none(),
        "the live encoder rejects the oversized withdrawal"
    );
    assert!(
        frames.try_recv().is_err(),
        "no oversized frame or successful EoR"
    );
}

#[tokio::test(start_paused = true)]
async fn every_family_waits_for_complete_announcement_and_withdrawal_frames() {
    macro_rules! family {
        ($family:expr, $route:expr, $announce:ident, $withdraw:ident) => {{
            let route = $route;
            let key = route.key();
            for update in [
                OutboundRouteUpdate {
                    $announce: vec![route].into(),
                    ..OutboundRouteUpdate::default()
                },
                OutboundRouteUpdate {
                    $withdraw: vec![key],
                    ..OutboundRouteUpdate::default()
                },
            ] {
                assert_family_frame_wait($family, update).await;
            }
        }};
    }
    family!(
        (Afi::L2Vpn, Safi::Evpn),
        make_smet_route(2),
        evpn_announce,
        evpn_withdraw
    );
    family!(
        (Afi::BgpLs, Safi::BgpLs),
        make_bgpls_route(1),
        bgpls_announce,
        bgpls_withdraw
    );
    family!(
        (Afi::Ipv4, Safi::MplsVpn),
        make_vpn_rib_route(100),
        vpn_announce,
        vpn_withdraw
    );
    family!(
        (Afi::Ipv4, Safi::LabeledUnicast),
        make_labeled_rib_route(100),
        labeled_announce,
        labeled_withdraw
    );
    family!(
        (Afi::Ipv4, Safi::RtConstrain),
        make_rtc_rib_route(100),
        rtc_announce,
        rtc_withdraw
    );
    for rd in [None, Some("65000:1".parse().unwrap())] {
        let mut route = make_flowspec_route();
        route.rd = rd;
        let key = FlowSpecKey {
            afi: route.afi,
            rd,
            rule: route.rule.clone(),
        };
        let family = key.family();
        for update in [
            OutboundRouteUpdate {
                flowspec_announce: vec![route],
                ..OutboundRouteUpdate::default()
            },
            OutboundRouteUpdate {
                flowspec_withdraw: vec![key],
                ..OutboundRouteUpdate::default()
            },
        ] {
            assert_family_frame_wait(family, update).await;
        }
    }
    for route in [
        make_route(100),
        make_v6_unicast_route("2001:db8::1".parse().unwrap()),
    ] {
        let afi = match route.prefix {
            Prefix::V4(_) => Afi::Ipv4,
            Prefix::V6(_) => Afi::Ipv6,
        };
        assert_family_frame_wait(
            (afi, Safi::Unicast),
            OutboundRouteUpdate {
                withdraw: vec![(route.prefix, 0)],
                ..OutboundRouteUpdate::default()
            },
        )
        .await;
    }
}

fn small_flowspec_route(index: usize, vpn_v6: bool, distinct: bool) -> FlowSpecRoute {
    let mut route = make_flowspec_route();
    route.afi = if vpn_v6 { Afi::Ipv6 } else { Afi::Ipv4 };
    route.rd = vpn_v6.then(|| "65000:1".parse().unwrap());
    route.rule.components = vec![FlowSpecComponent::DestinationPrefix(if vpn_v6 {
        FlowSpecPrefix::V6(rustbgpd_wire::Ipv6PrefixOffset {
            prefix: Ipv6Prefix::new(
                Ipv6Addr::from((0x2001_0db8_u128 << 96) | u128::try_from(index).unwrap()),
                128,
            ),
            offset: 0,
        })
    } else {
        FlowSpecPrefix::V4(Ipv4Prefix::new(
            Ipv4Addr::from(0x1400_0000 | u32::try_from(index).unwrap()),
            32,
        ))
    })];
    AttrSet::edit(&mut route.attributes, |attrs| {
        attrs.extend([
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(vec![65_002, 64_600, 64_700])],
            }),
            PathAttribute::Communities(vec![100, 200]),
        ]);
    });
    let med = u32::try_from(if distinct { index } else { 0 }).unwrap();
    set_pacing_med(&mut route.attributes, med);
    route
}

#[tokio::test(start_paused = true)]
async fn small_flowspec_rules_admit_a_full_slice_with_available_credit() {
    const SLICE: usize = super::super::shared_group::PROGRESSIVE_SLICE_ROUTES;
    for vpn_v6 in [false, true] {
        for mode in 0..3 {
            let (mut session, _commands, _rib_rx) =
                make_test_session_with_channels(65001, 65002, 64);
            let (client, _server) = connected_stream_pair().await;
            session.test_install_stream(client);
            establish_test_session(&mut session, 65002).await;
            let family = if vpn_v6 {
                (Afi::Ipv6, Safi::FlowSpecVpn)
            } else {
                (Afi::Ipv4, Safi::FlowSpec)
            };
            Arc::make_mut(session.negotiated.as_mut().unwrap())
                .negotiated_families
                .push(family);
            session.timers.hold = None;
            let (mut frames, completed) =
                hand_writer_with(&mut session, super::super::OUTBOUND_BUFFER);
            let routes: Vec<_> = (0..=SLICE)
                .map(|index| small_flowspec_route(index, vpn_v6, mode == 1))
                .collect();
            let expected: Vec<_> = routes.iter().map(|route| route.rule.clone()).collect();
            let mut update = OutboundRouteUpdate {
                exact_export_snapshot: Some(session.publish_export_profile()),
                end_of_rib: vec![family],
                ..OutboundRouteUpdate::default()
            };
            if mode == 2 {
                update.flowspec_withdraw =
                    routes.iter().map(FlowSpecRoute::selection_key).collect();
            } else {
                update.flowspec_announce = routes;
            }
            session.handle_outbound_route_update(update).await;
            let mut seen = Vec::new();
            let mut eors = 0;
            for step in 0..2 {
                while let Ok(mut frame) = frames.try_recv() {
                    let Message::Update(update) =
                        rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN)
                            .unwrap()
                    else {
                        panic!("UPDATE")
                    };
                    let parsed = update.parse(true, false, &[]).unwrap();
                    for attr in parsed.attributes {
                        match attr {
                            PathAttribute::MpReachNlri(mp) => {
                                seen.extend(mp.flowspec_announced);
                                seen.extend(
                                    mp.vpn_flowspec_announced.into_iter().map(|nlri| nlri.rule),
                                );
                            }
                            PathAttribute::MpUnreachNlri(mp) => {
                                if mp.flowspec_withdrawn.is_empty()
                                    && mp.vpn_flowspec_withdrawn.is_empty()
                                {
                                    eors += 1;
                                }
                                seen.extend(mp.flowspec_withdrawn);
                                seen.extend(
                                    mp.vpn_flowspec_withdrawn.into_iter().map(|nlri| nlri.rule),
                                );
                            }
                            _ => {}
                        }
                    }
                }
                if step == 0 {
                    assert_eq!(seen.len(), SLICE, "first slice, vpn={vpn_v6}, mode={mode}");
                    assert_eq!(seen, expected[..SLICE]);
                    assert_eq!(eors, 0);
                    assert!(session.pending_outbound.is_some());
                    completed.send_replace(session.writer_bulk_admitted);
                    admit_until_blocked(&mut session);
                }
            }
            assert_eq!(seen, expected);
            assert_eq!(eors, 1);
            assert!(session.pending_outbound.is_none());
            assert!(session.writer_bytes_held() <= BYTE_BUDGET);
            assert!(session.writer_priority_tx.is_some());
        }
    }
}

async fn assert_family_frame_wait(family: (Afi, Safi), mut update: OutboundRouteUpdate) {
    let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let negotiated = Arc::make_mut(session.negotiated.as_mut().unwrap());
    if !negotiated.negotiated_families.contains(&family) {
        negotiated.negotiated_families.push(family);
    }
    session.timers.hold = None;
    let profile = session.publish_export_profile();
    let bound = profile.max_message_len();
    update.exact_export_snapshot = Some(profile);
    update.end_of_rib = vec![family];
    let (mut frames, completed) = hand_writer(&mut session);
    session.writer_bulk_admitted = BYTE_BUDGET - u64::try_from(bound).unwrap() + 1;
    let held = session.writer_bulk_admitted;
    session.handle_outbound_route_update(update).await;
    for _ in 0..8 {
        session.advance_pending_outbound();
    }
    assert_eq!(session.writer_bytes_held(), held, "{family:?}");
    assert!(
        frames.try_recv().is_err(),
        "{family:?}: the frame cannot fit"
    );
    assert!(session.pending_outbound.as_ref().unwrap().bytes_blocked());
    completed.send_replace(session.writer_bulk_admitted);
    admit_until_blocked(&mut session);
    assert!(
        session.pending_outbound.is_none(),
        "{family:?}: cursor completed"
    );
    assert!(session.writer_bytes_held() <= BYTE_BUDGET);
    assert_eq!(
        frames.len(),
        2,
        "{family:?}: route frame then EoR, each once"
    );
    while let Ok(mut frame) = frames.try_recv() {
        let Message::Update(update) =
            rustbgpd_wire::decode_message(&mut frame, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap()
        else {
            panic!("{family:?}: non-UPDATE")
        };
        update.parse(true, false, &[]).unwrap();
    }
    assert!(
        session.writer_priority_tx.is_some(),
        "{family:?}: session remains up"
    );
}

async fn large_frame_admission_stays_within_budget(extended: bool) {
    const ROUTES: u32 = 2_049;
    let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    session.drive_fsm(Event::ManualStart).await;
    let mut capabilities = vec![
        Capability::MultiProtocol {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
        },
        Capability::FourOctetAs { asn: 65002 },
    ];
    if extended {
        capabilities.push(Capability::ExtendedMessage);
    }
    session
        .drive_fsm(Event::OpenReceived(rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities,
        }))
        .await;
    session.drive_fsm(Event::KeepaliveReceived).await;
    assert_eq!(session.fsm.state(), SessionState::Established);
    session.timers.hold = None;
    let (mut frames, completed) = hand_writer_with(&mut session, super::super::OUTBOUND_BUFFER);
    let communities = if extended { 16_350 } else { 1_000 };
    let routes = pacing_routes(ROUTES, true)
        .into_iter()
        .map(|mut route| {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities((0..communities).collect()));
            });
            route
        })
        .collect();
    session
        .handle_outbound_route_update(pacing_update(&session, routes))
        .await;
    let admitted = session.writer_bulk_admitted;
    assert!(admitted > 0, "the production cursor admitted frames");
    assert!(
        admitted <= BYTE_BUDGET,
        "one admission step exceeded the writer byte budget: {admitted} > {BYTE_BUDGET}"
    );
    assert!(
        session.pending_outbound.is_some(),
        "unsent rows retain their cursor"
    );
    assert!(
        session.writer_priority_tx.is_some(),
        "backpressure keeps the session up"
    );
    admit_until_blocked(&mut session);
    let plateau = session.writer_bulk_admitted;
    for _ in 0..8 {
        session.advance_pending_outbound();
    }
    assert_eq!(
        session.writer_bulk_admitted, plateau,
        "a paused reader stays bounded"
    );
    assert!(session.writer_bytes_held() <= BYTE_BUDGET);

    let mut seen = Vec::new();
    let mut eors = 0;
    for _ in 0..=ROUTES {
        while let Ok(mut frame) = frames.try_recv() {
            let Message::Update(update) =
                rustbgpd_wire::decode_message(&mut frame, session.outbound_max_message_len())
                    .unwrap()
            else {
                panic!("expected UPDATE");
            };
            let parsed = update.parse(true, false, &[]).unwrap();
            if parsed.announced.is_empty() {
                eors += 1;
                assert_eq!(seen.len(), ROUTES as usize, "EoR follows every route");
            }
            for route in parsed.announced {
                seen.push(u32::from(route.prefix.addr) & 0x00ff_ffff);
            }
        }
        completed.send_replace(session.writer_bulk_admitted);
        if session.pending_outbound.is_none() {
            break;
        }
        admit_until_blocked(&mut session);
        assert!(session.writer_bytes_held() <= BYTE_BUDGET);
    }
    assert_eq!(seen, (0..ROUTES).collect::<Vec<_>>());
    assert_eq!(eors, 1);
    assert!(session.pending_outbound.is_none());
}

/// A reader that stops draining holds the writer at its byte budget, not at
/// its frame count: admission stops with the cursor kept, and with send hold
/// enabled no deadline runs and no Cease is queued. Completing the backlog
/// wakes and resumes the same envelope, and the peer receives every route once, in order, each
/// envelope's End-of-RIB after its routes.
#[tokio::test(start_paused = true)]
async fn paused_writer_plateaus_at_byte_budget_and_resumes_in_order() {
    const ROUTES: u32 = 6_000;
    let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    let (mut frames, completed) = hand_writer(&mut session);

    let mut routes = heavy_routes(ROUTES + 1);
    let last = routes.split_off(ROUTES as usize);
    let reservation = u64::from(session.outbound_max_message_len());
    session
        .handle_outbound_route_update(pacing_update(&session, routes))
        .await;
    session
        .outbound_tx
        .try_send(pacing_update(&session, last))
        .unwrap();

    admit_until_blocked(&mut session);
    let held = session.writer_bytes_held();
    let pending = session.pending_outbound.as_ref().expect("cursor retained");
    assert!(pending.bytes_blocked(), "admission waits on bytes");
    let first = frames.try_recv().unwrap();
    let frame = u64::try_from(first.len()).unwrap();
    assert!(frame <= reservation);
    assert!(
        held <= BYTE_BUDGET && held + reservation > BYTE_BUDGET,
        "stops before the next complete-frame reservation exceeds the budget: {held}"
    );
    assert!(
        frames.len() < frames.max_capacity() / 4,
        "the frame count does not hold admission"
    );
    assert!(
        session.outbound_admission_timer.is_none(),
        "no deadline runs"
    );
    assert!(session.writer_priority_tx.is_some(), "no teardown");
    assert_eq!(session.fsm.state(), SessionState::Established);
    session.sample_outbound_queue_depth();
    assert_eq!(
        session
            .metrics
            .peer_outbound_writer_bytes(&session.peer_label),
        i64::try_from(held).unwrap()
    );
    let admitted = session.writer_bulk_admitted;
    for _ in 0..8 {
        session.advance_pending_outbound();
    }
    assert_eq!(
        session.writer_bulk_admitted, admitted,
        "paused stays paused"
    );

    // Nothing wakes the envelope while the reader stays paused.
    assert!(
        !envelope_wakes(&mut session).await,
        "a paused writer leaves the envelope waiting"
    );

    // The reader resumes.
    let mut sink = vec![first];
    complete_all(&session, &mut frames, &completed, &mut sink);
    assert!(
        envelope_wakes(&mut session).await,
        "a completed write wakes the waiting envelope"
    );
    for _ in 0..1_000 {
        admit_until_blocked(&mut session);
        complete_all(&session, &mut frames, &completed, &mut sink);
        if session.pending_outbound.is_none() {
            let Ok(update) = session.outbound_rx.try_recv() else {
                break;
            };
            session.handle_outbound_route_update(update).await;
        }
    }
    assert!(session.pending_outbound.is_none());
    session.sample_outbound_queue_depth();
    assert_eq!(
        session
            .metrics
            .peer_outbound_writer_bytes(&session.peer_label),
        0
    );

    let mut expected: Vec<_> = (0..ROUTES).map(Some).collect();
    expected.extend([None, Some(ROUTES), None]);
    assert_eq!(
        delivered(sink),
        expected,
        "every route once, in order, each End-of-RIB after its routes"
    );
}

/// Wake only when the next complete-frame reservation fits, so a short
/// completion cannot spin the session on a row it still cannot admit.
#[tokio::test(start_paused = true)]
async fn byte_wait_wakes_exactly_when_the_next_frame_reservation_fits() {
    let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    let (mut frames, completed) = hand_writer(&mut session);
    let reservation = u64::from(session.outbound_max_message_len());
    session
        .handle_outbound_route_update(pacing_update(&session, heavy_routes(6_000)))
        .await;
    admit_until_blocked(&mut session);
    let next_frame = frames.try_recv().unwrap().len() as u64;
    assert!(next_frame <= reservation);
    let needed = session.writer_bulk_admitted + reservation - BYTE_BUDGET;
    completed.send_replace(needed - 1);
    assert!(
        !envelope_wakes(&mut session).await,
        "one byte short of its reservation"
    );
    completed.send_replace(needed);
    assert!(
        envelope_wakes(&mut session).await,
        "the complete-frame reservation now fits"
    );
}

/// Ask the running session for its state, so that every event it was
/// handed before has been processed.
async fn settle(commands: &mpsc::Sender<PeerCommand>) -> SessionState {
    let (reply, response) = oneshot::channel();
    commands
        .send(PeerCommand::QueryState { reply })
        .await
        .unwrap();
    response.await.unwrap().fsm_state
}

fn assert_cease_out_of_resources(mut encoded: Bytes) {
    let message =
        rustbgpd_wire::decode_message(&mut encoded, rustbgpd_wire::MAX_MESSAGE_LEN).unwrap();
    assert!(matches!(
        message,
        Message::Notification(NotificationMessage {
            code: NotificationCode::Cease,
            subcode: 8,
            ..
        })
    ));
}

/// With RFC 9687 send hold disabled, a byte wait still has the documented
/// finite resource deadline. Each completed write re-arms it, even one that
/// still leaves too little room for the next frame. A reader that keeps reading
/// is never torn down; once writes stop completing, the deadline sends
/// Cease/Out-of-Resources one interval after the last of them.
#[tokio::test(start_paused = true)]
async fn byte_wait_deadline_rearms_on_each_write_and_ends_a_stopped_reader() {
    let (mut session, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    session.config.peer.hold_time = 0;
    session.config.peer.send_hold_time = 0;
    let (_frames, completed) = hand_writer(&mut session);
    let (priority, mut priority_rx) = mpsc::unbounded_channel();
    session.writer_priority_tx = Some(priority);
    session
        .handle_outbound_route_update(pacing_update(&session, heavy_routes(6_000)))
        .await;
    admit_until_blocked(&mut session);
    assert!(session.pending_outbound.as_ref().unwrap().bytes_blocked());
    assert!(session.writer_bytes_held() <= BYTE_BUDGET);
    let interval = Duration::from_secs(u64::from(rustbgpd_fsm::default_send_hold_time(0)));
    let armed = session
        .outbound_admission_timer
        .as_ref()
        .expect("a byte wait with send hold disabled has a deadline")
        .deadline();
    assert_eq!(armed - tokio::time::Instant::now(), interval);
    let actor = tokio::spawn(async move {
        let _ = session.run().await;
    });
    let just_before = interval.checked_sub(Duration::from_millis(1)).unwrap();
    for written in 1..=3 {
        tokio::time::advance(just_before).await;
        completed.send_replace(written);
        assert_eq!(settle(&commands).await, SessionState::Established);
        assert!(
            priority_rx.try_recv().is_err(),
            "torn down while writes complete"
        );
    }
    tokio::time::advance(just_before).await;
    settle(&commands).await;
    assert!(priority_rx.try_recv().is_err(), "deadline fired early");
    tokio::time::advance(Duration::from_millis(1)).await;
    assert_cease_out_of_resources(priority_rx.recv().await.expect("Cease/8"));
    commands.send(PeerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

/// With send hold enabled a byte wait runs no admission deadline, even when
/// the final byte reservation also filled the frame queue: a write is
/// in flight and the writer's send hold bounds it, while a peer that keeps
/// completing writes, however slowly, is not sent Cease/8. With send hold
/// disabled the same state runs the deadline.
#[tokio::test(start_paused = true)]
async fn bytes_and_frames_exhausted_together_defer_to_the_send_hold() {
    for send_hold in [true, false] {
        let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
        let (client, _server) = connected_stream_pair().await;
        session.test_install_stream(client);
        establish_test_session(&mut session, 65002).await;
        session.timers.hold = None;
        if !send_hold {
            session.config.peer.send_hold_time = 0;
        }
        let (_frames, _completed) = hand_writer(&mut session);
        // Over the budget already, and the only frame slot taken.
        session.writer_bulk_admitted = BYTE_BUDGET;
        let (bulk, _held) = mpsc::channel(1);
        bulk.try_send(Bytes::from_static(b"held")).unwrap();
        session.writer_bulk_tx = Some(bulk);
        session
            .handle_outbound_route_update(pacing_update(&session, heavy_routes(10)))
            .await;
        let pending = session.pending_outbound.as_ref().unwrap();
        assert!(pending.bytes_blocked());
        assert_eq!(
            session.outbound_admission_timer.is_some(),
            !send_hold,
            "send hold {send_hold}"
        );
    }
}

/// A peer that stops reading altogether is still torn down with send hold
/// enabled, though the byte budget now holds admission long before the
/// frame queue fills: the writer has a write in flight, and its send hold
/// ends it within the send hold of that write's start. Real sockets with
/// small buffers on a paused clock, which also advances while socket I/O is
/// still landing, so the write that finally blocks can start at any virtual
/// time: the test records each write's start and checks, every tick, that
/// the session is not still up past the latest start plus the send hold
/// plus one tick.
#[tokio::test(start_paused = true)]
async fn a_stopped_reader_behind_the_byte_budget_meets_the_send_hold() {
    use super::super::writer::LAST_WRITE_START;
    const SEND_HOLD: u64 = 600;
    let tick = Duration::from_secs(10);
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    session.commands = cmd_rx;
    let (server, _peer) = small_buffer_pair().await;
    session.config.peer.send_hold_time = u32::try_from(SEND_HOLD).unwrap();
    session.test_install_stream(server);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    let metrics = session.metrics.clone();
    let label = session.peer_label.clone();
    session
        .outbound_tx
        .try_send(pacing_update(&session, heavy_routes(6_000)))
        .unwrap();
    let actor = tokio::spawn(async move {
        let _ = session.run().await;
    });
    let mut torn_down = false;
    for _ in 0..1_000 {
        tokio::time::sleep(tick).await;
        if settle(&cmd_tx).await != SessionState::Established {
            torn_down = true;
            break;
        }
        let started = LAST_WRITE_START
            .with(std::cell::Cell::get)
            .expect("the writer has written");
        assert!(
            tokio::time::Instant::now() <= started + Duration::from_secs(SEND_HOLD) + tick,
            "still up {:?} after the last write began",
            tokio::time::Instant::now().saturating_duration_since(started)
        );
    }
    assert!(torn_down, "a stopped reader was never torn down");
    assert_eq!(metrics.peer_outbound_writer_bytes(&label), 0);
    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

/// A listener and client pair with 4 KiB socket buffers, so a peer that
/// stops reading stalls the writer after a few frames: the server end for
/// the session, the client end for the peer.
async fn small_buffer_pair() -> (TcpStream, TcpStream) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let connect = tokio::spawn(async move {
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.set_recv_buffer_size(4096).unwrap();
        socket.connect(addr).await.unwrap()
    });
    let (server, _) = listener.accept().await.unwrap();
    socket2::SockRef::from(&server)
        .set_send_buffer_size(4096)
        .unwrap();
    (server, connect.await.unwrap())
}

/// Through the real run loop and writer: a peer that stops reading leaves
/// the writer holding no more than its byte budget, the
/// envelope behind stays in the RIB channel, and the session stays up. Once
/// the peer reads, every route arrives exactly once, in order, each
/// envelope's End-of-RIB after its routes.
#[tokio::test]
async fn a_paused_reader_holds_the_real_writer_at_its_budget_and_resumes_in_order() {
    // Full frames, so one admission step is a few frames.
    const ROUTES: u32 = 400_000;
    let (mut session, _rib_rx) = make_test_session_with_rib(65001, 65002);
    let (cmd_tx, cmd_rx) = mpsc::channel(8);
    session.commands = cmd_rx;
    let (server, mut peer) = small_buffer_pair().await;
    session.test_install_stream(server);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    read_single_bgp_message(&mut peer).await;
    read_single_bgp_message(&mut peer).await;
    let metrics = session.metrics.clone();
    let label = session.peer_label.clone();
    let outbound = session.outbound_tx.clone();
    let mut routes = pacing_routes(ROUTES + 1, false);
    let last = routes.split_off(ROUTES as usize);
    outbound.try_send(pacing_update(&session, routes)).unwrap();
    outbound.try_send(pacing_update(&session, last)).unwrap();
    let actor = tokio::spawn(async move {
        let _ = session.run().await;
    });

    // Settled: the session answers many state queries in a row, each one a
    // full turn of its loop, without the backlog or the RIB channel moving.
    // A session still admitting would move them between turns.
    let observe = || {
        (
            metrics.peer_outbound_writer_bytes(&label),
            outbound.capacity(),
        )
    };
    let started = std::time::Instant::now();
    let mut unchanged = 0;
    while unchanged < 64 {
        assert!(
            started.elapsed() < Duration::from_secs(30),
            "the session never settled"
        );
        let before = observe();
        assert_eq!(settle(&cmd_tx).await, SessionState::Established);
        unchanged = if observe() == before {
            unchanged + 1
        } else {
            0
        };
    }
    let held = metrics.peer_outbound_writer_bytes(&label);
    assert!(
        held >= i64::try_from(BYTE_BUDGET).unwrap() - 4096,
        "settled with room for another complete frame: {held}"
    );
    assert!(
        held <= i64::try_from(BYTE_BUDGET).unwrap(),
        "no admission step crosses the byte budget: {held}"
    );
    assert_eq!(
        outbound.max_capacity() - outbound.capacity(),
        1,
        "the envelope behind waits in the RIB channel"
    );
    assert_eq!(settle(&cmd_tx).await, SessionState::Established);

    let mut seen = Vec::new();
    while seen
        .iter()
        .filter(|entry: &&Option<u32>| entry.is_none())
        .count()
        < 2
    {
        let message =
            tokio::time::timeout(Duration::from_secs(30), read_single_bgp_message(&mut peer))
                .await
                .expect("delivery resumes once the peer reads");
        let Message::Update(message) = message else {
            panic!("non-UPDATE before the End-of-RIBs");
        };
        let parsed = message.parse(true, false, &[]).unwrap();
        if parsed.announced.is_empty() {
            seen.push(None);
        }
        for route in parsed.announced {
            seen.push(Some(u32::from(route.prefix.addr) & 0x00ff_ffff));
        }
    }
    let mut expected: Vec<_> = (0..ROUTES).map(Some).collect();
    expected.extend([None, Some(ROUTES), None]);
    assert_eq!(seen, expected, "every route once, in order");
    cmd_tx.send(PeerCommand::Shutdown).await.unwrap();
    actor.await.unwrap();
}

/// The slow-peer detector sees a lagging peer by its writer's unwritten
/// bytes: at production frame capacity, with full frames, the byte budget
/// holds admission far below the frame threshold, which alone would never
/// start an episode.
#[tokio::test(start_paused = true)]
async fn a_lagging_peer_held_by_bytes_is_flagged_slow_at_production_queue_capacity() {
    let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    let (mut frames, completed) = hand_writer_with(&mut session, super::super::OUTBOUND_BUFFER);
    // Shared attributes pack each frame full, as many real tables do.
    session
        .handle_outbound_route_update(pacing_update(&session, pacing_routes(140_000, false)))
        .await;
    admit_until_blocked(&mut session);
    assert!(session.pending_outbound.as_ref().unwrap().bytes_blocked());
    let frame_threshold = (super::super::OUTBOUND_BUFFER
        * usize::from(session.config.slow_peer_threshold_pct))
    .div_ceil(100);
    assert!(
        frames.len() < frame_threshold,
        "frames alone stay under the threshold"
    );
    session.evaluate_slow_peer();
    assert!(
        session.slow_peer_backlog_since.is_some(),
        "an episode starts"
    );
    assert!(session.slow_peer_timer.is_some());
    session.slow_peer_backlog_since = std::time::Instant::now().checked_sub(Duration::from_secs(
        u64::from(session.config.slow_peer_duration),
    ));
    session.evaluate_slow_peer();
    assert!(session.slow_peer, "flagged slow");

    let mut sink = Vec::new();
    complete_all(&session, &mut frames, &completed, &mut sink);
    session.evaluate_slow_peer();
    assert!(!session.slow_peer, "cleared once the backlog drains");
}

/// Both shared paths stop at the byte budget and resume without a gap: the
/// elected encoder stops its own copy at the budget but still publishes the
/// whole stream, a follower stops its snapshot at its own budget, and each
/// resumes from its first unsent chunk. The follower drains to the end while
/// the encoder's reader stays paused.
#[tokio::test(start_paused = true)]
async fn shared_members_stop_at_their_byte_budget_and_resume_without_gaps() {
    const ROUTES: u32 = 6_000;
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let announce = Arc::new(heavy_routes(ROUTES));
    let excluded = Ipv4Addr::new(10, 99, 0, 1);

    let (mut encoder, _encoder_wire) = shared_group_member(65001).await;
    let (mut encoder_frames, encoder_done) = hand_writer(&mut encoder);
    encoder
        .handle_outbound_route_update(shared_group_envelope(
            &encoder, &shared, excluded, &announce,
        ))
        .await;
    let (chunks, terminal) = shared
        .cell
        .get()
        .expect("the encoder publishes the stream")
        .downcast_ref::<super::shared_group::ProgressiveGroupEncode>()
        .unwrap()
        .test_snapshot();
    assert_eq!(
        terminal,
        Some(super::shared_group::StreamTerminal::Complete),
        "publication does not wait for the encoder's own reader"
    );
    assert_eq!(chunks, ROUTES as usize);
    admit_until_blocked(&mut encoder);
    let mut encoder_sink = Vec::new();
    while let Ok(frame) = encoder_frames.try_recv() {
        encoder_sink.push(frame);
    }
    assert!(encoder.pending_outbound.as_ref().unwrap().bytes_blocked());
    assert!(
        encoder.writer_bytes_held() <= BYTE_BUDGET,
        "the encoder's own copy stops at the budget"
    );

    let (mut follower, _follower_wire) = shared_group_member(65001).await;
    let (mut follower_frames, follower_done) = hand_writer(&mut follower);
    follower
        .handle_outbound_route_update(shared_group_envelope(
            &follower, &shared, excluded, &announce,
        ))
        .await;
    admit_until_blocked(&mut follower);
    assert!(follower.pending_outbound.as_ref().unwrap().bytes_blocked());
    assert!(
        follower.writer_bytes_held() <= BYTE_BUDGET,
        "the follower's snapshot stops at its budget"
    );
    let mut follower_sink = Vec::new();
    for _ in 0..1_000 {
        complete_all(
            &follower,
            &mut follower_frames,
            &follower_done,
            &mut follower_sink,
        );
        if follower.pending_outbound.is_none() {
            break;
        }
        admit_until_blocked(&mut follower);
    }
    assert!(follower.pending_outbound.is_none(), "the follower finished");
    assert!(encoder.pending_outbound.as_ref().unwrap().bytes_blocked());

    for _ in 0..1_000 {
        complete_all(
            &encoder,
            &mut encoder_frames,
            &encoder_done,
            &mut encoder_sink,
        );
        if encoder.pending_outbound.is_none() {
            break;
        }
        admit_until_blocked(&mut encoder);
    }
    assert!(encoder.pending_outbound.is_none(), "the encoder finished");
    let every: Vec<_> = (0..ROUTES).map(Some).collect();
    for (member, sink) in [("encoder", encoder_sink), ("follower", follower_sink)] {
        let mut seen = delivered(sink);
        seen.sort_unstable();
        assert_eq!(seen, every, "{member}: every route once");
    }
}

/// Each slow-peer threshold is the configured share of its own limit: the
/// frame queue's capacity and the writer's byte admission ceiling. One
/// frame, or one byte, under the share starts no episode; reaching it does.
#[tokio::test(start_paused = true)]
async fn slow_peer_thresholds_are_the_configured_share_of_frames_and_bytes() {
    let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    let (_frames, _completed) = hand_writer_with(&mut session, super::super::OUTBOUND_BUFFER);
    let pct = usize::from(session.config.slow_peer_threshold_pct);
    let frames = (super::super::OUTBOUND_BUFFER * pct).div_ceil(100);
    let ceiling = BYTE_BUDGET + 1 - u64::from(session.outbound_max_message_len());
    let bytes = (ceiling * pct as u64).div_ceil(100);
    let bulk = session.writer_bulk_tx.clone().unwrap();
    for _ in 1..frames {
        bulk.try_send(Bytes::from_static(b"frame")).unwrap();
    }
    session.evaluate_slow_peer();
    assert!(session.slow_peer_backlog_since.is_none(), "one frame under");
    bulk.try_send(Bytes::from_static(b"frame")).unwrap();
    session.evaluate_slow_peer();
    assert!(
        session.slow_peer_backlog_since.is_some(),
        "at the frame share"
    );

    let (fresh, _fresh_frames) = mpsc::channel(super::super::OUTBOUND_BUFFER);
    session.writer_bulk_tx = Some(fresh);
    session.evaluate_slow_peer();
    assert!(session.slow_peer_backlog_since.is_none(), "drained");
    session.writer_bulk_admitted = bytes - 1;
    session.evaluate_slow_peer();
    assert!(session.slow_peer_backlog_since.is_none(), "one byte under");
    session.writer_bulk_admitted = bytes;
    session.evaluate_slow_peer();
    assert!(
        session.slow_peer_backlog_since.is_some(),
        "at the byte share"
    );
}

/// Bytes stop admission once the next maximum-size frame cannot fit, so a
/// byte-blocked writer must reach every configured share up to 100% and
/// start an episode, then signal isolation once flagged.
async fn byte_blocked_writer_reaches_slow_threshold(extended: bool, pct: u8) {
    let (mut session, _commands, mut rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    Arc::make_mut(session.negotiated.as_mut().unwrap()).peer_extended_message = extended;
    session.timers.hold = None;
    session.config.slow_peer_threshold_pct = pct;
    session.config.slow_peer_isolation = true;
    let (_frames, _completed) = hand_writer_with(&mut session, super::super::OUTBOUND_BUFFER);
    // About 5,000-byte UPDATEs with Extended Messages, near-full 4,096-byte
    // ones without.
    let communities = if extended { 1_240 } else { 1_000 };
    let routes = pacing_routes(200, true)
        .into_iter()
        .map(|mut route| {
            AttrSet::edit(&mut route.attributes, |attrs| {
                attrs.push(PathAttribute::Communities((0..communities).collect()));
            });
            route
        })
        .collect();
    session
        .handle_outbound_route_update(pacing_update(&session, routes))
        .await;
    admit_until_blocked(&mut session);
    assert!(session.pending_outbound.as_ref().unwrap().bytes_blocked());
    session.evaluate_slow_peer();
    assert!(
        session.slow_peer_backlog_since.is_some(),
        "extended={extended}, pct={pct}: held {} B starts an episode",
        session.writer_bytes_held()
    );
    session.slow_peer_backlog_since = std::time::Instant::now().checked_sub(Duration::from_secs(
        u64::from(session.config.slow_peer_duration),
    ));
    session.evaluate_slow_peer();
    assert!(session.slow_peer, "flagged slow");
    assert!(
        std::iter::from_fn(|| rib_rx.try_recv().ok())
            .any(|update| matches!(update, RibUpdate::PeerSlowState { slow: true, .. })),
        "isolation signalled"
    );
}

#[tokio::test(start_paused = true)]
async fn byte_blocked_extended_writer_reaches_a_95_percent_slow_threshold() {
    byte_blocked_writer_reaches_slow_threshold(true, 95).await;
}

#[tokio::test(start_paused = true)]
async fn byte_blocked_extended_writer_reaches_a_100_percent_slow_threshold() {
    byte_blocked_writer_reaches_slow_threshold(true, 100).await;
}

#[tokio::test(start_paused = true)]
async fn byte_blocked_standard_writer_reaches_a_100_percent_slow_threshold() {
    byte_blocked_writer_reaches_slow_threshold(false, 100).await;
}

/// A write that completes in the same turn as the admission deadline is
/// progress even when the expiry is handled first: the deadline is re-armed
/// for a full interval instead of sending Cease/8. With no further progress
/// the next expiry ends the session.
#[tokio::test(start_paused = true)]
async fn a_write_completing_with_the_deadline_rearms_it() {
    let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    session.config.peer.hold_time = 0;
    session.config.peer.send_hold_time = 0;
    let (_frames, completed) = hand_writer(&mut session);
    let (priority, mut priority_rx) = mpsc::unbounded_channel();
    session.writer_priority_tx = Some(priority);
    session
        .handle_outbound_route_update(pacing_update(&session, heavy_routes(6_000)))
        .await;
    admit_until_blocked(&mut session);
    let interval = session.admission_deadline();
    tokio::time::advance(interval).await;
    completed.send_replace(1);
    session.expire_outbound_admission();
    assert!(
        priority_rx.try_recv().is_err(),
        "no Cease/8 beside fresh progress"
    );
    let rearmed = session
        .outbound_admission_timer
        .as_ref()
        .expect("the deadline runs again")
        .deadline();
    assert_eq!(rearmed - tokio::time::Instant::now(), interval);
    session.expire_outbound_admission();
    assert_cease_out_of_resources(priority_rx.try_recv().expect("Cease/8"));
}

/// A route-server-client session with IPv4 and IPv6 unicast and RFC 8950
/// Extended Next Hop, so one envelope yields IPv4 body NLRI, IPv4
/// `MP_REACH_NLRI` and IPv6 `MP_REACH_NLRI` groups.
async fn unicast_forms_session() -> (PeerSession, TcpStream) {
    let (mut session, wire) = shared_group_member(65001).await;
    let negotiated = Arc::make_mut(session.negotiated.as_mut().unwrap());
    negotiated
        .negotiated_families
        .push((Afi::Ipv6, Safi::Unicast));
    negotiated
        .extended_nexthop_families
        .insert((Afi::Ipv4, Safi::Unicast), Afi::Ipv6);
    (session, wire)
}

fn unicast_form_route(prefix: &str, attributes: &Arc<AttrSet>, next_hop: &str) -> Route {
    let (addr, len) = prefix.split_once('/').unwrap();
    let len = len.parse().unwrap();
    Route {
        prefix: match addr.parse().unwrap() {
            IpAddr::V4(addr) => Prefix::V4(Ipv4Prefix::new(addr, len)),
            IpAddr::V6(addr) => Prefix::V6(Ipv6Prefix::new(addr, len)),
        },
        next_hop: next_hop.parse().unwrap(),
        attributes: Arc::clone(attributes),
        ..make_route(100)
    }
}

/// The UPDATE the wire codec builds for `prefixes` with exactly `attrs`:
/// IPv4 body NLRI, or `MP_REACH_NLRI` (encoded first) when `mp` names the
/// family and next hop.
fn unicast_form_frame(
    mp: Option<(Afi, IpAddr)>,
    prefixes: &[Prefix],
    mut attrs: Vec<PathAttribute>,
) -> Bytes {
    let message = if let Some((afi, next_hop)) = mp {
        attrs.insert(
            0,
            PathAttribute::MpReachNlri(Box::new(rustbgpd_wire::MpReachNlri {
                afi,
                safi: Safi::Unicast,
                next_hop,
                link_local_next_hop: None,
                announced: prefixes
                    .iter()
                    .map(|&prefix| NlriEntry { path_id: 0, prefix })
                    .collect(),
                flowspec_announced: vec![],
                evpn_announced: vec![],
                bgpls_announced: vec![],
                labeled_announced: vec![],
                vpn_announced: vec![],
                rtc_announced: vec![],
                vpn_flowspec_announced: vec![],
            })),
        );
        let mode = if afi == Afi::Ipv4 {
            Ipv4UnicastMode::MpReach
        } else {
            Ipv4UnicastMode::Body
        };
        UpdateMessage::build(&[], &[], &attrs, true, false, mode)
    } else {
        let entries: Vec<_> = prefixes
            .iter()
            .map(|prefix| match prefix {
                Prefix::V4(prefix) => Ipv4NlriEntry {
                    path_id: 0,
                    prefix: *prefix,
                },
                Prefix::V6(_) => panic!("IPv6 is never body NLRI"),
            })
            .collect();
        UpdateMessage::build(&entries, &[], &attrs, true, false, Ipv4UnicastMode::Body)
    };
    rustbgpd_wire::encode_message(&Message::Update(message))
        .unwrap()
        .freeze()
}

/// A table row: the route, its next-hop action, then the form (`None` is
/// body NLRI) and the attributes it must send.
type UnicastFormRow = (
    Route,
    Option<rustbgpd_policy::NextHopAction>,
    Option<(Afi, IpAddr)>,
    Vec<PathAttribute>,
);

/// Sent attributes: ORIGIN, `AS_PATH`, `NEXT_HOP` if any, MED. `LOCAL_PREF`
/// never reaches these eBGP peers.
fn unicast_form_attrs(
    as_path: &[u32],
    next_hop: Option<Ipv4Addr>,
    med: Option<u32>,
) -> Vec<PathAttribute> {
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(as_path.to_vec())],
        }),
    ];
    attrs.extend(next_hop.map(PathAttribute::NextHop));
    attrs.extend(med.map(PathAttribute::Med));
    attrs
}

/// Source attributes learned from AS 65002, with `LOCAL_PREF` before MED.
fn unicast_form_source(next_hop: Option<Ipv4Addr>, med: u32) -> Arc<AttrSet> {
    let mut attrs = unicast_form_attrs(&[65002], next_hop, Some(med));
    attrs.insert(attrs.len() - 1, PathAttribute::LocalPref(100));
    AttrSet::new(attrs)
}

/// One frame per group of table rows, in the first row's form and attributes.
fn unicast_form_frames(table: &[UnicastFormRow], groups: &[&[usize]]) -> Vec<Bytes> {
    groups
        .iter()
        .map(|rows| {
            let prefixes: Vec<_> = rows.iter().map(|&row| table[row].0.prefix).collect();
            let (_, _, mp, attrs) = &table[rows[0]];
            unicast_form_frame(*mp, &prefixes, attrs.clone())
        })
        .collect()
}

/// Send the table as one envelope and return the frames.
async fn send_unicast_forms(session: &mut PeerSession, table: &[UnicastFormRow]) -> Vec<Bytes> {
    let routes: Vec<_> = table.iter().map(|row| row.0.clone()).collect();
    let actions: Vec<_> = table.iter().map(|row| row.1.clone()).collect();
    let update = OutboundRouteUpdate {
        announce: routes.into(),
        next_hop_override: actions.into(),
        ..OutboundRouteUpdate::default()
    };
    drain_frames(session, update, false).await.0
}

/// The batched exact-export probe agrees with the scalar probe, and each
/// probed length is the length that route is sent at on its own.
fn assert_unicast_form_probes(profile: &export::SessionExportProfile, table: &[UnicastFormRow]) {
    use rustbgpd_rib::{ExactExportCandidate, ExactExportSnapshot};
    let candidates: Vec<_> = table
        .iter()
        .map(|(route, action, ..)| ExactExportCandidate::Unicast {
            route,
            next_hop_override: action.as_ref(),
        })
        .collect();
    let batched = profile.probe_announcements(&candidates);
    for (row, (candidate, result)) in candidates.iter().zip(&batched).enumerate() {
        let alone = <export::SessionExportProfile as ExactExportSnapshot>::probe_announcement(
            profile, *candidate,
        );
        assert_eq!(*result, alone, "route {row}: batched probe");
        assert_eq!(
            result.as_ref().unwrap().encoded_len,
            unicast_form_frames(table, &[&[row]])[0].len(),
            "route {row}: probed length is the sent length"
        );
    }
}

/// The shared update-group encoder's frames for one slice of `rows`.
fn shared_unicast_form_frames<'r>(
    profile: &export::SessionExportProfile,
    cache: &mut export::PreparedAttrCache<'r>,
    routes: &'r [Route],
    table: &[UnicastFormRow],
    rows: &[usize],
) -> Vec<Bytes> {
    let actions: Vec<_> = table.iter().map(|row| row.1.clone()).collect();
    shared_group::encode_shared_unicast_slice(profile, cache, routes, &actions, &[], rows)
        .expect("shareable")
        .into_iter()
        .map(|chunk| chunk.bytes)
        .collect()
}

/// Every unicast wire form keeps its exact bytes, grouping and order when
/// routes share one source attribute allocation across forms, repeat it,
/// or carry an equal value in another allocation. The exact-export probe
/// and the shared update-group encoder prepare through the same seam.
#[tokio::test(start_paused = true)]
async fn unicast_forms_keep_exact_bytes_grouping_and_probe_lengths() {
    let stored = Ipv4Addr::new(10, 0, 0, 2);
    // A route-server client gets the attributes unchanged, less LOCAL_PREF.
    let sent = |med, next_hop| unicast_form_attrs(&[65002], next_hop, Some(med));
    let (body, bare) = (|med| sent(med, Some(stored)), |med| sent(med, None));
    // `s` is shared across forms, `e` equals it in another allocation.
    let source = |med| unicast_form_source(Some(stored), med);
    let (shared, equal, other) = (source(7), source(7), source(8));
    let (s, e, o) = (&shared, &equal, &other);
    let (v4, a6, b6) = ("10.0.0.2", "2001:db8::1", "2001:db8::2");
    let policy_v4 = Ipv4Addr::new(10, 0, 0, 9);
    let policy_v6: IpAddr = "2001:db8::3".parse().unwrap();
    let mp4 = |next_hop: &str| Some((Afi::Ipv4, next_hop.parse().unwrap()));
    let mp6 = |next_hop: &str| Some((Afi::Ipv6, next_hop.parse().unwrap()));
    let to = |next_hop| Some(rustbgpd_policy::NextHopAction::Specific(next_hop));
    let mut table: Vec<UnicastFormRow> = Vec::new();
    let mut row = |prefix, attributes, next_hop, action, mp, attrs| {
        let route = unicast_form_route(prefix, attributes, next_hop);
        table.push((route, action, mp, attrs));
    };
    row("20.0.0.0/32", s, v4, None, None, body(7));
    row("20.0.0.1/32", s, a6, None, mp4(a6), bare(7));
    row("20.0.0.2/32", s, v4, None, None, body(7));
    row("20.0.0.3/32", e, v4, None, None, body(7));
    row("20.0.0.4/32", o, v4, None, None, body(8));
    row("20.0.0.5/32", e, a6, None, mp4(a6), bare(7));
    row("20.0.0.6/32", s, b6, None, mp4(b6), bare(7));
    row("20.0.0.7/32", s, a6, None, mp4(a6), bare(7));
    row("2001:db8:0:8::/64", s, a6, None, mp6(a6), bare(7));
    row("2001:db8:0:9::/64", s, a6, None, mp6(a6), bare(7));
    row("2001:db8:0:a::/64", e, a6, None, mp6(a6), bare(7));
    row("2001:db8:0:b::/64", o, a6, None, mp6(a6), bare(8));
    let form = Some((Afi::Ipv6, policy_v6));
    row("2001:db8:0:c::/64", s, a6, to(policy_v6), form, bare(7));
    let (action, attrs) = (to(policy_v4.into()), sent(7, Some(policy_v4)));
    row("20.0.0.13/32", s, v4, action, None, attrs);
    let frames = |groups: &[&[usize]]| unicast_form_frames(&table, groups);

    let (mut session, _wire) = unicast_forms_session().await;
    let profile = session.publish_export_profile();
    // IPv4 body groups, then IPv4 MP_REACH groups, then IPv6 groups, each
    // in first-arrival order with pointer and value joins.
    assert_eq!(
        send_unicast_forms(&mut session, &table).await,
        frames(&[
            &[0, 2, 3],
            &[4],
            &[13],
            &[1, 5, 7],
            &[6],
            &[8, 9, 10],
            &[11],
            &[12]
        ])
    );
    assert_unicast_form_probes(&profile, &table);

    // The shared encoder groups by source and prepared allocation only.
    let routes: Vec<_> = table.iter().map(|row| row.0.clone()).collect();
    let rows: Vec<_> = (0..table.len()).collect();
    let mut cache = export::PreparedAttrCache::default();
    assert_eq!(
        shared_unicast_form_frames(&profile, &mut cache, &routes, &table, &rows),
        frames(&[
            &[0, 2],
            &[1, 7],
            &[3],
            &[4],
            &[5],
            &[6],
            &[8, 9],
            &[10],
            &[11],
            &[12],
            &[13]
        ])
    );
}

/// The same exact-bytes check for next hops the session supplies itself: an
/// eBGP peer that is not a route-server client (`NEXT_HOP` is rewritten to
/// the local IPv4 address, then stripped for `MP_REACH_NLRI`), next-hop
/// self, and source attributes with no `NEXT_HOP` to strip. A second shared
/// encoder slice reuses an entry the first slice already stripped.
#[tokio::test(start_paused = true)]
async fn rewritten_self_and_absent_next_hops_keep_exact_bytes() {
    let stored = Ipv4Addr::new(10, 0, 0, 2);
    // `w` stores a NEXT_HOP, `e` equals it in another allocation, `b` has none.
    let (with, equal, bare) = (
        unicast_form_source(Some(stored), 7),
        unicast_form_source(Some(stored), 7),
        unicast_form_source(None, 7),
    );
    let (w, e, b) = (&with, &equal, &bare);
    let (v4, a6) = ("10.0.0.2", "2001:db8::1");
    let own = || Some(rustbgpd_policy::NextHopAction::Self_);

    // eBGP, not a route-server client: AS_PATH gains the local AS and every
    // MP_REACH next hop is the session's own IPv6 address.
    let (mut session, _wire) = unicast_forms_session().await;
    session.config.route_server_client = false;
    let local6: Ipv6Addr = "2001:db8::ffff".parse().unwrap();
    session.config.local_ipv6_nexthop = Some(local6);
    let profile = session.publish_export_profile();
    let sent = |next_hop| unicast_form_attrs(&[65001, 65002], next_hop, None);
    let (mp4, mp6) = (
        Some((Afi::Ipv4, IpAddr::V6(local6))),
        Some((Afi::Ipv6, IpAddr::V6(local6))),
    );
    let mut table: Vec<UnicastFormRow> = Vec::new();
    let mut row = |prefix, attributes, next_hop, action, mp, attrs| {
        let route = unicast_form_route(prefix, attributes, next_hop);
        table.push((route, action, mp, attrs));
    };
    // NEXT_HOP rewritten to the local IPv4 address, then stripped.
    row("20.1.0.0/32", w, v4, None, mp4, sent(None));
    row("20.1.0.1/32", w, v4, None, mp4, sent(None));
    row("20.1.0.2/32", e, v4, None, mp4, sent(None));
    let local4 = Some(profile.local_ipv4());
    row("20.1.0.3/32", w, v4, own(), None, sent(local4));
    row("2001:db8:1:4::/64", w, a6, None, mp6, sent(None));
    // Nothing to strip; equal to the stripped sets by value.
    row("2001:db8:1:5::/64", b, a6, None, mp6, sent(None));
    // NEXT_HOP added for the IPv4 route, then stripped.
    row("20.1.0.6/32", b, v4, None, mp4, sent(None));
    assert_eq!(
        send_unicast_forms(&mut session, &table).await,
        unicast_form_frames(&table, &[&[3], &[0, 1, 2, 6], &[4, 5]])
    );
    assert_unicast_form_probes(&profile, &table);

    // Route-server client: next-hop self, and sources without a NEXT_HOP.
    let (mut session, _wire) = unicast_forms_session().await;
    let profile = session.publish_export_profile();
    let sent = |next_hop| unicast_form_attrs(&[65002], next_hop, Some(7));
    let (mp4, mp6) = (
        Some((Afi::Ipv4, a6.parse().unwrap())),
        Some((Afi::Ipv6, a6.parse().unwrap())),
    );
    let mut table: Vec<UnicastFormRow> = Vec::new();
    let mut row = |prefix, attributes, next_hop, action, mp, attrs| {
        let route = unicast_form_route(prefix, attributes, next_hop);
        table.push((route, action, mp, attrs));
    };
    let local4 = Some(profile.local_ipv4());
    row("20.2.0.0/32", w, v4, own(), None, sent(local4));
    row("20.2.0.1/32", b, a6, None, mp4, sent(None));
    row("20.2.0.2/32", w, a6, None, mp4, sent(None));
    row("2001:db8:2:3::/64", b, a6, None, mp6, sent(None));
    row("2001:db8:2:4::/64", w, a6, own(), mp6, sent(None));
    row("2001:db8:2:5::/64", w, a6, None, mp6, sent(None));
    row("2001:db8:2:6::/64", w, a6, None, mp6, sent(None));
    let frames = |groups: &[&[usize]]| unicast_form_frames(&table, groups);
    assert_eq!(
        send_unicast_forms(&mut session, &table).await,
        frames(&[&[0], &[1, 2], &[3, 4, 5, 6]])
    );
    assert_unicast_form_probes(&profile, &table);

    // Row 6 hits the entry row 5 stripped in the first slice.
    let routes: Vec<_> = table.iter().map(|row| row.0.clone()).collect();
    let mut cache = export::PreparedAttrCache::default();
    assert_eq!(
        shared_unicast_form_frames(&profile, &mut cache, &routes, &table, &[0, 1, 2, 3, 5]),
        frames(&[&[0], &[1], &[2], &[3], &[5]])
    );
    assert_eq!(
        shared_unicast_form_frames(&profile, &mut cache, &routes, &table, &[4, 6]),
        frames(&[&[4], &[6]])
    );
}

/// A slice parked partway through a group rebuilds only that group's
/// attributes on resume, in the form the group sends: the resumed bytes are
/// the unpressured ones for body NLRI and both `MP_REACH_NLRI` families.
#[tokio::test(start_paused = true)]
async fn parked_unicast_groups_resume_in_their_own_attribute_form() {
    let stored = Ipv4Addr::new(10, 0, 0, 2);
    let mp_next_hop: IpAddr = "2001:db8::1".parse().unwrap();
    // One large shared attribute set, so every group spans several frames.
    let mut attrs = make_route(100).attributes.to_vec();
    attrs.push(PathAttribute::Unknown(RawAttribute {
        flags: 0xc0,
        type_code: 200,
        data: Bytes::from(vec![0; 3_000]),
    }));
    let attrs = AttrSet::new(attrs);
    // 400 body NLRI rows, 400 IPv4 MP_REACH rows, 300 IPv6 rows.
    let routes: Vec<Route> = (0..1_100_u32)
        .map(|row| {
            let v4 = format!("20.0.{}.{}/32", row / 256, row % 256);
            match row {
                0..400 => unicast_form_route(&v4, &attrs, "10.0.0.2"),
                400..800 => unicast_form_route(&v4, &attrs, "2001:db8::1"),
                _ => unicast_form_route(&format!("2001:db8:0:{row:x}::/64"), &attrs, "2001:db8::1"),
            }
        })
        .collect();
    let prefixes: Vec<_> = routes.iter().map(|route| route.prefix).collect();
    let update = || OutboundRouteUpdate {
        announce: routes.clone().into(),
        ..OutboundRouteUpdate::default()
    };

    let (mut session, _wire) = unicast_forms_session().await;
    let reference = drain_frames(&mut session, update(), false).await.0;
    let mut seen = Vec::new();
    let mut forms = Vec::new();
    for frame in &reference {
        assert!(frame.len() <= usize::from(rustbgpd_wire::MAX_MESSAGE_LEN));
        let Message::Update(message) =
            rustbgpd_wire::decode_message(&mut frame.clone(), rustbgpd_wire::MAX_MESSAGE_LEN)
                .unwrap()
        else {
            panic!("UPDATE")
        };
        let parsed = message.parse(true, false, &[]).unwrap();
        let body_next_hop = parsed.attributes.iter().find_map(|attr| match attr {
            PathAttribute::NextHop(next_hop) => Some(*next_hop),
            _ => None,
        });
        let mp = parsed.attributes.iter().find_map(|attr| match attr {
            PathAttribute::MpReachNlri(mp) => Some(mp),
            _ => None,
        });
        if let Some(mp) = mp {
            assert_eq!(body_next_hop, None, "no NEXT_HOP beside MP_REACH_NLRI");
            assert_eq!(mp.next_hop, mp_next_hop);
            forms.push(if mp.afi == Afi::Ipv4 { 1 } else { 2 });
            seen.extend(mp.announced.iter().map(|entry| entry.prefix));
        } else {
            assert_eq!(body_next_hop, Some(stored));
            forms.push(0);
            seen.extend(
                parsed
                    .announced
                    .iter()
                    .map(|entry| Prefix::V4(entry.prefix)),
            );
        }
    }
    assert_eq!(seen, prefixes, "every route once, in source order");
    let per_form = |frames: &mut dyn Iterator<Item = usize>| {
        frames.fold([0; 3], |mut counts, form| {
            counts[form] += 1;
            counts
        })
    };
    let frames_per_form = per_form(&mut forms.iter().copied());
    assert!(
        frames_per_form.iter().all(|&frames| frames > 1),
        "each form's one group spans several frames: {frames_per_form:?}"
    );
    // FNV-1a over every frame. Re-pinned when chunks began to fill the
    // message: the same routes and attributes, with each group's frame
    // boundaries moved so that every frame but its last is full.
    let digest = reference
        .iter()
        .flatten()
        .fold(0xcbf2_9ce4_8422_2325_u64, |digest, byte| {
            (digest ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
        });
    assert_eq!(
        (frames_per_form, digest),
        ([2, 2, 3], 0x236f_36eb_ab10_302d),
        "pinned unpressured frames"
    );

    let (mut session, _wire) = unicast_forms_session().await;
    let (frames, resumed) = drain_frames(&mut session, update(), true).await;
    assert_eq!(frames, reference);
    // Every form had frames sent by a resume, which rebuilds its attributes.
    let resumed_forms = forms.iter().zip(&resumed).filter(|(_, sent)| **sent);
    let resumed_per_form = per_form(&mut resumed_forms.map(|(form, _)| *form));
    assert!(
        resumed_per_form.iter().all(|&frames| frames > 0),
        "{resumed_per_form:?}"
    );
}

/// Stamp an ordinary envelope as one member-sequence delivery.
fn clean_pacing_update(
    session: &PeerSession,
    routes: Vec<Route>,
    window: &Arc<tokio::sync::Semaphore>,
    last: bool,
) -> OutboundRouteUpdate {
    let mut update = pacing_update(session, routes);
    update.clean_delivery = Some(rustbgpd_rib::CleanDelivery {
        window: Arc::clone(window),
        last,
    });
    update
}

/// Drive the cursor without blocking on a tail write. Returns true when the
/// pending envelope reached its tail watermark wait.
fn drive_clean_pending(session: &mut PeerSession) -> bool {
    for _ in 0..10_000 {
        let Some(pending) = session.pending_outbound.as_ref() else {
            return false;
        };
        if pending.clean_tail_waiting() {
            return true;
        }
        session.advance_pending_outbound();
    }
    panic!("clean cursor did not settle");
}

/// Release a tail whose completion watermark has been advanced, then finish
/// its bounded retirement.
fn drain_completed_tail(session: &mut PeerSession) {
    for _ in 0..10_000 {
        if session.pending_outbound.is_none() {
            return;
        }
        session.advance_pending_outbound();
        if session
            .pending_outbound
            .as_ref()
            .is_some_and(super::super::outbound::PendingOutbound::clean_tail_waiting)
        {
            panic!("tail watermark was not advanced before draining");
        }
    }
    panic!("tail retirement did not settle");
}

/// A progressing writer retains the generation grant, even across several
/// select turns and a total wait longer than one service interval.
#[tokio::test(start_paused = true)]
async fn clean_sequence_holds_one_grant_while_tail_writes_progress() {
    use tokio::sync::Semaphore;

    let window = Arc::new(Semaphore::new(1));
    let (mut session, _wire) = shared_group_member(65001).await;
    let (mut frames, completed) = hand_writer(&mut session);

    session
        .handle_outbound_route_update(clean_pacing_update(
            &session,
            pacing_routes(4, true),
            &window,
            false,
        ))
        .await;
    assert_eq!(
        window.available_permits(),
        0,
        "the sequence takes the grant"
    );
    assert!(!drive_clean_pending(&mut session));
    assert_eq!(
        window.available_permits(),
        0,
        "the grant is retained between sequence envelopes"
    );

    session
        .handle_outbound_route_update(clean_pacing_update(
            &session,
            pacing_routes(4, true),
            &window,
            false,
        ))
        .await;
    assert_eq!(window.available_permits(), 0);
    assert!(!drive_clean_pending(&mut session));
    assert_eq!(window.available_permits(), 0);

    session
        .handle_outbound_route_update(clean_pacing_update(
            &session,
            pacing_routes(4, true),
            &window,
            true,
        ))
        .await;
    assert!(
        drive_clean_pending(&mut session),
        "the last envelope records its write watermark"
    );
    assert_eq!(
        window.available_permits(),
        0,
        "the grant follows the sequence past admission"
    );

    let admitted = session.writer_bulk_admitted;
    let mut written = 0_u64;
    let step = rustbgpd_rib::FLUSH_POLL_BUDGET * 2 / 3;
    for _ in 0..3 {
        let pending = session.pending_outbound.as_mut().unwrap();
        // A session command can cancel and recreate this select arm.
        assert!(
            tokio::time::timeout(step, pending.ready(session.writer_bulk_tx.as_ref()))
                .await
                .is_err()
        );
        assert_eq!(window.available_permits(), 0, "writes still progress");
        written += frames.try_recv().unwrap().len() as u64;
        completed.send_replace(written);
    }
    while let Ok(frame) = frames.try_recv() {
        written += frame.len() as u64;
    }
    assert_eq!(written, admitted, "every admitted byte was drained");
    completed.send_replace(written);
    session
        .pending_outbound
        .as_mut()
        .unwrap()
        .ready(session.writer_bulk_tx.as_ref())
        .await;
    drain_completed_tail(&mut session);
    assert!(
        session.pending_outbound.is_none(),
        "retirement finishes after the write"
    );
    assert_eq!(
        window.available_permits(),
        1,
        "the tail write returns the grant exactly once"
    );
}

#[tokio::test(start_paused = true)]
async fn stalled_clean_tail_with_spare_room_hands_off_to_waiter() {
    let window = Arc::new(tokio::sync::Semaphore::new(1));
    let (mut a, _wire_a) = shared_group_member(65001).await;
    let (mut b, _wire_b) = shared_group_member(65001).await;
    let (_frames_a, completed_a) = hand_writer(&mut a);
    let (mut frames_b, _completed_b) = hand_writer(&mut b);
    a.handle_outbound_route_update(clean_pacing_update(
        &a,
        pacing_routes(1, true),
        &window,
        true,
    ))
    .await;
    assert!(drive_clean_pending(&mut a));
    assert!(a.writer_bulk_tx.as_ref().unwrap().capacity() > 0);
    b.handle_outbound_route_update(clean_pacing_update(
        &b,
        pacing_routes(1, true),
        &window,
        false,
    ))
    .await;
    assert!(frames_b.try_recv().is_err(), "B starts queued behind A");

    let interval = rustbgpd_rib::FLUSH_POLL_BUDGET;
    let drive_a = async {
        loop {
            let tail = a
                .pending_outbound
                .as_mut()
                .expect("A still owes the tail write");
            // Cancel readiness more often than the service interval, as a
            // stream of session commands would. It must not buy more time.
            if tokio::time::timeout(interval / 3, tail.ready(a.writer_bulk_tx.as_ref()))
                .await
                .is_ok()
            {
                a.advance_pending_outbound();
            }
        }
    };
    let drive_b = async {
        b.pending_outbound
            .as_mut()
            .unwrap()
            .ready(b.writer_bulk_tx.as_ref())
            .await;
        b.advance_pending_outbound();
        frames_b.try_recv().expect("B admitted its first frame");
    };
    tokio::time::timeout(interval + Duration::from_millis(2), async {
        tokio::select! { () = drive_a => unreachable!(), () = drive_b => {} }
    })
    .await
    .expect("one stalled tail must not pin the only grant");
    assert!(a.pending_outbound.as_ref().unwrap().clean_tail_waiting());
    completed_a.send_replace(a.writer_bulk_admitted);
    drain_completed_tail(&mut a);
    assert_eq!(window.available_permits(), 0, "B still owns its grant");
}

#[tokio::test(start_paused = true)]
async fn stalled_clean_tail_without_send_hold_expires_admission() {
    let (mut session, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _wire) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    session.config.peer.send_hold_time = 0;
    let (_frames, _completed) = hand_writer(&mut session);
    let (priority, mut notifications) = mpsc::unbounded_channel();
    session.writer_priority_tx = Some(priority);
    let window = Arc::new(tokio::sync::Semaphore::new(1));
    session
        .handle_outbound_route_update(clean_pacing_update(
            &session,
            pacing_routes(1, true),
            &window,
            true,
        ))
        .await;
    assert!(drive_clean_pending(&mut session));
    assert!(session.writer_bulk_tx.as_ref().unwrap().capacity() > 0);
    let bound = session.admission_deadline();
    let started = tokio::time::Instant::now();
    let actor = tokio::spawn(async move { session.run().await });
    let notification = tokio::time::timeout(bound + Duration::from_millis(2), notifications.recv())
        .await
        .expect("stuck tail must reach the existing admission deadline")
        .unwrap();
    assert!(
        started.elapsed() >= bound,
        "yielding the grant is not a session failure"
    );
    assert_cease_out_of_resources(notification);
    commands.send(PeerCommand::Shutdown).await.unwrap();
    actor.await.unwrap().unwrap();
}

/// The handoff from writer readiness to grant acquisition drops the
/// writer-admission deadline at that point, not one interval later: while
/// only another member's grant is missing, no deadline is armed at all.
#[tokio::test(start_paused = true)]
async fn grant_handoff_disarms_the_writer_admission_deadline() {
    let window = Arc::new(tokio::sync::Semaphore::new(1));
    let (mut session, _wire) = shared_group_member(65001).await;
    let (mut frames, completed) = hand_writer_with(&mut session, 1);
    session
        .handle_outbound_route_update(clean_pacing_update(
            &session,
            pacing_routes(3, true),
            &window,
            false,
        ))
        .await;
    let frame = frames.try_recv().expect("first frame admitted");
    assert!(session.outbound_admission_timer.is_some());

    // Another member takes the freed grant, then the writer drains.
    let held = Arc::clone(&window).try_acquire_owned().unwrap();
    completed.send_replace(frame.len() as u64);
    assert!(
        session
            .pending_outbound
            .as_mut()
            .unwrap()
            .ready_step(session.writer_bulk_tx.as_ref(), true)
            .await,
        "readiness moves from the writer to the grant"
    );
    session.leave_writer_admission();
    assert!(
        session.outbound_admission_timer.is_none(),
        "a grant-only wait keeps no writer deadline"
    );
    assert!(session.admission_progress.is_none());
    // With no deadline left, the same wait parks on the retained grant
    // acquisition instead of returning another handoff.
    assert!(
        tokio::time::timeout(
            Duration::from_millis(1),
            session.pending_outbound.as_mut().unwrap().ready_step(
                session.writer_bulk_tx.as_ref(),
                session.outbound_admission_timer.is_some(),
            ),
        )
        .await
        .is_err(),
        "the grant wait parks without a writer deadline"
    );
    drop(held);
}

/// The expiry/wake race stays safe: a deadline that expires in the same turn
/// as the writer's final completion re-arms instead of failing the peer, and
/// the grant handoff that follows then drops it.
#[tokio::test(start_paused = true)]
async fn grant_handoff_survives_the_expiry_race() {
    let window = Arc::new(tokio::sync::Semaphore::new(1));
    let (mut session, _commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    let (mut frames, completed) = hand_writer_with(&mut session, 1);
    session
        .handle_outbound_route_update(clean_pacing_update(
            &session,
            pacing_routes(3, true),
            &window,
            false,
        ))
        .await;
    let frame = frames.try_recv().expect("first frame admitted");
    let held = Arc::clone(&window).try_acquire_owned().unwrap();
    completed.send_replace(frame.len() as u64);

    // Expiry wins the race against the completion wake: the re-arm guard
    // keeps the peer up, and the handoff below is what drops the deadline.
    session.expire_outbound_admission();
    assert_eq!(session.fsm.state(), SessionState::Established);
    assert!(session.outbound_admission_timer.is_some());
    assert!(
        session
            .pending_outbound
            .as_mut()
            .unwrap()
            .ready_step(session.writer_bulk_tx.as_ref(), true)
            .await
    );
    session.leave_writer_admission();
    assert!(session.outbound_admission_timer.is_none());
    drop(held);
}

/// A canceled grant wait keeps its semaphore queue position: the first
/// parked cursor owns the next released grant, even when a later cursor is
/// polled first.
#[tokio::test(start_paused = true)]
async fn canceled_grant_waits_keep_their_queue_order() {
    let window = Arc::new(tokio::sync::Semaphore::new(1));
    let held = Arc::clone(&window).try_acquire_owned().unwrap();
    let (mut first, _first_wire) = shared_group_member(65001).await;
    let (mut first_frames, _first_completed) = hand_writer(&mut first);
    let (mut second, _second_wire) = shared_group_member(65001).await;
    let (mut second_frames, _second_completed) = hand_writer(&mut second);
    for session in [&mut first, &mut second] {
        session
            .handle_outbound_route_update(clean_pacing_update(
                session,
                pacing_routes(2, true),
                &window,
                false,
            ))
            .await;
    }

    // Park both in FIFO order, then cancel each wait as a select turn or a
    // session command would.
    for session in [&mut first, &mut second] {
        assert!(
            tokio::time::timeout(
                Duration::from_millis(1),
                session
                    .pending_outbound
                    .as_mut()
                    .unwrap()
                    .ready_step(session.writer_bulk_tx.as_ref(), false,),
            )
            .await
            .is_err(),
            "both waits park on the unavailable grant"
        );
    }

    // The release is assigned to the first queued waiter, not left available
    // for whichever cursor polls next.
    drop(held);
    assert_eq!(
        window.available_permits(),
        0,
        "the first parked waiter owns the release"
    );

    // The second cursor polls first and must still wait behind the first.
    assert!(
        tokio::time::timeout(
            Duration::from_millis(1),
            second
                .pending_outbound
                .as_mut()
                .unwrap()
                .ready_step(second.writer_bulk_tx.as_ref(), false,),
        )
        .await
        .is_err(),
        "the second waiter cannot overtake the first"
    );

    assert!(
        !first
            .pending_outbound
            .as_mut()
            .unwrap()
            .ready_step(first.writer_bulk_tx.as_ref(), false)
            .await,
        "the first waiter takes the grant"
    );
    first.advance_pending_outbound();
    assert!(first_frames.try_recv().is_ok(), "the first waiter delivers");
    assert!(
        second_frames.try_recv().is_err(),
        "the second waiter still holds no grant"
    );
}

/// A clean cursor that returned its grant when the writer was full must not
/// trip the writer-admission deadline once the writer drains: the only wait
/// left is another member's window hold. A real second member holds that
/// grant with its tail write outstanding, past the writer deadline; the
/// first peer stays up and delivers its next frame when the grant returns.
#[tokio::test(start_paused = true)]
async fn writer_drain_then_grant_wait_does_not_expire_admission() {
    let window = Arc::new(tokio::sync::Semaphore::new(1));
    let (mut session, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    session.config.peer.send_hold_time = 0;
    // One frame slot, so the first admitted frame saturates the writer and
    // the clean cursor returns its grant.
    let (mut frames, completed) = hand_writer_with(&mut session, 1);
    let (priority, mut notifications) = mpsc::unbounded_channel();
    session.writer_priority_tx = Some(priority);

    session
        .handle_outbound_route_update(clean_pacing_update(
            &session,
            pacing_routes(3, true),
            &window,
            false,
        ))
        .await;
    let frame = frames.try_recv().expect("first frame admitted");
    assert_eq!(
        window.available_permits(),
        1,
        "a writer-saturated cursor does not park holding the grant"
    );
    assert!(session.outbound_admission_timer.is_some());

    // A real second member takes the freed grant and keeps it with its own
    // tail write outstanding.
    let (mut holder, _holder_wire) = shared_group_member(65001).await;
    let (mut holder_frames, holder_completed) = hand_writer(&mut holder);
    holder
        .handle_outbound_route_update(clean_pacing_update(
            &holder,
            pacing_routes(1, true),
            &window,
            true,
        ))
        .await;
    assert!(drive_clean_pending(&mut holder));
    assert_eq!(window.available_permits(), 0, "the holder owns the grant");
    assert!(holder_frames.try_recv().is_ok(), "the holder sent its tail");

    // The writer drains; only the holder's grant now delays this cursor.
    completed.send_replace(frame.len() as u64);
    let interval = session.admission_deadline();
    let actor = tokio::spawn(async move { session.run().await });
    // Let the run loop take the handoff before the deadline can expire.
    tokio::task::yield_now().await;
    assert_eq!(settle(&commands).await, SessionState::Established);
    tokio::time::advance(interval + Duration::from_millis(1)).await;
    assert_eq!(settle(&commands).await, SessionState::Established);
    assert!(
        notifications.try_recv().is_err(),
        "a grant wait with writer room is not outbound saturation"
    );

    // The holder completes its tail and returns the grant: the waiting
    // cursor resumes and delivers its next frame.
    holder_completed.send_replace(holder.writer_bulk_admitted);
    holder
        .pending_outbound
        .as_mut()
        .unwrap()
        .ready(holder.writer_bulk_tx.as_ref())
        .await;
    drain_completed_tail(&mut holder);
    let delivered = tokio::time::timeout(Duration::from_secs(1), frames.recv())
        .await
        .expect("the cursor resumes on the freed grant")
        .expect("the writer stays open");
    assert!(!delivered.is_empty());
    commands.send(PeerCommand::Shutdown).await.unwrap();
    actor.await.unwrap().unwrap();
}

/// A follower waits for the producer without holding a grant, and the
/// producer's publication still wakes it under a width of one.
#[tokio::test]
async fn follower_waits_without_grant_until_the_producer_publishes() {
    use tokio::sync::Semaphore;

    let window = Arc::new(Semaphore::new(1));
    let (mut member, _wire) = shared_group_member(65001).await;
    let (mut frames, completed) = hand_writer(&mut member);
    let routes = Arc::new(pacing_routes(2, false));
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let mut update =
        shared_group_envelope(&member, &shared, Ipv4Addr::new(10, 43, 0, 254), &routes);
    update.clean_delivery = Some(rustbgpd_rib::CleanDelivery {
        window: Arc::clone(&window),
        last: true,
    });
    let profile = (*member.publish_export_profile()).clone();
    let typed = Arc::new(super::shared_group::ProgressiveGroupEncode::test_new(
        profile.clone(),
        &update,
    ));
    assert!(
        shared
            .cell
            .set(Arc::clone(&typed) as Arc<dyn std::any::Any + Send + Sync>)
            .is_ok(),
        "the pre-elected cell is empty"
    );
    let chunks = super::shared_group::encode_shared_unicast_slice(
        &profile,
        &mut super::export::PreparedAttrCache::default(),
        &routes,
        &vec![None; routes.len()],
        &[],
        &(0..routes.len()).collect::<Vec<_>>(),
    )
    .expect("control inventory encodes");

    member.handle_outbound_route_update(update).await;
    assert!(member.pending_outbound.is_some());
    assert!(frames.try_recv().is_err(), "no bytes before publication");
    assert_eq!(
        window.available_permits(),
        1,
        "a follower waiting on the producer holds no grant"
    );

    typed.test_publish(chunks);
    typed.test_finish(super::shared_group::StreamTerminal::Complete);
    member
        .pending_outbound
        .as_mut()
        .unwrap()
        .ready(member.writer_bulk_tx.as_ref())
        .await;
    member.advance_pending_outbound();
    let first_frame = frames.try_recv().expect("the published chunk is admitted");
    assert_eq!(
        window.available_permits(),
        0,
        "the admitted sequence holds the grant for its tail write"
    );

    let admitted = member.writer_bulk_admitted;
    let mut written = first_frame.len() as u64;
    while let Ok(frame) = frames.try_recv() {
        written += frame.len() as u64;
    }
    assert_eq!(written, admitted);
    completed.send_replace(written);
    member
        .pending_outbound
        .as_mut()
        .unwrap()
        .ready(member.writer_bulk_tx.as_ref())
        .await;
    drain_completed_tail(&mut member);
    assert_eq!(window.available_permits(), 1);
}

async fn clean_shared_follower(
    window: Arc<tokio::sync::Semaphore>,
    route_count: u32,
) -> (
    PeerSession,
    mpsc::Receiver<Bytes>,
    Arc<super::shared_group::ProgressiveGroupEncode>,
    Vec<super::shared_group::SharedAnnounceChunk>,
    OutboundRouteUpdate,
) {
    let (mut member, _wire) = shared_group_member(65001).await;
    let (frames, _completed) = hand_writer(&mut member);
    let routes = Arc::new(pacing_routes(route_count, false));
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let mut update =
        shared_group_envelope(&member, &shared, Ipv4Addr::new(10, 43, 0, 254), &routes);
    update.clean_delivery = Some(rustbgpd_rib::CleanDelivery { window, last: true });
    let profile = (*member.publish_export_profile()).clone();
    let typed = Arc::new(super::shared_group::ProgressiveGroupEncode::test_new(
        profile.clone(),
        &update,
    ));
    assert!(
        shared
            .cell
            .set(Arc::clone(&typed) as Arc<dyn std::any::Any + Send + Sync>)
            .is_ok(),
        "the pre-elected cell is empty"
    );
    let chunks = super::shared_group::encode_shared_unicast_slice(
        &profile,
        &mut super::export::PreparedAttrCache::default(),
        &routes,
        &vec![None; routes.len()],
        &[],
        &(0..routes.len()).collect::<Vec<_>>(),
    )
    .expect("control inventory encodes");
    (member, frames, typed, chunks, update)
}

/// A ready frame without the producer's terminal is not admission: a clean
/// follower stays out of the grant window and the writer, while an
/// independent member proceeds.
#[tokio::test]
async fn partial_publication_keeps_a_clean_follower_out_of_grants_and_frames() {
    for width in [1usize, 2] {
        let window = Arc::new(tokio::sync::Semaphore::new(width));
        let (mut member, mut frames, typed, chunks, update) =
            clean_shared_follower(Arc::clone(&window), 4).await;
        typed.test_publish(chunks.first().cloned().into_iter().collect());
        member.handle_outbound_route_update(update).await;
        let mut ready = Box::pin(
            member
                .pending_outbound
                .as_mut()
                .unwrap()
                .ready(member.writer_bulk_tx.as_ref()),
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(2), ready.as_mut())
                .await
                .is_err(),
            "width {width}: a partial stream must not become ready"
        );
        assert!(
            frames.try_recv().is_err(),
            "width {width}: no frame before the terminal"
        );
        assert_eq!(
            window.available_permits(),
            width,
            "width {width}: no grant before the terminal"
        );

        // Another clean member without a shared stream is independent and
        // proceeds while this follower waits.
        let independent_window = Arc::new(tokio::sync::Semaphore::new(1));
        let (mut independent, _wire) = shared_group_member(65001).await;
        let (mut independent_frames, _completed) = hand_writer(&mut independent);
        let mut independent_update = pacing_update(&independent, pacing_routes(1, false));
        independent_update.clean_delivery = Some(rustbgpd_rib::CleanDelivery {
            window: independent_window,
            last: true,
        });
        independent
            .handle_outbound_route_update(independent_update)
            .await;
        let mut independent_sent = independent_frames.try_recv().is_ok();
        for _ in 0..1_000 {
            if independent_sent || independent.pending_outbound.is_none() {
                break;
            }
            independent.advance_pending_outbound();
            independent_sent = independent_frames.try_recv().is_ok();
        }
        assert!(
            independent_sent,
            "width {width}: an independent member proceeds"
        );

        if let Some(rest) = chunks.get(1..) {
            typed.test_publish(rest.to_vec());
        }
        typed.test_finish(super::shared_group::StreamTerminal::Complete);
        let _ = tokio::time::timeout(Duration::from_millis(100), ready.as_mut()).await;
        drop(ready);
        member.advance_pending_outbound();
        assert!(
            frames.try_recv().is_ok(),
            "width {width}: the follower is admitted after the terminal"
        );
    }
}

/// A follower with one ready frame must not join the grant queue while the
/// producer is still running: releasing the only grant leaves it unclaimed.
#[tokio::test]
async fn partial_publication_does_not_queue_a_clean_follower_for_the_grant() {
    let window = Arc::new(tokio::sync::Semaphore::new(1));
    let holder = Arc::clone(&window).acquire_owned().await.unwrap();
    let (mut member, mut frames, typed, chunks, update) =
        clean_shared_follower(Arc::clone(&window), 4).await;
    typed.test_publish(chunks.first().cloned().into_iter().collect());
    member.handle_outbound_route_update(update).await;
    let mut ready = Box::pin(
        member
            .pending_outbound
            .as_mut()
            .unwrap()
            .ready(member.writer_bulk_tx.as_ref()),
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(2), ready.as_mut())
            .await
            .is_err(),
        "the partial follower parks"
    );
    drop(holder);
    assert!(
        tokio::time::timeout(Duration::from_millis(2), ready.as_mut())
            .await
            .is_err(),
        "the follower must not take the released grant before the terminal"
    );
    assert_eq!(window.available_permits(), 1, "no queued acquisition");
    assert!(frames.try_recv().is_err());

    if let Some(rest) = chunks.get(1..) {
        typed.test_publish(rest.to_vec());
    }
    typed.test_finish(super::shared_group::StreamTerminal::Complete);
    let _ = tokio::time::timeout(Duration::from_millis(100), ready.as_mut()).await;
    drop(ready);
    member.advance_pending_outbound();
    assert!(frames.try_recv().is_ok());
}

/// A failed stream still wakes the follower, which falls back to its own
/// encode instead of parking on the absent producer.
#[tokio::test]
async fn failed_partial_stream_releases_the_follower_to_its_own_encoding() {
    let window = Arc::new(tokio::sync::Semaphore::new(1));
    let (mut member, mut frames, typed, chunks, update) =
        clean_shared_follower(Arc::clone(&window), 4).await;
    typed.test_publish(chunks.first().cloned().into_iter().collect());
    member.handle_outbound_route_update(update).await;
    assert!(frames.try_recv().is_err());
    typed.test_finish(super::shared_group::StreamTerminal::Failed);
    member
        .pending_outbound
        .as_mut()
        .unwrap()
        .ready(member.writer_bulk_tx.as_ref())
        .await;
    let mut sent = false;
    for _ in 0..10_000 {
        if frames.try_recv().is_ok() {
            sent = true;
            break;
        }
        if member.pending_outbound.is_none() {
            break;
        }
        member.advance_pending_outbound();
    }
    assert!(
        sent,
        "the failed stream falls back to the member's own encode"
    );
}

/// A stalled writer releases the active slot, another member progresses, and
/// the stalled member rejoins on its own writer's progress.
#[tokio::test]
async fn blocked_clean_writer_hands_the_grant_to_a_progressing_member() {
    use tokio::sync::Semaphore;

    let window = Arc::new(Semaphore::new(1));
    let (mut first, _wire) = shared_group_member(65001).await;
    let (mut first_frames, first_completed) = hand_writer_with(&mut first, 1);
    let (mut second, _wire) = shared_group_member(65001).await;
    let (mut second_frames, _second_completed) = hand_writer_with(&mut second, 1);

    first
        .handle_outbound_route_update(clean_pacing_update(
            &first,
            pacing_routes(3, true),
            &window,
            false,
        ))
        .await;
    let stalled_frame = first_frames.try_recv().expect("first admits one frame");
    assert_eq!(
        window.available_permits(),
        1,
        "a writer-stalled cursor does not park holding the grant"
    );

    second
        .handle_outbound_route_update(clean_pacing_update(
            &second,
            pacing_routes(3, true),
            &window,
            false,
        ))
        .await;
    assert!(
        second_frames.try_recv().is_ok(),
        "the second member progresses past the stalled writer"
    );

    first_completed.send_replace(stalled_frame.len() as u64);
    first
        .pending_outbound
        .as_mut()
        .unwrap()
        .ready(first.writer_bulk_tx.as_ref())
        .await;
    first.advance_pending_outbound();
    assert!(
        first_frames.try_recv().is_ok(),
        "the stalled member reacquires and resumes"
    );
}

/// Flap, a tail whose write is still outstanding, and an administrative reset
/// all return the sequence grant.
#[tokio::test]
async fn clean_grants_return_on_flap_and_tail_disconnect() {
    use tokio::sync::Semaphore;

    let window = Arc::new(Semaphore::new(2));
    let (mut between, _wire) = shared_group_member(65001).await;
    let (_between_frames, _between_completed) = hand_writer(&mut between);
    between
        .handle_outbound_route_update(clean_pacing_update(
            &between,
            pacing_routes(2, true),
            &window,
            false,
        ))
        .await;
    assert!(!drive_clean_pending(&mut between));
    assert_eq!(
        window.available_permits(),
        1,
        "a completed non-tail envelope keeps the sequence grant"
    );
    between.handle_tcp_disconnect();
    assert!(between.pending_outbound.is_none());
    assert_eq!(
        window.available_permits(),
        2,
        "a flap returns the between-envelope grant"
    );

    let (mut reset, _wire) = shared_group_member(65001).await;
    establish_test_session(&mut reset, 65002).await;
    let (_reset_frames, _reset_completed) = hand_writer(&mut reset);
    reset
        .handle_outbound_route_update(clean_pacing_update(
            &reset,
            pacing_routes(2, true),
            &window,
            false,
        ))
        .await;
    assert!(!drive_clean_pending(&mut reset));
    assert_eq!(window.available_permits(), 1);
    // `AdministrativeReset` keeps the actor alive for its reconnect path;
    // the FSM's CloseTcpConnection action performs the actual teardown.
    let control = reset
        .handle_command(PeerCommand::AdministrativeReset { reason: None })
        .await;
    assert_eq!(control, std::ops::ControlFlow::Continue(()));
    assert!(reset.pending_outbound.is_none());
    assert!(
        reset.writer_bulk_tx.is_none(),
        "the administrative reset closed the connection"
    );
    assert_ne!(reset.fsm.state(), SessionState::Established);
    assert_eq!(
        window.available_permits(),
        2,
        "an administrative reset returns the sequence grant"
    );

    let (mut tail, _wire) = shared_group_member(65001).await;
    let (_tail_frames, _tail_completed) = hand_writer(&mut tail);
    tail.handle_outbound_route_update(clean_pacing_update(
        &tail,
        pacing_routes(2, true),
        &window,
        true,
    ))
    .await;
    assert!(
        drive_clean_pending(&mut tail),
        "the tail waits on its outstanding write"
    );
    assert_eq!(window.available_permits(), 1);
    tail.handle_tcp_disconnect();
    assert_eq!(
        window.available_permits(),
        2,
        "disconnection while only the tail write is outstanding returns the grant"
    );
}

/// Commands are served while a clean envelope waits for its grant and while
/// its tail waits for the writer.
#[tokio::test]
async fn commands_are_served_while_clean_admission_waits() {
    use tokio::sync::Semaphore;

    let window = Arc::new(Semaphore::new(1));
    let (mut session, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _server) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    let (mut frames, completed) = hand_writer(&mut session);
    let mut negotiated = negotiated_session(65002, false);
    negotiated.peer_route_refresh = true;
    install_test_negotiated_session(&mut session, negotiated);
    let (priority, mut priority_frames) = mpsc::unbounded_channel();
    session.writer_priority_tx = Some(priority);
    let held = Arc::clone(&window).acquire_owned().await.unwrap();
    let update = clean_pacing_update(&session, pacing_routes(2, true), &window, true);
    session.handle_outbound_route_update(update).await;
    let actor = tokio::spawn(async move { session.run().await });

    let (reply, response) = oneshot::channel();
    commands
        .send(PeerCommand::SendRouteRefresh {
            afi: Afi::Ipv4,
            safi: Safi::Unicast,
            reply,
        })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), response)
        .await
        .expect("refresh served while the grant is unavailable")
        .unwrap()
        .unwrap();
    assert!(priority_frames.try_recv().is_ok());
    assert!(frames.try_recv().is_err(), "no admission before the grant");

    drop(held);
    let mut written = 0;
    // Two distinct MEDs and one End-of-RIB. Withhold their write receipts.
    for _ in 0..3 {
        let frame = tokio::time::timeout(Duration::from_secs(1), frames.recv())
            .await
            .unwrap()
            .unwrap();
        written += frame.len() as u64;
    }
    let (reply, response) = oneshot::channel();
    commands
        .send(PeerCommand::QueryState { reply })
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(1), response)
        .await
        .expect("command served while the tail write is outstanding")
        .unwrap();

    completed.send_replace(written);
    let _returned = tokio::time::timeout(Duration::from_secs(1), window.acquire())
        .await
        .expect("tail completion returns the grant")
        .unwrap();
    commands.send(PeerCommand::Shutdown).await.unwrap();
    actor.await.unwrap().unwrap();
}

/// An all-filtered clean tail opens no frames of its own; its completion
/// target is the prior admitted watermark, so it returns immediately when
/// nothing is outstanding.
#[tokio::test]
async fn empty_clean_tail_releases_on_the_prior_watermark() {
    use tokio::sync::Semaphore;

    let window = Arc::new(Semaphore::new(1));
    let (mut session, _wire) = shared_group_member(65001).await;
    let (mut frames, _completed) = hand_writer(&mut session);
    let update = OutboundRouteUpdate {
        exact_export_snapshot: Some(session.publish_export_profile()),
        clean_delivery: Some(rustbgpd_rib::CleanDelivery {
            window: Arc::clone(&window),
            last: true,
        }),
        ..OutboundRouteUpdate::default()
    };
    session.handle_outbound_route_update(update).await;
    assert_eq!(window.available_permits(), 0);
    assert!(
        session
            .pending_outbound
            .as_ref()
            .unwrap()
            .clean_tail_waiting()
    );
    assert!(frames.try_recv().is_err(), "no frame for an empty tail");
    session
        .pending_outbound
        .as_mut()
        .unwrap()
        .ready(session.writer_bulk_tx.as_ref())
        .await;
    drain_completed_tail(&mut session);
    assert!(session.pending_outbound.is_none());
    assert_eq!(window.available_permits(), 1);
}

/// A tail whose final admitted frame filled the writer returns the slot at
/// once, keeping its cursor and watermark: another member starts while the
/// tail write is still outstanding, and the tail never reacquires.
#[tokio::test]
async fn blocked_tail_hands_the_grant_to_a_waiter_before_its_write() {
    use tokio::sync::Semaphore;

    let window = Arc::new(Semaphore::new(1));
    let (mut tail, _wire) = shared_group_member(65001).await;
    let (mut tail_frames, tail_completed) = hand_writer_with(&mut tail, 1);
    let routes = Arc::new(pacing_routes(1, false));
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let mut update = shared_group_envelope(&tail, &shared, Ipv4Addr::new(10, 43, 0, 254), &routes);
    update.clean_delivery = Some(rustbgpd_rib::CleanDelivery {
        window: Arc::clone(&window),
        last: true,
    });
    tail.handle_outbound_route_update(update).await;
    let tail_frame = tail_frames
        .try_recv()
        .expect("the tail's only chunk is admitted");
    assert!(tail.pending_outbound.as_ref().unwrap().clean_tail_waiting());
    assert_eq!(
        window.available_permits(),
        1,
        "a writer-filled tail returns its grant before the write"
    );

    let (mut waiter, _wire) = shared_group_member(65001).await;
    let (mut waiter_frames, _waiter_completed) = hand_writer_with(&mut waiter, 16);
    waiter
        .handle_outbound_route_update(clean_pacing_update(
            &waiter,
            pacing_routes(1, true),
            &window,
            false,
        ))
        .await;
    assert!(
        waiter_frames.try_recv().is_ok(),
        "a waiter starts while the blocked tail's write is outstanding"
    );
    assert_eq!(window.available_permits(), 0, "the waiter owns the grant");

    tail_completed.send_replace(tail_frame.len() as u64);
    tail.pending_outbound
        .as_mut()
        .unwrap()
        .ready(tail.writer_bulk_tx.as_ref())
        .await;
    drain_completed_tail(&mut tail);
    assert!(tail.pending_outbound.is_none());
    assert_eq!(
        window.available_permits(),
        0,
        "the delivered tail never reacquires the grant"
    );
}

/// A real elected producer publishes its whole stream while the window is
/// fully held; publication never waits on a consumer grant, and the member
/// streams once a permit returns.
#[tokio::test]
async fn elected_producer_publishes_with_the_whole_window_held() {
    use tokio::sync::Semaphore;

    let window = Arc::new(Semaphore::new(1));
    let held = Arc::clone(&window).acquire_owned().await.unwrap();
    let (mut producer, _wire) = shared_group_member(65001).await;
    let (mut frames, completed) = hand_writer(&mut producer);
    let routes = Arc::new(pacing_routes(2, false));
    let shared = Arc::new(rustbgpd_rib::SharedGroupEncode::default());
    let mut update =
        shared_group_envelope(&producer, &shared, Ipv4Addr::new(10, 43, 0, 254), &routes);
    update.clean_delivery = Some(rustbgpd_rib::CleanDelivery {
        window: Arc::clone(&window),
        last: true,
    });
    producer.handle_outbound_route_update(update).await;
    assert!(
        shared.cell.get().is_some(),
        "the first stamped envelope elects and publishes"
    );
    assert!(
        frames.try_recv().is_err(),
        "no bytes without a consumer grant"
    );
    assert_eq!(window.available_permits(), 0);

    drop(held);
    producer
        .pending_outbound
        .as_mut()
        .unwrap()
        .ready(producer.writer_bulk_tx.as_ref())
        .await;
    producer.advance_pending_outbound();
    let first_frame = frames
        .try_recv()
        .expect("the published chunk is admitted after the grant returns");

    let admitted = producer.writer_bulk_admitted;
    let mut written = first_frame.len() as u64;
    while let Ok(frame) = frames.try_recv() {
        written += frame.len() as u64;
    }
    assert_eq!(written, admitted);
    completed.send_replace(written);
    producer
        .pending_outbound
        .as_mut()
        .unwrap()
        .ready(producer.writer_bulk_tx.as_ref())
        .await;
    drain_completed_tail(&mut producer);
    assert_eq!(window.available_permits(), 1);
}

/// Admit a clean sequence into a hand writer that never reports progress, or
/// reports one frame and then stalls, and check the session ends with
/// Cease/Out-of-Resources at the admission deadline. `send_hold` selects
/// between the configured send hold and the RFC 9687 default.
async fn stalled_clean_sequence_reaches_admission_deadline(send_hold: u32, drain_first: bool) {
    let window = Arc::new(tokio::sync::Semaphore::new(1));
    let (mut session, commands, _rib_rx) = make_test_session_with_channels(65001, 65002, 64);
    let (client, _wire) = connected_stream_pair().await;
    session.test_install_stream(client);
    establish_test_session(&mut session, 65002).await;
    session.timers.hold = None;
    session.config.peer.send_hold_time = send_hold;
    let (mut frames, completed) = hand_writer_with(&mut session, 1);
    let (priority, mut notifications) = mpsc::unbounded_channel();
    session.writer_priority_tx = Some(priority);
    session
        .handle_outbound_route_update(clean_pacing_update(
            &session,
            pacing_routes(3, true),
            &window,
            false,
        ))
        .await;
    assert!(session.outbound_admission_timer.is_some());
    assert_eq!(window.available_permits(), 1);
    if drain_first {
        let frame = frames.try_recv().expect("first frame admitted");
        completed.send_replace(frame.len() as u64);
    }
    let bound = session.admission_deadline();
    let started = tokio::time::Instant::now();
    let actor = tokio::spawn(async move { session.run().await });
    let notification = tokio::time::timeout(bound * 3, notifications.recv())
        .await
        .expect("a writer that stops must still reach the admission deadline")
        .unwrap();
    assert!(
        started.elapsed() >= bound,
        "admission must not expire before the send-hold bound"
    );
    assert!(
        started.elapsed() <= bound + Duration::from_millis(50),
        "admission must expire at the send-hold bound"
    );
    assert_cease_out_of_resources(notification);
    let _ = commands.send(PeerCommand::Shutdown).await;
    let _ = actor.await;
}

#[tokio::test(start_paused = true)]
async fn clean_sequence_without_progress_expires_admission_without_send_hold() {
    stalled_clean_sequence_reaches_admission_deadline(0, false).await;
}

#[tokio::test(start_paused = true)]
async fn clean_sequence_without_progress_expires_admission_with_send_hold() {
    stalled_clean_sequence_reaches_admission_deadline(90, false).await;
}

#[tokio::test(start_paused = true)]
async fn clean_sequence_stalled_after_one_frame_expires_admission_without_send_hold() {
    stalled_clean_sequence_reaches_admission_deadline(0, true).await;
}

#[tokio::test(start_paused = true)]
async fn clean_sequence_stalled_after_one_frame_expires_admission_with_send_hold() {
    stalled_clean_sequence_reaches_admission_deadline(90, true).await;
}
