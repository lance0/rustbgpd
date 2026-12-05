//! Deferred Route Refresh issuance yields to actual RIB intake pressure.
//!
//! Real sessions and the shared [`FleetIngest`] charge every replay UPDATE
//! the way production does. The relay holds admitted route messages instead
//! of applying them, so the test controls when replay rows return. An
//! unrelated peer's paid UPDATE then competes for those units against the
//! wave of replays the refresh dispatch created.

use super::*;
use rustbgpd_api::peer_types::ResolvedPeerPolicy;
use rustbgpd_rib::RibManager;
use rustbgpd_rib::ingest_budget::{FLEET_BATCH_SHARE_ROUTES, FleetIngest, INGEST_BUDGET_ROUTES};
use rustbgpd_transport::PeerCommandError;
use tokio::task::JoinHandle;

/// One member's replay: below the fleet chunk width, so it is one paid
/// message charged its actual rows.
const REPLAY_ROWS: usize = 600;
/// The unrelated peer's paid UPDATE: above the 16-row bypass, so it waits
/// for fleet units like production small route input does.
const UNRELATED_ROWS: usize = 32;
/// Four batch shares: the intake closes above one per-session budget and
/// reopens below its resume mark.
const FLEET_ROWS: usize = 4 * FLEET_BATCH_SHARE_ROUTES;
/// Grants per window and maximum outstanding, the production width.
const WIDTH: usize = 8;
const PROGRESS: Duration = Duration::from_secs(10);

fn pacing_open(router_id: Ipv4Addr) -> OpenMessage {
    let mut open = super::collision::mock_open(router_id);
    open.capabilities.push(Capability::RouteRefresh);
    open
}

/// Complete a real handshake on a session charged to `fleet`.
async fn establish(
    manager: &PeerManager,
    index: usize,
    fleet: &FleetIngest,
    rib_tx: &mpsc::Sender<RibUpdate>,
) -> (IpAddr, PeerHandle, TcpStream) {
    let address = IpAddr::V4(Ipv4Addr::new(
        127,
        0,
        0,
        u8::try_from(index + 10).expect("fixture peer address"),
    ));
    let session_id = u64::try_from(index + 1).expect("fixture session id");
    let config = manager.build_transport_config(&make_config(address, 65002));
    let prior_import = validation_policy_chain(ImportValidationDependency::Rpki);
    let (server, mut client) = super::inbound_admission::localhost_inbound_stream().await;
    let real = PeerHandle::spawn_inbound_at_tcp_ao_generation(
        config,
        BgpMetrics::new(),
        rib_tx.clone(),
        Some(prior_import.clone()),
        Some(prior_import),
        server,
        Some(manager.session_notify_tx.clone()),
        None,
        None,
        None,
        None,
        false,
        rustbgpd_transport::SessionIdentity::primary(session_id),
        None,
        None,
        rustbgpd_transport::TcpAoRotationGeneration::STARTUP,
        fleet.clone(),
    );
    real.start_inbound_timeout(0, Duration::from_secs(1))
        .await
        .expect("the inbound session starts");

    let mut buffer = BytesMut::new();
    assert!(
        matches!(
            super::collision::read_bgp_message(&mut client, &mut buffer).await,
            Message::Open(_)
        ),
        "the real session sends OPEN"
    );
    super::collision::send_bgp_message(
        &mut client,
        &Message::Open(pacing_open(Ipv4Addr::new(10, 0, 0, 2))),
    )
    .await;
    super::collision::send_bgp_message(&mut client, &Message::Keepalive).await;

    let registration = real.rib_registration_state();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while registration.owner(session_id) != Some(session_id) {
        assert!(
            tokio::time::Instant::now() < deadline,
            "session {session_id} did not register its real PeerUp"
        );
        tokio::task::yield_now().await;
    }
    assert_eq!(
        real.query_state()
            .await
            .expect("state query answers")
            .fsm_state,
        SessionState::Established
    );
    (address, real, client)
}

/// Forward commands to the real session and count refresh submissions.
fn command_relay(real: &PeerHandle, issued: Arc<AtomicUsize>) -> PeerHandle {
    let real_commands = real.commands_sender();
    let (commands, mut commands_rx) = mpsc::channel::<PeerCommand>(16);
    let task = tokio::spawn(async move {
        while let Some(command) = commands_rx.recv().await {
            match command {
                PeerCommand::SendRouteRefresh { afi, safi, reply } => {
                    issued.fetch_add(1, Ordering::SeqCst);
                    let (inner, result) = oneshot::channel();
                    real_commands
                        .send(PeerCommand::SendRouteRefresh {
                            afi,
                            safi,
                            reply: inner,
                        })
                        .await
                        .expect("live session command queue");
                    let ack: Result<(), PeerCommandError> =
                        result.await.expect("local refresh reply");
                    assert!(ack.is_ok(), "real session refused refresh: {ack:?}");
                    let _ = reply.send(ack);
                }
                other => {
                    if real_commands.send(other).await.is_err() {
                        break;
                    }
                }
            }
        }
        Ok(())
    });
    PeerHandle::from_parts(commands, task).with_test_rib_registration(real.rib_registration_state())
}

/// Forward manager and session traffic to a real RIB, but keep every routed
/// message here so the test decides when its fleet rows return.
fn spawn_rib_gate(
    manager: &mut PeerManager,
    handed: mpsc::UnboundedSender<RibUpdate>,
) -> JoinHandle<()> {
    let (commands, mut commands_rx) = mpsc::channel::<RibUpdate>(256);
    let real = manager.rib_tx.clone();
    let task = tokio::spawn(async move {
        while let Some(update) = commands_rx.recv().await {
            if matches!(update, RibUpdate::SessionRoutes { .. }) {
                if handed.send(update).is_err() {
                    break;
                }
            } else if real.send(update).await.is_err() {
                break;
            }
        }
    });
    manager.rib_tx = commands;
    task
}

/// A unicast UPDATE of `rows` distinct /24 prefixes under `seed`.
fn route_batch(seed: u8, rows: usize) -> Message {
    use rustbgpd_wire::{
        AsPath, AsPathSegment, Ipv4NlriEntry, Ipv4Prefix, Ipv4UnicastMode, Origin, PathAttribute,
        UpdateMessage,
    };
    let entries: Vec<Ipv4NlriEntry> = (0..rows)
        .map(|index| {
            let index = u32::try_from(index).expect("fixture row");
            Ipv4NlriEntry {
                path_id: 0,
                prefix: Ipv4Prefix::new(Ipv4Addr::from((u32::from(seed) << 24) | (index << 8)), 24),
            }
        })
        .collect();
    let attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![65002])],
        }),
        PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2)),
    ];
    Message::Update(UpdateMessage::build(
        &entries,
        &[],
        &attrs,
        true,
        false,
        Ipv4UnicastMode::Body,
    ))
}

/// One message, or `None` once the test ends and the socket closes.
async fn read_message(client: &mut TcpStream, buffer: &mut BytesMut) -> Option<Message> {
    loop {
        if let Ok(Some(len)) = peek_message_length(buffer, rustbgpd_wire::MAX_MESSAGE_LEN) {
            let len = usize::from(len);
            if buffer.len() >= len {
                let frame = buffer.split_to(len);
                let mut bytes = frame.freeze();
                return decode_message(&mut bytes, rustbgpd_wire::MAX_MESSAGE_LEN).ok();
            }
        }
        let read = client.read_buf(buffer).await.ok()?;
        if read == 0 {
            return None;
        }
    }
}

/// Answer every ROUTE-REFRESH with this peer's replay UPDATE.
fn replay_on_refresh(mut client: TcpStream, update: Message) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buffer = BytesMut::new();
        while let Some(message) = read_message(&mut client, &mut buffer).await {
            if matches!(message, Message::RouteRefresh(_)) {
                let encoded = encode_message(&update).expect("encode replay");
                if client.write_all(&encoded).await.is_err() {
                    return;
                }
            }
        }
    })
}

/// Read and discard everything a peer receives.
fn drain_peer(mut client: TcpStream) -> JoinHandle<()> {
    tokio::spawn(async move {
        let mut buffer = BytesMut::new();
        while read_message(&mut client, &mut buffer).await.is_some() {}
    })
}

fn session_rows(update: &RibUpdate) -> Option<usize> {
    match update {
        RibUpdate::SessionRoutes { permit, .. } => Some(permit.routes()),
        _ => None,
    }
}

/// Members, their real sessions, and the intake gate one transition shares.
struct Setup {
    manager: PeerManager,
    fleet: FleetIngest,
    handed: mpsc::UnboundedReceiver<RibUpdate>,
    issued: Arc<AtomicUsize>,
    targets: Vec<ResolvedPeerPolicy>,
    drivers: Vec<JoinHandle<()>>,
    sessions: Vec<PeerHandle>,
    rib: JoinHandle<()>,
    gate: JoinHandle<()>,
    session_rib_tx: mpsc::Sender<RibUpdate>,
}

async fn setup(k: usize, replay_rows: Option<usize>) -> Setup {
    let (rib_tx, rib_rx) = mpsc::channel::<RibUpdate>(256);
    let (_query_tx, query_rx) = mpsc::channel(8);
    let rib = tokio::spawn(RibManager::new(rib_rx, query_rx, None, None, BgpMetrics::new()).run());

    let fleet = FleetIngest::with_rows(FLEET_ROWS);
    let mut manager = test_peer_manager().with_fleet_ingest(fleet.clone());
    manager.rib_tx = rib_tx;
    manager.set_deferred_refresh_issue_width(WIDTH);
    let (handed_tx, handed) = mpsc::unbounded_channel::<RibUpdate>();
    let gate = spawn_rib_gate(&mut manager, handed_tx);
    let session_rib_tx = manager.rib_tx.clone();

    let prior_import = validation_policy_chain(ImportValidationDependency::Rpki);
    let target_import = validation_policy_chain(ImportValidationDependency::Aspa);
    let issued = Arc::new(AtomicUsize::new(0));
    let mut targets = Vec::with_capacity(k);
    let mut drivers = Vec::with_capacity(k);
    let mut sessions = Vec::with_capacity(k);
    for index in 0..k {
        let (address, real, client) = establish(&manager, index, &fleet, &session_rib_tx).await;
        let relay = command_relay(&real, Arc::clone(&issued));
        insert_test_managed_peer_with_asn(&mut manager, address, 65002, relay, false);
        assert_eq!(
            manager.peers[&key(address)].session_id(),
            u64::try_from(index + 1).expect("session id"),
            "managed peer matches its real session"
        );
        let state = manager.peers.get_mut(&key(address)).expect("inserted peer");
        state.import_policy = Some(prior_import.clone());
        state.export_policy = Some(prior_import.clone());
        drivers.push(match replay_rows {
            Some(rows) => replay_on_refresh(
                client,
                route_batch(u8::try_from(index + 1).expect("seed"), rows),
            ),
            None => drain_peer(client),
        });
        sessions.push(real);
        targets.push(ResolvedPeerPolicy {
            address,
            interface: None,
            import_policy: Some(target_import.clone()),
            export_policy: Some(target_import.clone()),
        });
    }

    Setup {
        manager,
        fleet,
        handed,
        issued,
        targets,
        drivers,
        sessions,
        rib,
        gate,
        session_rib_tx,
    }
}

/// Wait until the first real wave is issued and its replay has charged the
/// fleet, then let further grant windows pass while the intake stays closed.
async fn first_wave_pressures(issued: &AtomicUsize, fleet: &FleetIngest) -> usize {
    let ready = tokio::time::Instant::now() + PROGRESS;
    while !(issued.load(Ordering::SeqCst) >= WIDTH
        && fleet
            .available()
            .is_some_and(|free| free <= FLEET_ROWS - INGEST_BUDGET_ROUTES))
    {
        assert!(
            tokio::time::Instant::now() < ready,
            "the first wave never charged the fleet"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    // Two further windows. The paced path stays paused; the unpaced parent
    // keeps issuing into the replay it just created.
    tokio::time::sleep(Duration::from_millis(150)).await;
    issued.load(Ordering::SeqCst)
}

/// Collect held messages without releasing one until the unrelated UPDATE is
/// seen, or the wait expires.
async fn see_unrelated(
    handed: &mut mpsc::UnboundedReceiver<RibUpdate>,
    held: &mut Vec<RibUpdate>,
    replays: &mut usize,
    wait: Duration,
) -> bool {
    let deadline = tokio::time::Instant::now() + wait;
    while tokio::time::Instant::now() < deadline {
        while let Ok(update) = handed.try_recv() {
            match session_rows(&update) {
                Some(UNRELATED_ROWS) => return true,
                Some(REPLAY_ROWS) => *replays += 1,
                _ => {}
            }
            held.push(update);
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    false
}

#[tokio::test]
async fn a_paused_wave_leaves_room_for_an_unrelated_paid_update() {
    const K: usize = 32;

    let Setup {
        mut manager,
        fleet,
        mut handed,
        issued,
        targets,
        mut drivers,
        sessions,
        rib,
        gate,
        session_rib_tx,
    } = setup(K, Some(REPLAY_ROWS)).await;

    // The unrelated source is charged to the same fleet but is not a policy
    // target: only the intake competition relates it to this transition.
    let (_unrelated_address, _unrelated_real, mut unrelated_client) =
        establish(&manager, K, &fleet, &session_rib_tx).await;
    let unrelated_update = route_batch(99, UNRELATED_ROWS);

    let mut apply =
        tokio::spawn(async move { manager.apply_resolved_policy_snapshot(targets).await });
    let issued_at_send = first_wave_pressures(&issued, &fleet).await;
    super::collision::send_bgp_message(&mut unrelated_client, &unrelated_update).await;

    // One small paid UPDATE must be admitted without returning any held
    // replay rows: the paused wave left fleet credit for it.
    let mut held = Vec::new();
    let mut replays = 0usize;
    let mut seen = see_unrelated(
        &mut handed,
        &mut held,
        &mut replays,
        Duration::from_millis(500),
    )
    .await;
    if !seen {
        // Control: prove the UPDATE was queued behind replay, and how much.
        let mut drained = 0usize;
        let deadline = tokio::time::Instant::now() + PROGRESS;
        while !seen && tokio::time::Instant::now() < deadline {
            while let Ok(update) = handed.try_recv() {
                if session_rows(&update) == Some(UNRELATED_ROWS) {
                    seen = true;
                    break;
                }
                held.push(update);
            }
            if seen {
                break;
            }
            if held.is_empty() {
                break;
            }
            drop(held.remove(0));
            drained += 1;
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(seen, "the unrelated paid UPDATE never reached the RIB");
        panic!(
            "the unrelated paid UPDATE was admitted only after {drained} replay messages returned"
        );
    }
    assert!(
        issued_at_send <= WIDTH,
        "the pause stopped the wave: {issued_at_send} refreshes submitted"
    );

    // Release the held wave; every member must still be refreshed and every
    // replay admitted.
    drop(held);
    let apply_result = tokio::time::timeout(PROGRESS, &mut apply)
        .await
        .expect("the snapshot settles once the held rows return");
    apply_result
        .expect("the apply task joins")
        .expect("the snapshot commits");
    assert_eq!(
        issued.load(Ordering::SeqCst),
        K,
        "every member refreshed once"
    );
    let deadline = tokio::time::Instant::now() + PROGRESS;
    while replays < K && tokio::time::Instant::now() < deadline {
        if let Ok(update) = handed.try_recv()
            && session_rows(&update) == Some(REPLAY_ROWS)
        {
            replays += 1;
        }
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(replays, K, "every member's replay was admitted");
    drivers.clear();
    drop(sessions);
    gate.abort();
    rib.abort();
}

fn paced_fallback_count(metrics: &BgpMetrics, job: &str, cause: &str) -> f64 {
    metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == "bgp_rib_paced_fallback_total")
        .map_or(0.0, |family| {
            family
                .get_metric()
                .iter()
                .filter(|metric| {
                    let labels = metric.get_label();
                    labels
                        .iter()
                        .any(|label| label.name() == "job" && label.value() == job)
                        && labels
                            .iter()
                            .any(|label| label.name() == "cause" && label.value() == cause)
                })
                .map(|metric| metric.get_counter().get_value())
                .sum()
        })
}

async fn advance_virtual(by: Duration) {
    let mut left = by;
    while left > Duration::ZERO {
        let step = left.min(Duration::from_millis(25));
        tokio::time::advance(step).await;
        for _ in 0..4 {
            tokio::task::yield_now().await;
        }
        left = left.saturating_sub(step);
    }
}

/// Continuous pressure pauses issuance without a per-window trickle, then
/// falls back once for the whole settlement.
#[tokio::test]
async fn continuous_pressure_pauses_then_falls_back_once() {
    const K: usize = 32;

    let Setup {
        mut manager,
        fleet,
        mut handed,
        issued,
        targets,
        mut drivers,
        sessions,
        rib,
        gate,
        session_rib_tx,
    } = setup(K, None).await;
    let metrics = manager.metrics.clone();

    // An unrelated bulk source keeps the fleet above its close mark.
    let (_bulk_address, _bulk_real, mut bulk_client) =
        establish(&manager, K, &fleet, &session_rib_tx).await;
    super::collision::send_bgp_message(&mut bulk_client, &route_batch(77, 1_000)).await;
    super::collision::send_bgp_message(&mut bulk_client, &route_batch(78, 1_000)).await;
    let mut held_bulk = Vec::new();
    let ready = tokio::time::Instant::now() + PROGRESS;
    while held_bulk.iter().filter_map(session_rows).sum::<usize>() < 2_000 {
        while let Ok(update) = handed.try_recv() {
            held_bulk.push(update);
        }
        assert!(
            tokio::time::Instant::now() < ready,
            "the bulk source never charged the fleet"
        );
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(
        fleet.available(),
        Some(FLEET_ROWS - 2_000),
        "both paid bulk messages hold their rows"
    );

    let origin = tokio::time::Instant::now();
    super::session_wait_rounds::pause_round_clock(origin).await;
    let apply = tokio::spawn(async move { manager.apply_resolved_policy_snapshot(targets).await });
    // A real pause: no request while the intake stays closed.
    advance_virtual(Duration::from_secs(1)).await;
    assert_eq!(issued.load(Ordering::SeqCst), 0, "the wave paused");
    // The settlement's one pause budget expires; the wave resumes unpaced.
    advance_virtual(Duration::from_secs(5)).await;
    assert!(
        (paced_fallback_count(&metrics, "clean_transition", "lag") - 1.0).abs() < f64::EPSILON,
        "one counted fallback out of the real pause"
    );
    tokio::time::resume();
    let settled = tokio::time::timeout(Duration::from_secs(2), apply)
        .await
        .expect("the fallback bounds the whole settlement")
        .expect("the apply task joins");
    settled.expect("the snapshot commits under continuous pressure");
    assert_eq!(
        issued.load(Ordering::SeqCst),
        K,
        "every member refreshed once"
    );
    assert!(
        (paced_fallback_count(&metrics, "clean_transition", "lag") - 1.0).abs() < f64::EPSILON,
        "still one fallback for the settlement"
    );
    assert_eq!(
        fleet.available(),
        Some(FLEET_ROWS - 2_000),
        "the bulk source still holds its rows"
    );
    drivers.clear();
    drop(sessions);
    drop(held_bulk);
    gate.abort();
    rib.abort();
}
