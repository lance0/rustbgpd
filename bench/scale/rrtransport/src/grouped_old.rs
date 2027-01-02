//! First-refusal capture on established grouped IPv4 route-server clients,
//! followed through the dirty period, recovery and last-owner retirement.
//! Each RIB sender has exactly two real slots. The fixture gates forwarding
//! to real transport writers only after independently verifying the seed.
//! The RIB actor has its own thread; sessions, peers and harness share a
//! multi-thread runtime, so a long actor turn does not stop their timers.
mod clocks;

use std::net::{IpAddr, Ipv4Addr};
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use rustbgpd_rib::route::{Route, RouteOrigin};
use rustbgpd_rib::update::{OutboundRouteUpdate, RibUpdate};
use rustbgpd_rib::{AttrSet, PeerId, RibManager};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_wire::{AsPath, AsPathSegment, Ipv4Prefix, Origin, PathAttribute, Prefix};
use serde_json::{json, Value};
use tokio::sync::{mpsc, oneshot};

use crate::grouped_old_sessions::{SessionFleet, HOLD_TIME_SECS};
use crate::grouped_old_wire::{GroupedWire, Phase};

const SOURCE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 1);
const PROBE_SOURCE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 2);
const TRIGGER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 253);
const PROBE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 254);
const RECOVERY_PROBE: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 252);
// The resync tick retries dirty peers once a second while none can progress.
const DIRTY_RETRY_TIMEOUT: Duration = Duration::from_secs(30);
const STALL_TICK: Duration = Duration::from_millis(100);
const DENIED: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 199);
const CHUNK: usize = 1024;

fn host(ip: Ipv4Addr) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(ip, 32))
}
fn seed_ip(index: usize) -> Ipv4Addr {
    Ipv4Addr::from(0x0a00_0000 + u32::try_from(index).unwrap())
}

fn attributes(source: Ipv4Addr, version: u32) -> Arc<AttrSet> {
    AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![if source == SOURCE {
                65_000
            } else {
                65_002
            }])],
        }),
        PathAttribute::NextHop(source),
        PathAttribute::LocalPref(100),
        PathAttribute::Communities(vec![(64_512 << 16) | version]),
    ])
}

fn row(ip: Ipv4Addr, source: Ipv4Addr, attrs: &Arc<AttrSet>) -> Route {
    Route {
        prefix: host(ip),
        next_hop: IpAddr::V4(source),
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_ipv4(source),
        attributes: Arc::clone(attrs),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: RouteOrigin::Ebgp,
        peer_router_id: source,
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
        validation_state: rustbgpd_wire::RpkiValidation::NotFound,
        aspa_state: rustbgpd_wire::AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: rustbgpd_rib::route::AspaContextId::DEFAULT,
    }
}

fn update(source: Ipv4Addr, announced: Vec<Route>, withdrawn: Vec<(Prefix, u32)>) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer: PeerId::from_ipv4(source),
        session_id: 1,
        announced,
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

fn source_up(ip: Ipv4Addr, asn: u32, outbound_tx: mpsc::Sender<OutboundRouteUpdate>) -> RibUpdate {
    RibUpdate::PeerUp {
        supersedes: None,
        peer: PeerId::from_ipv4(ip),
        session_id: 1,
        peer_asn: asn,
        peer_router_id: ip,
        outbound_tx,
        export_policy: None,
        sendable_families: vec![],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    }
}

/// The cell's own deadline, from the driver's environment. The winner query
/// must not give up before the outer cell timeout can; it uses the same
/// budget so a slow actor turn is waited out rather than reported as a
/// dropped reply.
fn cell_timeout() -> Duration {
    std::env::var("RRTRANSPORT_GROUPED_OLD_TIMEOUT_SECS")
        .ok()
        .and_then(|value| value.parse::<u64>().ok())
        .filter(|seconds| *seconds > 0)
        .map_or(Duration::from_secs(3600), Duration::from_secs)
}

/// A general query placed *on the primary FIFO*. A preceding RoutesReceived
/// must finish its chunks and flush its window before this message dispatches.
async fn barrier(tx: &mpsc::Sender<RibUpdate>) -> Result<usize> {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryLocRibCount { reply })
        .await
        .context("barrier query send")?;
    response.await.context("barrier reply dropped")
}

async fn dirty(tx: &mpsc::Sender<RibUpdate>) -> Result<usize> {
    let (reply, response) = oneshot::channel();
    tx.send(RibUpdate::QueryOutboundConvergence { reply })
        .await
        .context("dirty query send")?;
    Ok(response.await.context("dirty reply dropped")?.pending_peers)
}

async fn verify_winner(tx: &mpsc::Sender<RibUpdate>, ip: Ipv4Addr, source: Ipv4Addr) -> Result<()> {
    verify_winner_with_timeout(tx, ip, source, cell_timeout()).await
}

async fn verify_winner_with_timeout(
    tx: &mpsc::Sender<RibUpdate>,
    ip: Ipv4Addr,
    source: Ipv4Addr,
    timeout: Duration,
) -> Result<()> {
    let (reply, response) = oneshot::channel();
    let started = Instant::now();
    tx.send(RibUpdate::QueryBestRoutesExact {
        prefixes: vec![host(ip)],
        deadline: tokio::time::Instant::now() + timeout,
        reply,
    })
    .await
    .context("winner query send")?;
    let result = match tokio::time::timeout(timeout, response).await {
        Err(_) => anyhow::bail!(
            "winner query {ip}: no reply within {:.1}s (elapsed {:.1}s)",
            timeout.as_secs_f64(),
            started.elapsed().as_secs_f64()
        ),
        Ok(Err(error)) => anyhow::bail!(
            "winner query {ip}: reply dropped after {:.1}s: {error}",
            started.elapsed().as_secs_f64()
        ),
        Ok(Ok(Err(status))) => anyhow::bail!(
            "winner query {ip}: {status:?} after {:.1}s",
            started.elapsed().as_secs_f64()
        ),
        Ok(Ok(Ok(result))) => result,
    };
    ensure!(
        matches!(result.routes.as_slice(), [Some(route)] if route.peer==PeerId::from_ipv4(source) && route.prefix==host(ip)),
        "wrong Loc-RIB winner for {ip}"
    );
    Ok(())
}

struct Client {
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    session: mpsc::Sender<OutboundRouteUpdate>,
    ledger: GroupedWire,
}

async fn forward(clients: &mut [Client]) -> Result<()> {
    for (i, client) in clients.iter_mut().enumerate() {
        while let Ok(envelope) = client.rx.try_recv() {
            client
                .ledger
                .apply(&envelope)
                .context(WireFailure)
                .with_context(|| format!("admitted inventory at receiver {i}"))?;
            client
                .session
                .send(envelope)
                .await
                .context(WireFailure)
                .with_context(|| format!("transport writer closed at receiver {i}"))?;
        }
    }
    Ok(())
}

fn check(clients: &[Client], phase: Phase) -> Result<()> {
    for (i, client) in clients.iter().enumerate() {
        client
            .ledger
            .verify(phase)
            .context(WireFailure)
            .with_context(|| format!("receiver {i}, {phase:?}"))?;
    }
    Ok(())
}

/// Longest wait, beyond its 100 ms period, between two wakes of a ticker on
/// the runtime that carries the sessions and their peers.
struct StallState {
    longest: Duration,
    last: Instant,
}

struct StallWatch {
    state: Mutex<StallState>,
}

impl StallWatch {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new(StallState {
                longest: Duration::ZERO,
                last: Instant::now(),
            }),
        })
    }

    /// The recorded maximum, read from the same lock as the last wake: read
    /// separately, a ticker update between them could pair an old maximum
    /// with a new wake and hide a stall.
    fn max_stall_ns(&self) -> u64 {
        let state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        u64::try_from(state.longest.as_nanos()).unwrap()
    }
}

fn stall_watch() -> Arc<StallWatch> {
    let watch = StallWatch::new();
    let seen = Arc::clone(&watch);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(STALL_TICK).await;
            let now = Instant::now();
            let mut state = watch
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let late = now
                .saturating_duration_since(state.last)
                .saturating_sub(STALL_TICK);
            state.longest = state.longest.max(late);
            state.last = now;
        }
    });
    seen
}

/// The stall the error path may classify against. The ticker may not have
/// run since the runtime stalled — the error can be handled first — so the
/// wait since its last recorded wake counts too, not only the maximum it has
/// stored. Without this, a stall that strands a keepalive is read as a wire
/// failure.
fn stalled(watch: &StallWatch) -> Duration {
    let state = watch
        .state
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    let since_wake = Instant::now().saturating_duration_since(state.last);
    state.longest.max(since_wake.saturating_sub(STALL_TICK))
}

#[derive(Debug)]
pub(crate) struct WireFailure;

impl std::fmt::Display for WireFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("receiver correctness failure")
    }
}

/// Only a receiver correctness failure is a verdict on the daemon (FAIL);
/// anything else leaves the run unmeasured (INVALID), with its reason kept. A
/// session reset, which also closes that session's writer, is the daemon's
/// unless the runtime that carries the sessions went unscheduled for a
/// keepalive interval: then this harness could not keep its side of the hold
/// timer.
fn cell_verdict(error: &anyhow::Error, stalled: Duration) -> (&'static str, Option<String>) {
    let keepalive = Duration::from_secs(u64::from(HOLD_TIME_SECS / 3));
    if stalled >= keepalive {
        (
            "harness_invalid",
            Some(format!(
                "session runtime stalled {:.1} s against a {HOLD_TIME_SECS} s hold time: {error:#}",
                stalled.as_secs_f64()
            )),
        )
    } else if error.is::<WireFailure>() {
        ("wire_failure", None)
    } else {
        ("harness_invalid", Some(format!("{error:#}")))
    }
}

pub async fn run(output: &Path, peers: usize, rows: usize) -> Result<()> {
    std::fs::create_dir_all(output)?;
    let path = output.join("grouped-old.json");
    let stall = stall_watch();
    let receipt = match cell(peers, rows, &stall).await {
        Ok(receipt) => receipt,
        Err(error) => {
            let (key, reason) = cell_verdict(&error, stalled(&stall));
            let evidence = json!({"cell":"grouped-old-capture","peers":peers,"rows":rows,
                key: reason.unwrap_or_else(|| format!("{error:#}"))});
            std::fs::write(path, serde_json::to_vec_pretty(&evidence)?)?;
            return Err(error);
        }
    };
    std::fs::write(path, serde_json::to_vec_pretty(&receipt)?)?;
    Ok(())
}

#[expect(
    clippy::too_many_lines,
    reason = "one ordered scenario: seed, fill, refusal, dirty period, recovery"
)]
async fn cell(peers: usize, rows: usize, stall: &StallWatch) -> Result<Value> {
    ensure!(
        (1..=65_535).contains(&peers) && (2..=0x0100_0000).contains(&rows),
        "unsupported grouped capture shape"
    );
    let ips: Vec<_> = (0..peers)
        .map(|i| {
            Ipv4Addr::from(u32::from(Ipv4Addr::new(127, 32, 0, 1)) + u32::try_from(i).unwrap())
        })
        .collect();
    let policy = crate::credit::permit_all_but(crate::credit::statement(Some(host(DENIED)), None));
    let mut fleet = SessionFleet::connect(&ips, rows, &policy).await?;
    let (tx, rx) = mpsc::channel(256);
    let (_qtx, qrx) = mpsc::channel(16);
    let manager = RibManager::new(rx, qrx, None, None, BgpMetrics::new());
    let clocks = clocks::Clocks::default();
    let probe = |ip, version| {
        update(
            PROBE_SOURCE,
            vec![row(ip, PROBE_SOURCE, &attributes(PROBE_SOURCE, version))],
            vec![],
        )
    };
    let actor = clocks.observe(
        manager,
        (tx.clone().reserve_owned().await?, probe(PROBE, 4)),
        (tx.clone().reserve_owned().await?, probe(RECOVERY_PROBE, 5)),
    )?;
    let mut sources = Vec::new();
    for (ip, asn) in [(SOURCE, 65_000), (PROBE_SOURCE, 65_002)] {
        let (sender, rx) = mpsc::channel(8);
        tx.send(source_up(ip, asn, sender)).await?;
        sources.push(rx);
    }
    let mut clients = Vec::with_capacity(peers);
    for i in 0..peers {
        let (sender, rx) = mpsc::channel(2);
        for message in fleet.take_registration(i, sender)? {
            tx.send(message).await?;
        }
        clients.push(Client {
            rx,
            session: fleet.writer(i),
            ledger: GroupedWire::new(rows),
        });
    }
    barrier(&tx).await?;
    let mut group = None;
    for &ip in &ips {
        let member = crate::peer_group(&tx, IpAddr::V4(ip)).await?;
        ensure!(
            member.starts_with("group:") && group.as_ref().is_none_or(|g| g == &member),
            "client {ip} did not join common update group: {member}"
        );
        group = Some(member);
    }
    forward(&mut clients).await?;
    // This real Loc-RIB route exercises the shared deny rule. Any export is
    // rejected as an unexpected key by both independent receiver ledgers.
    let base = attributes(SOURCE, 1);
    tx.send(update(SOURCE, vec![row(DENIED, SOURCE, &base)], vec![]))
        .await?;
    barrier(&tx).await?;
    verify_winner(&tx, DENIED, SOURCE).await?;
    for begin in (0..rows).step_by(CHUNK) {
        let seed = (begin..rows.min(begin + CHUNK))
            .map(|i| row(seed_ip(i), SOURCE, &base))
            .collect();
        tx.send(update(SOURCE, seed, vec![]))
            .await
            .with_context(|| format!("seed chunk {begin} send"))?;
        barrier(&tx)
            .await
            .with_context(|| format!("seed chunk {begin} barrier"))?;
        forward(&mut clients)
            .await
            .with_context(|| format!("seed chunk {begin} forward"))?;
    }
    check(&clients, Phase::Seed)?;
    fleet.verify_seed().await?;
    ensure!(
        dirty(&tx).await? == 0,
        "receivers already dirty before fill"
    );
    // Both slots hold real successful changes to one installed route. The
    // following withdrawn route is a different key, so the missed duty is
    // distinguishable after recovery.
    for version in [2, 3] {
        tx.send(update(
            SOURCE,
            vec![row(seed_ip(1), SOURCE, &attributes(SOURCE, version))],
            vec![],
        ))
        .await?;
        barrier(&tx).await?;
    }
    let full = clients
        .iter()
        .filter(|c| c.rx.len() == 2 && c.rx.capacity() == 0)
        .count();
    ensure!(
        full == peers && dirty(&tx).await? == 0,
        "target requires every client newly full and clean: {full}/{peers} full"
    );
    let trigger = update(
        SOURCE,
        vec![row(TRIGGER, SOURCE, &attributes(SOURCE, 3))],
        vec![(host(seed_ip(0)), 0)],
    );
    // The actor runs on its own thread and may enter the pass at once.
    clocks.trigger();
    tx.try_send(trigger)?;
    // This scalar FIFO fence closes the trigger window before the probe.
    // The pass observer samples the dirty count at completion inside the
    // actor; no receiver scan is interposed before the probe dispatches.
    barrier(&tx).await?;
    let refused = clocks.first_refused()?;
    let refusals = clocks.refusals();
    if let Some(first) = refusals.first() {
        anyhow::bail!(
            "{} of {peers} captures refused by the recovery ledger; first: {first}",
            refusals.len()
        );
    }
    ensure!(
        refused == peers,
        "first refusal left {refused}/{peers} dirty"
    );
    verify_winner(&tx, PROBE, PROBE_SOURCE).await?;
    clocks.winner(0);
    // Hold the dirty period until the actor's own retry has run against a
    // still-full receiver, so that work is in the dirty phase's polls.
    let deadline = tokio::time::Instant::now() + DIRTY_RETRY_TIMEOUT;
    while clocks.refused_slices() == 0 {
        ensure!(
            tokio::time::Instant::now() < deadline,
            "no resync tick retried a full receiver during the dirty period"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    // Each queue is FIFO: both preexisting envelopes precede any recovery
    // send the actor makes once the first slot is free.
    let mut filled = Vec::with_capacity(peers);
    for client in &mut clients {
        let a = client.rx.try_recv()?;
        let b = client.rx.try_recv()?;
        client.ledger.apply(&a).context(WireFailure)?;
        client.ledger.apply(&b).context(WireFailure)?;
        filled.push((a, b));
    }
    check(&clients, Phase::Fill)?;
    for (i, (client, (a, b))) in clients.iter().zip(filled).enumerate() {
        for envelope in [a, b] {
            client
                .session
                .send(envelope)
                .await
                .context(WireFailure)
                .with_context(|| format!("transport writer closed at receiver {i}"))?;
        }
    }
    let mut recovery_winner = false;
    loop {
        forward(&mut clients).await?;
        // The query is behind the probe on the primary FIFO.
        if !recovery_winner && clocks.recovery_probe_admitted() {
            verify_winner(&tx, RECOVERY_PROBE, PROBE_SOURCE).await?;
            clocks.winner(1);
            recovery_winner = true;
        }
        if recovery_winner && dirty(&tx).await? == 0 {
            // The barrier is behind the probe's own pass and its sends.
            barrier(&tx).await?;
            forward(&mut clients).await?;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    check(&clients, Phase::Final)?;
    let transport = fleet.finish().await?;
    barrier(&tx).await?;
    // The actor returns once its primary lane closes. Its last poll drops the
    // RIB, and the receipt is read only after that poll has been recorded.
    drop(tx);
    drop(sources);
    actor
        .await
        .context("RIB actor thread ended without returning")?;
    let mut receipt = clocks.receipt()?;
    let fields = json!({
        "cell":"grouped-old-capture","peers":peers,"rows":rows,"established_group_members":peers,
        "full_receivers_before_trigger":full,"first_refused_receivers":refused,
        "reset_count":transport["resets"],"wire_exact_receivers":transport["wire_exact_receivers"],"transport":transport,
        "hold_time_secs":HOLD_TIME_SECS,
        "session_runtime_max_stall_ns":stall.max_stall_ns()
    });
    receipt
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn recv_winner(
        rx: &mut mpsc::Receiver<RibUpdate>,
    ) -> Option<
        oneshot::Sender<
            Result<
                rustbgpd_rib::update::ExactBestRoutes,
                rustbgpd_rib::update::DataplaneExactQueryError,
            >,
        >,
    > {
        match rx.recv().await? {
            RibUpdate::QueryBestRoutesExact { reply, .. } => Some(reply),
            _ => None,
        }
    }

    #[tokio::test]
    async fn winner_query_names_a_dropped_reply() {
        let (tx, mut rx) = mpsc::channel::<RibUpdate>(1);
        let task = tokio::spawn(async move {
            if let Some(reply) = recv_winner(&mut rx).await {
                drop(reply);
            }
        });
        let error = verify_winner_with_timeout(&tx, DENIED, SOURCE, Duration::from_secs(2))
            .await
            .unwrap_err();
        task.await.unwrap();
        let message = format!("{error:#}");
        assert!(message.contains("winner query"), "{message}");
        assert!(message.contains("reply dropped"), "{message}");
        assert!(
            message.contains("elapsed") || message.contains("after"),
            "{message}"
        );
        assert_eq!(cell_verdict(&error, Duration::ZERO).0, "harness_invalid");
    }

    #[tokio::test]
    async fn winner_query_names_an_elapsed_deadline() {
        let (tx, mut rx) = mpsc::channel::<RibUpdate>(1);
        let task = tokio::spawn(async move {
            // Hold the reply past the harness deadline.
            let held = recv_winner(&mut rx).await;
            tokio::time::sleep(Duration::from_secs(1)).await;
            drop(held);
        });
        let error = verify_winner_with_timeout(&tx, DENIED, SOURCE, Duration::from_millis(50))
            .await
            .unwrap_err();
        task.abort();
        let message = format!("{error:#}");
        assert!(message.contains("winner query"), "{message}");
        assert!(message.contains("no reply within"), "{message}");
        assert!(message.contains("elapsed"), "{message}");
        assert_eq!(cell_verdict(&error, Duration::ZERO).0, "harness_invalid");
    }

    #[test]
    fn stall_watch_sees_a_ticker_that_has_not_run_since_the_stall() {
        let watch = StallWatch::new();
        watch
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .last = Instant::now() - Duration::from_secs(3);
        assert!(stalled(&watch) >= Duration::from_secs(2));
    }
}
