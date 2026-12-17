//! Controlled actual-socket recovery workload; the Python runner owns policy
//! changes and observes the daemon. Nothing here declares a dirty/marker witness.

use super::{
    Afi, Arc, Args, AtomicBool, Client, Duration, Message, MpUnreachNlri, Ordering, Path,
    PathAttribute, Safi, Shape, UpdateMessage, announce_window, check, churn, converge, converged,
    finish, send_all,
};
use std::io::{BufWriter, Write};
use tokio::io::{AsyncBufReadExt, BufReader};

/// Raw UPDATE bytes, with BGP framing; bounded independently for each receiver.
pub(super) struct WireCapture {
    output: BufWriter<std::fs::File>,
    bytes: u64,
}

impl WireCapture {
    pub(super) fn new(directory: &Path, peer: u32) -> std::io::Result<Self> {
        Ok(Self {
            output: BufWriter::new(std::fs::File::create_new(
                directory.join(format!("peer-{peer}.bgp")),
            )?),
            bytes: 0,
        })
    }

    pub(super) fn update(&mut self, update: &UpdateMessage) -> anyhow::Result<()> {
        let bytes = rustbgpd_wire::encode_message(&Message::Update(update.clone()))?;
        self.bytes += u64::try_from(bytes.len())?;
        anyhow::ensure!(
            self.bytes <= 128 * 1024 * 1024,
            "receiver wire capture exceeded 128 MiB"
        );
        self.output.write_all(&bytes)?;
        Ok(())
    }

    fn position(&mut self) -> std::io::Result<u64> {
        self.output.flush()?;
        Ok(self.bytes)
    }
}

fn boundary(name: &str, clients: &[Client]) -> anyhow::Result<serde_json::Value> {
    // One lock per receiver covers both readings: an End-of-RIB processed
    // between them would be counted but absent from the capture prefix.
    let (offsets, eors): (Vec<_>, Vec<_>) = clients
        .iter()
        .map(|client| {
            let mut view = client
                .view
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let offset = view
                .capture
                .as_mut()
                .ok_or_else(|| anyhow::anyhow!("missing wire capture"))?
                .position()?;
            anyhow::Ok((offset, view.eors))
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .unzip();
    Ok(serde_json::json!({"boundary": name, "offsets": offsets,
                         "eors": eors,
                         "shifts": clients.iter().map(|client| client.shifts).collect::<Vec<_>>()}))
}

fn policies_match(clients: &[Client], generation: &str) -> bool {
    clients.iter().all(|client| {
        let view = client
            .view
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let expected = if client.index == 1 || (client.index >= 2 && generation == "b") {
            2000
        } else {
            1000
        };
        view.qualification_communities
            .as_ref()
            .is_some_and(|communities| {
                communities.iter().enumerate().all(|(bit, value)| {
                    view.watched.contains(&bit) || !view.has(bit) || *value == expected
                })
            })
    })
}

fn eors(clients: &[Client]) -> Vec<u64> {
    clients
        .iter()
        .map(|client| {
            client
                .view
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .eors
        })
        .collect()
}

async fn drained(clients: &mut [Client]) -> anyhow::Result<()> {
    for client in clients {
        client
            .io_control
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("missing I/O controller"))?
            .drain_writes(client.submitted_messages)
            .await?;
    }
    Ok(())
}

async fn pause(clients: &mut [Client], paused: bool) -> anyhow::Result<()> {
    for client in clients {
        client
            .io_control
            .as_mut()
            .ok_or_else(|| anyhow::anyhow!("missing I/O controller"))?
            .set_reads_paused(paused)
            .await?;
    }
    Ok(())
}

async fn source_barrier(clients: &mut [Client]) -> anyhow::Result<()> {
    let marker = Message::Update(UpdateMessage::build(
        &[],
        &[],
        &[PathAttribute::MpUnreachNlri(Box::new(MpUnreachNlri {
            afi: Afi::L2Vpn,
            safi: Safi::Evpn,
            withdrawn: vec![],
            flowspec_withdrawn: vec![],
            evpn_withdrawn: vec![],
            bgpls_withdrawn: vec![],
            vpn_withdrawn: vec![],
            labeled_withdrawn: vec![],
            rtc_withdrawn: vec![],
            vpn_flowspec_withdrawn: vec![],
        }))],
        true,
        false,
        rustbgpd_wire::Ipv4UnicastMode::Body,
    ));
    for client in &mut *clients {
        send_all(client, vec![marker.clone()]).await?;
    }
    drained(clients).await
}

async fn churn_round(
    shape: Shape,
    clients: &mut [Client],
    overlap: bool,
) -> anyhow::Result<(u64, u128, u128)> {
    let started = super::wall_us();
    let mut events = 0;
    let count = clients.len();
    for (index, client) in clients.iter_mut().enumerate() {
        events += churn(shape, client).await?;
        if overlap {
            drained(std::slice::from_mut(client)).await?;
            if index + 1 < count {
                // Keep a bounded incremental sequence observable at 20 Hz.
                // Recovery timing starts only after the later resume fence.
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
    }
    drained(clients).await?;
    Ok((events, started, super::wall_us()))
}

async fn wait_until(
    cap: Duration,
    lost: &AtomicBool,
    ready: impl Fn() -> bool,
) -> anyhow::Result<()> {
    tokio::time::timeout(cap, async {
        while !ready() {
            anyhow::ensure!(
                !lost.load(Ordering::SeqCst),
                "receiver session lost while waiting"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        anyhow::Ok(())
    })
    .await??;
    Ok(())
}

async fn received_refresh(
    clients: &[Client],
    before: &[u64],
    lost: &AtomicBool,
    cap: Duration,
) -> anyhow::Result<()> {
    wait_until(cap, lost, || {
        eors(clients)
            .iter()
            .zip(before)
            .all(|(after, prior)| after > prior)
    })
    .await
}

async fn settle_clients(
    shape: Shape,
    clients: &[Client],
    lost: &Arc<AtomicBool>,
    cap: Duration,
    refresh_before: Option<&[u64]>,
) -> anyhow::Result<()> {
    let started = std::time::Instant::now();
    let (ok, result, _) = converge(shape, clients, lost, cap).await?;
    anyhow::ensure!(
        ok,
        "controlled inventory did not converge: invalid={} parse_errors={} self_reflected={}",
        result.invalid,
        result.parse_errors,
        result.self_reflected
    );
    if let Some(before) = refresh_before {
        received_refresh(clients, before, lost, cap.saturating_sub(started.elapsed())).await?;
    }
    Ok(())
}

/// A receiver whose probe events stop for this long has applied every earlier
/// cycle; real receivers apply one message in well under this.
const PROBE_QUIET: Duration = Duration::from_millis(200);

/// Primary-lane probe: client 0 announces one Type 5 route from the unused
/// half of its pool, the cycle waits until client 1 holds it, then withdraws
/// it and waits until no receiver holds it. Only clients 0 and 1 keep their
/// export policy across the controlled reloads, so neither end moves.
///
/// The final cycle, after the stop request, uses a second pool slot as its
/// marker and waits until every receiver holds and then drops that one. A
/// receiver delivers in order, so once it holds the marker every earlier
/// probe event has reached it; a stale pair of the ordinary probe route can
/// never satisfy that wait.
struct Probe {
    stop: Arc<AtomicBool>,
    views: Vec<Arc<std::sync::Mutex<super::View>>>,
    task: tokio::task::JoinHandle<anyhow::Result<(Vec<serde_json::Value>, u64)>>,
}

/// Pool slots of the probe route and of the final cycle's marker.
fn probe_slots(shape: Shape) -> [u32; 2] {
    [shape.pool5() - 1, shape.pool5() - 2]
}

impl Probe {
    #[expect(
        clippy::too_many_lines,
        reason = "the probe train keeps its ordinary and final-marker cycles in one task"
    )]
    fn start(
        shape: Shape,
        clients: &[Client],
        lost: &Arc<AtomicBool>,
        cap: Duration,
    ) -> anyhow::Result<Self> {
        let slots = probe_slots(shape);
        anyhow::ensure!(
            clients.len() >= 2
                && shape.type5 >= 2
                && !shape
                    .window5(clients[0].shifts)
                    .any(|live| slots.contains(&live)),
            "probe routes overlap the source's live window"
        );
        let tx = clients[0]
            .tx
            .clone()
            .ok_or_else(|| anyhow::anyhow!("probe source has no session"))?;
        let views: Vec<_> = clients[1..]
            .iter()
            .map(|client| client.view.clone())
            .collect();
        let bits = slots.map(|slot| (shape.pool2() + slot) as usize);
        for view in &views {
            view.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .watched = bits.to_vec();
        }
        let routes = slots.map(|slot| super::type5_route(0, slot));
        let (stop, lost) = (Arc::new(AtomicBool::new(false)), lost.clone());
        let (stopping, task_views) = (stop.clone(), views.clone());
        let task = tokio::spawn(async move {
            let views = task_views;
            let holds = |view: &Arc<std::sync::Mutex<super::View>>, bit: usize| {
                view.lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                    .has(bit)
            };
            let (mut samples, mut messages) = (Vec::new(), 0_u64);
            // One more cycle after the stop request, so the train always
            // ends after the caller's closing witness.
            let mut final_cycle = false;
            while !final_cycle {
                final_cycle = stopping.load(Ordering::SeqCst);
                let which = usize::from(final_cycle);
                let (route, bit) = (&routes[which], bits[which]);
                if final_cycle {
                    // Defence in depth for the marker: let earlier cycles
                    // land first, so no probe event arrives for one quiet
                    // period and no receiver holds either route.
                    let events = || -> Vec<u64> {
                        views
                            .iter()
                            .map(|view| {
                                view.lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner)
                                    .watched_events
                            })
                            .collect()
                    };
                    let quiet = tokio::time::timeout(cap, async {
                        loop {
                            let before = events();
                            tokio::time::sleep(PROBE_QUIET).await;
                            if events() == before
                                && !views
                                    .iter()
                                    .any(|view| bits.iter().any(|&b| holds(view, b)))
                            {
                                break;
                            }
                        }
                    })
                    .await;
                    if quiet.is_err() {
                        samples.push(
                            serde_json::json!({"sent_us": super::wall_us(), "seen_us": null,
                                                        "withdrawn": false, "every_receiver": false,
                                                        "quiet": false}),
                        );
                        break;
                    }
                }
                let sent = super::wall_us();
                tx.send(super::build_update(0, vec![route.clone()], vec![]))
                    .await
                    .map_err(|_| anyhow::anyhow!("probe source writer closed"))?;
                let seen = wait_until(cap, &lost, || holds(&views[0], bit))
                    .await
                    .ok()
                    .map(|()| super::wall_us());
                let every = if final_cycle && seen.is_some() {
                    Some(
                        wait_until(cap, &lost, || views.iter().all(|view| holds(view, bit)))
                            .await
                            .is_ok(),
                    )
                } else {
                    None
                };
                tx.send(super::build_update(0, vec![], vec![route.clone()]))
                    .await
                    .map_err(|_| anyhow::anyhow!("probe source writer closed"))?;
                messages += 2;
                let withdrawn = wait_until(cap, &lost, || {
                    !views
                        .iter()
                        .any(|view| bits.iter().any(|&b| holds(view, b)))
                })
                .await
                .is_ok();
                samples.push(serde_json::json!({"sent_us": sent, "seen_us": seen,
                                                "withdrawn": withdrawn, "every_receiver": every}));
                if seen.is_none() || !withdrawn {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Ok((samples, messages))
        });
        Ok(Self { stop, views, task })
    }

    async fn finish(self, source: &mut Client) -> anyhow::Result<serde_json::Value> {
        self.stop.store(true, Ordering::SeqCst);
        let (samples, messages) = self.task.await??;
        // The writer counts probe messages too; later drains must wait for them.
        source.submitted_messages += messages;
        // The slots are ordinary fixture routes once churn moves the window.
        for view in &self.views {
            view.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .watched
                .clear();
        }
        Ok(serde_json::json!({"samples": samples}))
    }

    async fn abort_and_settle(self) -> anyhow::Result<()> {
        self.stop.store(true, Ordering::SeqCst);
        self.task.abort();
        let res = match self.task.await {
            Ok(Ok(_)) => Ok(()),
            Ok(Err(error)) => Err(error),
            Err(error) if error.is_cancelled() => Ok(()),
            Err(error) => Err(anyhow::anyhow!("qualification probe task failed: {error}")),
        };
        for view in &self.views {
            view.lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .watched
                .clear();
        }
        res
    }
}

/// Commands are acknowledged after actual work, never merely queue admission.
/// `connected` precedes all route injection so the runner can prove both groups
/// exist before the bench constructor's initial-registration window closes.
pub(super) async fn run(
    args: &Args,
    shape: Shape,
    clients: &mut [Client],
    lost: &Arc<AtomicBool>,
) -> anyhow::Result<()> {
    let mut probe: Option<(String, Probe)> = None;
    let outcome = run_commands(args, shape, clients, lost, &mut probe).await;
    let probe_cleanup = if let Some((_, running)) = probe.take() {
        running.abort_and_settle().await
    } else {
        Ok(())
    };
    match (outcome, probe_cleanup) {
        (Ok(()), Ok(())) => Ok(()),
        (Err(err), Ok(())) | (Ok(()), Err(err)) => Err(err),
        (Err(err), Err(probe_err)) => Err(anyhow::anyhow!(
            "{err}; probe settlement also failed: {probe_err}"
        )),
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "the controlled workload keeps command-state guards and acknowledgements in one dispatcher"
)]
async fn run_commands(
    args: &Args,
    shape: Shape,
    clients: &mut [Client],
    lost: &Arc<AtomicBool>,
    probe: &mut Option<(String, Probe)>,
) -> anyhow::Result<()> {
    let mut input = BufReader::new(tokio::io::stdin()).lines();
    let (mut loaded, mut paused, mut rounds) = (false, false, 0_u32);
    let mut refresh_before = None;
    let mut input_barrier_generation = 0_u64;
    println!(
        "evpn_control {}",
        serde_json::json!({"command": "connected", "clients": shape.clients})
    );
    loop {
        let command = tokio::time::timeout(Duration::from_secs(300), input.next_line())
            .await??
            .ok_or_else(|| anyhow::anyhow!("qualification controller closed before finish"))?;
        anyhow::ensure!(
            !lost.load(Ordering::SeqCst),
            "qualification lost a receiver session"
        );
        let fields: Vec<_> = command.split_whitespace().collect();
        let result = match fields.as_slice() {
            ["load"] if !loaded => {
                for client in &mut *clients {
                    announce_window(shape, client).await?;
                }
                drained(clients).await?;
                settle_clients(
                    shape,
                    clients,
                    lost,
                    Duration::from_secs(args.initial_cap_secs),
                    None,
                )
                .await?;
                loaded = true;
                boundary("loaded", clients)?
            }
            ["pause"] if loaded && !paused => {
                pause(clients, true).await?;
                paused = true;
                serde_json::json!({"socket_read_acks": clients.len()})
            }
            [kind @ ("churn" | "churn-overlap")] if loaded => {
                let (events, started, drained_at) =
                    churn_round(shape, clients, *kind == "churn-overlap").await?;
                rounds += 1;
                serde_json::json!({"round": rounds, "events": events, "writers_drained": clients.len(),
                                  "write_started_us": started, "writers_drained_us": drained_at})
            }
            ["source-barrier"] if loaded => {
                source_barrier(clients).await?;
                input_barrier_generation += 1;
                serde_json::json!({"input_barrier_generation": input_barrier_generation,
                                  "writers_drained": clients.len()})
            }
            ["refresh"] if loaded => {
                refresh_before = Some(eors(clients));
                for client in &mut *clients {
                    send_all(
                        client,
                        vec![Message::RouteRefresh(
                            rustbgpd_wire::RouteRefreshMessage::new(Afi::L2Vpn, Safi::Evpn),
                        )],
                    )
                    .await?;
                }
                drained(clients).await?;
                serde_json::json!({"refreshes": clients.len(), "writers_drained": clients.len(),
                                  "eor_baseline": refresh_before})
            }
            ["refresh-settle"] if loaded && !paused => {
                let before = refresh_before
                    .as_ref()
                    .ok_or_else(|| anyhow::anyhow!("refresh not issued"))?;
                received_refresh(
                    clients,
                    before,
                    lost,
                    Duration::from_secs(args.converge_cap_secs),
                )
                .await?;
                boundary("refresh", clients)?
            }
            ["probe-start", generation @ ("a" | "b")] if loaded && !paused && probe.is_none() => {
                let cap = Duration::from_secs(args.converge_cap_secs);
                *probe = Some((
                    (*generation).to_string(),
                    Probe::start(shape, clients, lost, cap)?,
                ));
                serde_json::json!({"probe": generation})
            }
            ["probe-stop", generation]
                if probe
                    .as_ref()
                    .is_some_and(|(started, _)| started == generation) =>
            {
                let (_, running) = probe.take().expect("checked above");
                running.finish(&mut clients[0]).await?
            }
            ["policy", generation @ ("a" | "b")] if loaded && !paused => {
                wait_until(Duration::from_secs(args.converge_cap_secs), lost, || {
                    policies_match(clients, generation)
                })
                .await?;
                anyhow::ensure!(
                    converged(&check(shape, clients), shape),
                    "regroup changed route inventory"
                );
                boundary(&format!("regroup-{generation}"), clients)?
            }
            ["resume"] if loaded && paused => {
                pause(clients, false).await?;
                paused = false;
                serde_json::json!({"socket_read_acks": clients.len()})
            }
            ["settle"] if loaded && !paused => {
                settle_clients(
                    shape,
                    clients,
                    lost,
                    Duration::from_secs(args.converge_cap_secs),
                    refresh_before.as_deref(),
                )
                .await?;
                boundary("settled", clients)?
            }
            ["mark", name] if loaded => boundary(name, clients)?,
            ["finish"] if loaded && !paused && probe.is_none() => {
                let result = boundary("finished", clients)?;
                anyhow::ensure!(
                    converged(&check(shape, clients), shape),
                    "final inventory changed"
                );
                finish(args, shape, clients).await?;
                println!(
                    "evpn_control {}",
                    serde_json::json!({"command": "finish", "result": result})
                );
                return Ok(());
            }
            _ => anyhow::bail!("invalid qualification command or state: {command}"),
        };
        println!(
            "evpn_control {}",
            serde_json::json!({"command": command, "result": result})
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Mutex, View, build_update, type2_route};
    use rustbgpd_wire::attribute::PathAttribute;

    #[test]
    fn policy_completion_checks_every_live_key_and_preserves_anchors() {
        let shape = Shape {
            clients: 3,
            type2: 1,
            type5: 1,
            shift2: 1,
            shift5: 1,
        };
        let clients: Vec<_> = (0..shape.clients)
            .map(|index| {
                let mut view = View::new(shape);
                view.qualification_communities =
                    Some(vec![0; shape.clients as usize * shape.block()]);
                for origin in 0..shape.clients {
                    if origin != index {
                        view.apply(index, shape, &type2_route(origin, 0), true);
                        view.qualification_communities.as_mut().unwrap()
                            [origin as usize * shape.block()] =
                            if index == 1 { 2000 } else { 1000 };
                    }
                }
                Client {
                    index,
                    tx: None,
                    view: Arc::new(Mutex::new(view)),
                    up: Arc::new(AtomicBool::new(true)),
                    expect_down: Arc::new(AtomicBool::new(false)),
                    shifts: 0,
                    io_control: None,
                    submitted_messages: 0,
                    tasks: Vec::new(),
                }
            })
            .collect();
        assert!(policies_match(&clients, "a"));
        assert!(!policies_match(&clients, "b"));
        {
            let mut view = clients[2].view.lock().unwrap();
            view.qualification_communities.as_mut().unwrap()[0] = 2000;
        }
        assert!(
            !policies_match(&clients, "b"),
            "one updated route must not complete regroup"
        );
        {
            let mut view = clients[2].view.lock().unwrap();
            view.qualification_communities.as_mut().unwrap()[shape.block()] = 2000;
        }
        assert!(policies_match(&clients, "b"));
        assert!(!policies_match(&clients, "a"));

        // A running probe's route is outside the compared inventory: its
        // community and its presence block neither policy nor convergence.
        let slot = probe_slots(shape)[0];
        let bit = (shape.pool2() + slot) as usize;
        let expected_live = clients[2].view.lock().unwrap().live;
        {
            let mut view = clients[2].view.lock().unwrap();
            view.apply(2, shape, &crate::type5_route(0, slot), true);
            view.qualification_communities.as_mut().unwrap()[bit] = 1000;
        }
        assert!(
            !policies_match(&clients, "b"),
            "an unwatched stray route blocks"
        );
        assert!(!converged_live(shape, &clients[2], expected_live));
        clients[2].view.lock().unwrap().watched = probe_slots(shape)
            .map(|slot| (shape.pool2() + slot) as usize)
            .to_vec();
        assert!(policies_match(&clients, "b"));
        assert!(converged_live(shape, &clients[2], expected_live));
    }

    /// The live count `check` compares for one receiver.
    fn converged_live(shape: Shape, client: &Client, expected: u64) -> bool {
        let result = crate::check(shape, std::slice::from_ref(client));
        result.min_live == expected
    }

    fn probe_clients(shape: Shape) -> (Vec<Client>, tokio::sync::mpsc::Receiver<Message>) {
        let (tx, rx) = tokio::sync::mpsc::channel(16);
        let clients = (0..shape.clients)
            .map(|index| Client {
                index,
                tx: (index == 0).then(|| tx.clone()),
                view: Arc::new(Mutex::new(View::new(shape))),
                up: Arc::new(AtomicBool::new(true)),
                expect_down: Arc::new(AtomicBool::new(false)),
                shifts: 0,
                io_control: None,
                submitted_messages: 0,
                tasks: Vec::new(),
            })
            .collect();
        (clients, rx)
    }

    /// A reflector that delivers every probe UPDATE to each receiver through
    /// its own FIFO queue, `delays[r]` late per message; returns per-receiver
    /// counts of applied withdrawals.
    fn delayed_reflector(
        shape: Shape,
        mut rx: tokio::sync::mpsc::Receiver<Message>,
        views: Vec<Arc<Mutex<View>>>,
        delays: Vec<Duration>,
    ) -> Vec<Arc<std::sync::atomic::AtomicU64>> {
        let withdrawn: Vec<_> = views
            .iter()
            .map(|_| Arc::new(std::sync::atomic::AtomicU64::new(0)))
            .collect();
        let queues: Vec<_> = views
            .into_iter()
            .zip(delays)
            .zip(withdrawn.clone())
            .enumerate()
            .map(|(index, ((view, delay), count))| {
                let (tx, mut queue) = tokio::sync::mpsc::unbounded_channel::<Message>();
                let me = u32::try_from(index).unwrap() + 1;
                tokio::spawn(async move {
                    while let Some(Message::Update(update)) = queue.recv().await {
                        tokio::time::sleep(delay).await;
                        let parsed = update.parse(true, false, &[]).unwrap();
                        for attribute in &parsed.attributes {
                            let (routes, present) = match attribute {
                                PathAttribute::MpReachNlri(mp) => (&mp.evpn_announced, true),
                                PathAttribute::MpUnreachNlri(mp) => (&mp.evpn_withdrawn, false),
                                _ => continue,
                            };
                            for route in routes {
                                view.lock().unwrap().apply(me, shape, route, present);
                            }
                            if !present {
                                count.fetch_add(1, Ordering::SeqCst);
                            }
                        }
                    }
                });
                tx
            })
            .collect::<Vec<_>>();
        tokio::spawn(async move {
            while let Some(message) = rx.recv().await {
                for queue in &queues {
                    queue.send(message.clone()).unwrap();
                }
            }
        });
        withdrawn
    }

    #[tokio::test]
    async fn probe_records_arrival_and_withdrawal_and_marks_a_lost_route_unseen() {
        let shape = Shape {
            clients: 4,
            type2: 2,
            type5: 2,
            shift2: 1,
            shift5: 1,
        };
        let lost = Arc::new(AtomicBool::new(false));
        // Receiver 1 is prompt; the others lag independently, so non-final
        // cycles can end before they apply them. Receiver 3 stalls longer
        // than the quiet period on every message, so a stale ordinary pair
        // can still be queued when the quiet wait passes.
        let (mut clients, rx) = probe_clients(shape);
        let views: Vec<_> = clients[1..].iter().map(|c| c.view.clone()).collect();
        let withdrawn = delayed_reflector(
            shape,
            rx,
            views.clone(),
            vec![
                Duration::ZERO,
                Duration::from_millis(30),
                PROBE_QUIET * 5 / 2,
            ],
        );
        let probe = Probe::start(shape, &clients, &lost, Duration::from_secs(5)).unwrap();
        tokio::time::sleep(Duration::from_millis(120)).await;
        let result = probe.finish(&mut clients[0]).await.unwrap();
        let samples = result["samples"].as_array().unwrap();
        assert!(samples.len() >= 2, "{result}");
        for sample in samples {
            assert!(sample["seen_us"].as_u64().unwrap() >= sample["sent_us"].as_u64().unwrap());
            assert_eq!(sample["withdrawn"], true);
        }
        assert_eq!(samples.last().unwrap()["every_receiver"], true);
        assert!(
            samples[..samples.len() - 1]
                .iter()
                .all(|sample| sample["every_receiver"].is_null())
        );
        // At the acknowledgement every receiver has applied every cycle, the
        // slowest included: nothing is left to arrive after it.
        for (receiver, count) in withdrawn.iter().enumerate() {
            assert_eq!(
                count.load(Ordering::SeqCst),
                samples.len() as u64,
                "receiver {} applied every withdrawal before the acknowledgement",
                receiver + 1
            );
        }
        for view in &views {
            let view = view.lock().unwrap();
            for slot in probe_slots(shape) {
                assert!(!view.has((shape.pool2() + slot) as usize));
            }
            assert!(view.watched.is_empty(), "finish releases the probe slots");
        }
        assert_eq!(clients[0].submitted_messages, 2 * samples.len() as u64);

        // Nothing delivers the probe: the sample records it unseen and ends the train.
        let (mut clients, _rx) = probe_clients(shape);
        let probe = Probe::start(shape, &clients, &lost, Duration::from_millis(50)).unwrap();
        let result = probe.finish(&mut clients[0]).await.unwrap();
        let samples = result["samples"].as_array().unwrap();
        assert_eq!(samples.len(), 1);
        assert!(samples[0]["seen_us"].is_null());
    }

    #[test]
    fn wire_capture_preserves_original_update_attribute_bytes() {
        let directory =
            std::env::temp_dir().join(format!("evpn-wire-capture-{}", std::process::id()));
        std::fs::create_dir(&directory).unwrap();
        let mut capture = WireCapture::new(&directory, 0).unwrap();
        let Message::Update(update) = build_update(1, vec![type2_route(1, 3)], vec![]) else {
            unreachable!();
        };
        capture.update(&update).unwrap();
        let expected = rustbgpd_wire::encode_message(&Message::Update(update)).unwrap();
        assert_eq!(
            capture.position().unwrap(),
            u64::try_from(expected.len()).unwrap()
        );
        assert_eq!(
            std::fs::read(directory.join("peer-0.bgp")).unwrap(),
            expected
        );
        drop(capture);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
