//! All checkpoints observe the same receiver tables. In particular, do not
//! clear a table at refresh, or restore a source before checking its EOR sweep.
use super::{
    Afi, Arc, Args, AtomicBool, Client, Duration, EvpnRoute, Instant, Message, MpUnreachNlri,
    MplsLabel, Ordering, PathAttribute, PeerConfig, Safi, Shape, TcpStream, UpdateMessage,
    announce_window, cease, cease_subcode, check, check_state, churn, connect_with_table,
    converged, fetch_metrics, fixtures, inventory, issue_reload, refresh, secondary, send_all,
    settle_reload, source_addr, transaction, type2_route, type5_route, updates, wait_down, wall_us,
};
use fixtures::Stage;
use inventory::State;
use rustbgpd_wire::capability::{Capability, GracefulRestartFamily, LlgrFamily};
use std::{collections::HashSet, ops::Range};
use tokio::time::{sleep, sleep_until, timeout};

#[derive(Clone, Copy, Debug, PartialEq, Eq, clap::ValueEnum)]
pub(super) enum Fault {
    Withdrawal,
    Stale,
    Mobility,
    Attribute,
    Missing,
    Early,
}

/// Clients that request a refresh during churn: plain, enhanced, and enhanced
/// from the client that has stopped reading.
const REFRESHING: [usize; 3] = [4, 8, 10];

/// Clients that leave with a Cease and return to a full table: one that
/// takes every route, and one whose route targets limit it.
const CEASING: [usize; 2] = [6, 11];

fn families(i: u32) -> Vec<(Afi, Safi)> {
    let mut out = vec![(Afi::L2Vpn, Safi::Evpn)];
    if matches!(i, 6 | 7) {
        out.push((Afi::Ipv4, Safi::MplsVpn));
    }
    if i == 6 {
        out.push((Afi::Ipv4, Safi::RtConstrain));
    }
    out
}

pub(super) async fn open(
    stream: TcpStream,
    mut cfg: PeerConfig,
    i: u32,
    returning: bool,
) -> anyhow::Result<rustbgpd_evpn_load::PeerHandle> {
    cfg.families = families(i);
    let mut extra = vec![Capability::GracefulRestart {
        restart_state: returning && matches!(i, 1 | 2),
        notification: false,
        restart_time: if i == 1 { 30 } else { 3 },
        families: cfg
            .families
            .iter()
            .map(|&(afi, safi)| GracefulRestartFamily {
                afi,
                safi,
                forwarding_preserved: true,
            })
            .collect(),
    }];
    if i != 1 {
        extra.push(Capability::LongLivedGracefulRestart(
            cfg.families
                .iter()
                .map(|&(afi, safi)| LlgrFamily {
                    afi,
                    safi,
                    forwarding_preserved: true,
                    stale_time: 60,
                })
                .collect(),
        ));
    }
    if i != 4 {
        extra.push(Capability::EnhancedRouteRefresh);
    }
    let (handle, remote) =
        rustbgpd_evpn_load::establish_stream_with_capabilities(stream, cfg, extra).await?;
    let caps = &remote.capabilities;
    if !families(i).into_iter().all(|(afi,safi)| caps.contains(&Capability::MultiProtocol {afi,safi}))
        || !caps.contains(&Capability::RouteRefresh)
        || (i == 8 && !caps.contains(&Capability::EnhancedRouteRefresh))
        || !caps.iter().any(|c| matches!(c, Capability::GracefulRestart { families, .. } if families.iter().any(|f| f.safi == Safi::Evpn)))
        || (i == 2 && !caps.iter().any(|c| matches!(c, Capability::LongLivedGracefulRestart(f) if f.iter().any(|x| x.safi == Safi::Evpn)))) {
        handle.settle().await?;
        anyhow::bail!("client {i} missing capabilities: {caps:?}");
    }
    Ok(handle)
}

fn eor((afi, safi): (Afi, Safi)) -> Message {
    let end = MpUnreachNlri {
        afi,
        safi,
        withdrawn: vec![],
        flowspec_withdrawn: vec![],
        evpn_withdrawn: vec![],
        bgpls_withdrawn: vec![],
        vpn_withdrawn: vec![],
        labeled_withdrawn: vec![],
        rtc_withdrawn: vec![],
        vpn_flowspec_withdrawn: vec![],
    };
    Message::Update(UpdateMessage::build(
        &[],
        &[],
        &[PathAttribute::MpUnreachNlri(Box::new(end))],
        true,
        false,
        rustbgpd_wire::Ipv4UnicastMode::Body,
    ))
}

pub(super) fn healthy(clients: &[Client], lost: &AtomicBool) -> anyhow::Result<()> {
    anyhow::ensure!(!lost.load(Ordering::SeqCst), "unexpected session loss");
    for c in clients {
        let v = c.view.lock().unwrap();
        if let Some(error) = &v.tracking.as_ref().unwrap().error {
            anyhow::bail!("client {}: {error}", c.index);
        }
        anyhow::ensure!(
            v.invalid + v.self_reflected + v.parse_errors == 0,
            "client {}: invalid={} self_reflected={} parse_errors={}",
            c.index,
            v.invalid,
            v.self_reflected,
            v.parse_errors
        );
    }
    Ok(())
}

async fn until(
    cap: Duration,
    what: &str,
    mut ready: impl FnMut() -> anyhow::Result<bool>,
) -> anyhow::Result<()> {
    let start = Instant::now();
    while !ready()? {
        anyhow::ensure!(start.elapsed() < cap, "timeout waiting for {what}");
        sleep(Duration::from_millis(25)).await;
    }
    Ok(())
}

pub(super) async fn initialize(
    args: &Args,
    shape: Shape,
    clients: &mut [Client],
    lost: &AtomicBool,
) -> anyhow::Result<()> {
    send_all(
        &mut clients[6],
        vec![
            secondary::interest(true, 100),
            secondary::interest(true, 200),
        ],
    )
    .await?;
    for c in &mut *clients {
        send_all(c, families(c.index).into_iter().rev().map(eor).collect()).await?;
    }
    until(
        Duration::from_secs(args.initial_cap_secs),
        "initial empty tables",
        || {
            healthy(clients, lost)?;
            Ok(clients.iter().all(|c| {
                let v = c.view.lock().unwrap();
                v.eors == 1
                    && v.tracking
                        .as_ref()
                        .unwrap()
                        .exact(c.index, &State::default())
            }))
        },
    )
    .await?;
    for c in clients {
        announce_window(shape, c).await?;
    }
    Ok(())
}

struct Round<'a> {
    args: &'a Args,
    shape: Shape,
    clients: &'a mut [Client],
    lost: &'a Arc<AtomicBool>,
    n: u32,
    state: State,
}

impl Round<'_> {
    /// Name the keys that the next step may withdraw; `point` clears them.
    fn leaving(&self, keys: HashSet<usize>) {
        let keys = Arc::new(keys);
        for c in &*self.clients {
            let mut view = c.view.lock().unwrap();
            view.tracking.as_mut().unwrap().leaving = Arc::clone(&keys);
        }
    }

    /// Name the state that the next step ends in, before anything can change:
    /// the fixture routes in it must stay throughout.
    fn enter(&mut self, change: impl FnOnce(&mut State)) {
        change(&mut self.state);
        for c in &*self.clients {
            let mut view = c.view.lock().unwrap();
            view.tracking.as_mut().unwrap().keep(c.index, &self.state);
        }
    }

    /// Keys at these places in one source's current Type 2 and Type 5 windows.
    fn keys(&self, i: usize, type2: Range<u32>, type5: Range<u32>) -> Vec<usize> {
        let (shape, c) = (self.shape, &self.clients[i]);
        let base = c.index as usize * shape.block();
        let window2: Vec<_> = shape.window2(c.shifts).collect();
        let window5: Vec<_> = shape.window5(c.shifts).collect();
        let type2 = type2.map(|j| window2[j as usize]);
        let type5 = type5.map(|j| shape.pool2() + window5[j as usize]);
        type2.chain(type5).map(|k| base + k as usize).collect()
    }

    fn cap(&self) -> Duration {
        Duration::from_secs(self.args.converge_cap_secs)
    }

    async fn point(&self, step: &str, extra: &str) -> anyhow::Result<()> {
        self.point_since(step, Instant::now(), extra).await
    }

    /// `start` is when the step's own time limit began.
    async fn point_since(&self, step: &str, start: Instant, extra: &str) -> anyhow::Result<()> {
        loop {
            healthy(self.clients, self.lost)?;
            let result = check_state(self.shape, self.clients, &self.state);
            let elapsed = start.elapsed();
            if converged(&result, self.shape) && elapsed <= self.cap() {
                println!(
                    "evpn_step n={} step={step} receivers={} check_wall_us={} converge_ms={} {extra}",
                    self.n,
                    result.receivers,
                    result.wall_us,
                    elapsed.as_millis()
                );
                self.leaving(HashSet::new());
                return Ok(());
            }
            if elapsed >= self.cap() {
                for c in &*self.clients {
                    let v = c.view.lock().unwrap();
                    let t = v.tracking.as_ref().unwrap();
                    let expected = self.state.expected(self.shape, c.index);
                    if v.live != expected || !t.exact(c.index, &self.state) {
                        anyhow::bail!(
                            "{step}: client {} live={} expected={expected} {}",
                            c.index,
                            v.live,
                            t.difference(c.index, &self.state)
                        );
                    }
                }
                anyhow::bail!("{step}: membership mismatch or convergence cap reached");
            }
            sleep(Duration::from_millis(50)).await;
        }
    }

    async fn churn(&mut self) -> anyhow::Result<u64> {
        let shifts: Vec<_> = self.clients.iter().map(|c| c.shifts).collect();
        let started = Instant::now();
        let pace = Duration::from_secs(self.args.churn_secs);
        let mut events = 0;
        if self.args.plant == Some(Fault::Withdrawal) {
            let old = self.shape.window2(shifts[0]).next().unwrap();
            let mut view = self.clients[5].view.lock().unwrap();
            view.tracking.as_mut().unwrap().lose_withdrawal = Some(old as usize);
        }
        self.leaving(
            (0..self.clients.len())
                .flat_map(|i| self.keys(i, 0..self.shape.shift2, 0..self.shape.shift5))
                .collect(),
        );
        // Pause actual TCP reads, not just the parser behind a buffered reader.
        pause(&mut self.clients[10], true).await?;
        let paused = Instant::now();
        let mut slow = 0;
        for k in 0..self.shape.clients {
            sleep_until((started + pace * k / self.shape.clients).into()).await;
            if k == 1 {
                // The stopped reader's full table is what fills its socket.
                for i in REFRESHING {
                    let c = &mut self.clients[i];
                    c.view
                        .lock()
                        .unwrap()
                        .tracking
                        .as_mut()
                        .unwrap()
                        .refresh
                        .start(i != 4, self.shape, &shifts, c.index);
                    send_all(c, vec![refresh::request()]).await?;
                }
            }
            // Four pauses, spread over the whole churn at every client count.
            let phase = k * 8 / self.shape.clients;
            if k == 0 || phase != (k - 1) * 8 / self.shape.clients {
                pause(&mut self.clients[9], phase.is_multiple_of(2)).await?;
                slow += phase % 2;
            }
            events += churn(self.shape, &mut self.clients[k as usize]).await?;
        }
        let blocked = writer_bytes(self.args, self.clients[10].index).await?;
        let held = paused.elapsed().as_millis();
        pause(&mut self.clients[10], false).await?;
        let resumed = Instant::now();
        until(self.cap(), "refresh replies", || {
            healthy(self.clients, self.lost)?;
            Ok(REFRESHING.into_iter().all(|i| {
                let v = self.clients[i].view.lock().unwrap();
                v.tracking.as_ref().unwrap().refresh.complete()
                    && (i != 4 || v.eors == 1 + u64::from(self.n))
            }))
        })
        .await
        .map_err(|e| {
            anyhow::anyhow!(
                "{e}: {:?}",
                REFRESHING.map(|i| {
                    let v = self.clients[i].view.lock().unwrap();
                    (v.eors, v.tracking.as_ref().unwrap().refresh.evidence())
                })
            )
        })?;
        let refreshed = resumed.elapsed().as_millis();
        // One limit for both: the replies and the stopped reader's full table.
        self.point_since(
            "churn",
            resumed,
            &format!(
                "plain=1 enhanced=1 paused_ms={held} slow_cycles={slow} writer_bytes={blocked} refreshed_ms={refreshed}"
            ),
        )
        .await?;
        Ok(events)
    }

    async fn change(&mut self, stage: Stage, name: &str) -> anyhow::Result<()> {
        let messages = fixtures::transition(self.state.stage, stage);
        self.enter(|state| state.stage = stage);
        for (origin, msg) in messages {
            send_all(&mut self.clients[origin as usize], vec![msg]).await?;
        }
        if matches!(stage, Stage::Away)
            && matches!(self.args.plant, Some(Fault::Mobility | Fault::Attribute))
        {
            // Plant after the real replacement so a later UPDATE cannot repair it.
            until(self.cap(), "mobility replacement", || {
                Ok(self.clients[5]
                    .view
                    .lock()
                    .unwrap()
                    .tracking
                    .as_ref()
                    .unwrap()
                    .exact(5, &self.state))
            })
            .await?;
            let mut view = self.clients[5].view.lock().unwrap();
            let rows = &mut view.tracking.as_mut().unwrap().rows;
            if self.args.plant == Some(Fault::Mobility) {
                *rows = fixtures::expected(5, Stage::Home);
            } else {
                for r in rows {
                    if let EvpnRoute::MacIp(mac) = &mut r.route {
                        mac.label1 = MplsLabel::new(777);
                        break;
                    }
                }
            }
        }
        self.point(name, "").await
    }

    async fn policy(&mut self) -> anyhow::Result<()> {
        for (deny, name) in [(true, "deny"), (false, "permit")] {
            let n = 2 * self.n - u32::from(deny);
            self.enter(|state| state.denied = deny);
            let before = issue_reload(self.args, n).await?;
            settle_reload(self.args.metrics.unwrap(), n, before).await?;
            self.point(name, "").await?;
        }
        self.enter(|state| state.denied = true);
        let applied = transaction::begin(self.args, self.n).await?;
        self.point("pending", "").await?;
        self.enter(|state| state.denied = false);
        transaction::expired(self.args, self.n, applied).await?;
        // The undo includes both configurations and every table.
        self.point_since("expired", applied, "").await
    }

    async fn stale_count(&self, source: u32, count: u32) -> anyhow::Result<()> {
        let peer = format!("peer=\"{}\"", source_addr(source));
        let wanted = count.to_string();
        timeout(self.cap(), async {
            loop {
                let metrics = fetch_metrics(self.args.metrics.unwrap()).await?;
                if metrics.lines().any(|line| {
                    line.starts_with("bgp_gr_stale_routes{")
                        && line.contains(&peer)
                        && line.split_whitespace().last() == Some(wanted.as_str())
                }) {
                    return Ok::<(), anyhow::Error>(());
                }
                sleep(Duration::from_millis(50)).await;
            }
        })
        .await
        .map_err(|_| anyhow::anyhow!("{peer}: stale count did not reach {count}"))?
    }

    async fn disconnect(&mut self, i: usize, seq: u32) -> anyhow::Result<()> {
        let shape = self.shape;
        let source = self.clients[i].index;
        let cap = self.cap();
        let c = &mut self.clients[i];
        c.expect_down.store(true, Ordering::SeqCst);
        println!(
            "evpn_flap n={seq} client={source} down wall_us={}",
            wall_us()
        );
        if CEASING.contains(&i) {
            let gone = self.keys(i, 0..shape.type2, 0..shape.type5);
            self.leaving(gone.into_iter().collect());
            let c = &mut self.clients[i];
            send_all(c, vec![cease(cease_subcode::ADMINISTRATIVE_RESET)]).await?;
            anyhow::ensure!(
                wait_down(c, cap).await,
                "Cease did not close client {source}"
            );
        }
        // Aborting the reader and writer closes TCP without a NOTIFICATION.
        self.clients[i].settle().await?;
        let width = shape.type2 + shape.type5;
        if CEASING.contains(&i) {
            until(cap, "a leaving client's departure", || {
                Ok(self
                    .clients
                    .iter()
                    .filter(|c| c.index != source)
                    .all(|c| c.view.lock().unwrap().live == shape.expected() - u64::from(width)))
            })
            .await?;
        } else {
            self.stale_count(source, width).await?;
            if i == 2 {
                until(cap, "LLGR promotion on all surviving receivers", || {
                    healthy(self.clients, self.lost)?;
                    Ok(self.clients.iter().filter(|c| c.index != source).all(|c| {
                        c.view
                            .lock()
                            .unwrap()
                            .tracking
                            .as_ref()
                            .unwrap()
                            .stale
                            .len()
                            == width as usize
                    }))
                })
                .await?;
            }
        }
        Ok(())
    }

    async fn reconnect(&mut self, i: usize, seq: u32) -> anyhow::Result<()> {
        let started = Instant::now();
        self.disconnect(i, seq).await?;
        let shape = self.shape;
        let source = self.clients[i].index;
        let cap = self.cap();
        let width = shape.type2 + shape.type5;
        let initial = inventory::initial(shape, self.clients, source);
        let c = &mut self.clients[i];
        connect_with_table(
            self.args,
            shape,
            c,
            self.lost,
            Duration::from_secs(self.args.reestablish_cap_secs),
            Some(initial),
        )
        .await?;
        println!(
            "evpn_flap n={seq} client={source} up wall_us={} reestablish_ms={}",
            wall_us(),
            started.elapsed().as_millis()
        );
        let ceased = CEASING.contains(&i);
        if i == 6 {
            // Name only RT 100 before the table: RT 200 must not be in it.
            let end = [Safi::RtConstrain, Safi::MplsVpn].map(|safi| eor((Afi::Ipv4, safi)));
            send_all(c, vec![secondary::interest(true, 100)]).await?;
            send_all(c, end.into()).await?;
        }
        let replay = if ceased {
            width
        } else {
            [width, shape.type2, 0][(self.n as usize - 1) % 3]
        };
        let routes: Vec<_> = shape
            .window2(c.shifts)
            .map(|idx| type2_route(source, idx))
            .chain(shape.window5(c.shifts).map(|idx| type5_route(source, idx)))
            .take(replay as usize)
            .collect();
        send_all(c, updates(source, &routes, false)).await?;
        if !ceased {
            self.stale_count(source, width - replay).await?;
        }
        if self.args.plant == Some(Fault::Stale) && i == 1 && replay < width {
            let idx = shape.window5(self.clients[i].shifts).next().unwrap();
            let mut view = self.clients[5].view.lock().unwrap();
            view.tracking.as_mut().unwrap().lose_withdrawal =
                Some(i * shape.block() + (shape.pool2() + idx) as usize);
        }
        if !ceased {
            // Only now may the receivers lose the rows that were not replayed.
            let gone = self.keys(
                i,
                replay.min(shape.type2)..shape.type2,
                replay.saturating_sub(shape.type2)..shape.type5,
            );
            self.leaving(gone.into_iter().collect());
        }
        send_all(&mut self.clients[i], vec![eor((Afi::L2Vpn, Safi::Evpn))]).await?;
        until(cap, "returning client's EOR", || {
            healthy(self.clients, self.lost)?;
            Ok(self.clients[i].view.lock().unwrap().eors == 1)
        })
        .await?;
        if ceased {
            let step = if i == 6 { "rtc_return" } else { "late" };
            return self.point(step, "eor=1").await;
        }
        self.stale_count(source, 0).await?;
        let kind = if i == 1 { "gr" } else { "llgr" };
        self.state.replay = Some((source, replay));
        self.point(
            &format!("{kind}_replay"),
            &format!("stale={width} replay={replay} eor=1"),
        )
        .await?;
        self.state.replay = None;
        if replay < width {
            announce_window(shape, &mut self.clients[i]).await?;
        }
        self.point(&format!("{kind}_restore"), "").await
    }
}

/// Encoded bytes that the daemon's writer still holds for one client. More
/// than zero means that its socket took no more: the stop reached the daemon.
async fn writer_bytes(args: &Args, client: u32) -> anyhow::Result<u64> {
    let series = format!(
        "bgp_peer_outbound_writer_bytes{{peer=\"{}\"}} ",
        source_addr(client)
    );
    let metrics = fetch_metrics(args.metrics.unwrap()).await?;
    let value = metrics.lines().find_map(|line| line.strip_prefix(&series));
    Ok(value
        .ok_or_else(|| anyhow::anyhow!("missing {series}"))?
        .parse()?)
}

async fn pause(client: &mut Client, paused: bool) -> anyhow::Result<()> {
    client
        .io_control
        .as_mut()
        .unwrap()
        .set_reads_paused(paused)
        .await?;
    Ok(())
}

pub(super) async fn round(
    args: &Args,
    shape: Shape,
    clients: &mut [Client],
    lost: &Arc<AtomicBool>,
    n: u32,
) -> anyhow::Result<()> {
    let mut r = Round {
        args,
        shape,
        clients,
        lost,
        n,
        state: State::default(),
    };
    let events = r.churn().await?;
    if args.plant == Some(Fault::Early) {
        std::process::exit(0);
    }
    r.reconnect(11, n * 4 - 3).await?;
    r.enter(|state| state.vpn = true);
    send_all(&mut r.clients[7], vec![secondary::vpn(true)]).await?;
    for (stage, name) in [
        (Stage::Home, "home"),
        (Stage::Away, "away"),
        (Stage::Back, "back"),
        (Stage::Sticky, "sticky"),
    ] {
        r.change(stage, name).await?;
    }
    r.enter(|state| state.uninterested = true);
    send_all(&mut r.clients[6], vec![secondary::interest(false, 200)]).await?;
    r.point("rtc_off", "").await?;
    r.reconnect(6, n * 4 - 2).await?;
    r.enter(|state| state.uninterested = false);
    send_all(&mut r.clients[6], vec![secondary::interest(true, 200)]).await?;
    r.point("rtc_on", "").await?;
    r.policy().await?;
    r.enter(|state| state.vpn = false);
    send_all(&mut r.clients[7], vec![secondary::vpn(false)]).await?;
    r.change(Stage::Empty, "clear").await?;
    r.reconnect(1, n * 4 - 1).await?;
    r.reconnect(2, n * 4).await?;
    let start = Instant::now();
    let result = check(shape, clients);
    anyhow::ensure!(converged(&result, shape), "epoch {n} final mismatch");
    println!(
        "evpn_epoch n={n} check_wall_us={} receivers={} expected={} min_live={} max_live={} converged=1 converge_ms={} churn_events={events} flap_client=11 reload={} invalid={} parse_errors={} self_reflected={}",
        result.wall_us,
        result.receivers,
        shape.expected(),
        result.min_live,
        result.max_live,
        start.elapsed().as_millis(),
        n * 2,
        result.invalid,
        result.parse_errors,
        result.self_reflected
    );
    Ok(())
}
