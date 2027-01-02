//! Random kernel, reader, and route histories against a plain timeline.
//! The model knows only when an address was up, when reads worked and which
//! paths exist. It says when a path may lose and when it must.
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustbgpd_rib::route::{AspaContextId, PathStatus, RouteOrigin, VpnRibRoute, VpnRibRouteKey};
use rustbgpd_rib::{AttrSet, OutboundRouteUpdate, PeerId, RibManager, RibUpdate, Route};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_wire::{
    AspaValidation, Ipv4Prefix, MplsLabelEntry, PathAttribute, Prefix, RpkiValidation, VpnNlri,
    VpnPrefix, VpnRouteKey,
};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::time::{Instant, sleep, sleep_until};

use super::tests::route;
use super::*;

/// Discovery, one read, the hold, the walk gap and every poll in between.
fn settled_after(up: bool) -> Duration {
    Duration::from_secs(if up { 10 } else { 6 })
}
/// A read every 500 ms sees every outage this long.
const SEEN: Duration = Duration::from_millis(750);
/// From the first read that misses the route to the start of a later one.
const LOSS: Duration = Duration::from_millis(200);
const RECOVERY: Duration = Duration::from_millis(4_700);

struct Rng(u64);
impl Rng {
    fn below(&mut self, n: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % n
    }
}

#[derive(Clone, Copy)]
struct Link {
    up: bool,
    since: Instant,
    /// Some answer may still call it down.
    maybe_down: bool,
    /// Every answer calls it down, until `returned` is a recovery ago.
    surely_down: bool,
    returned: Instant,
    /// Since this read every read missed the route.
    missing: Option<Instant>,
}

impl Link {
    fn new(up: bool) -> Self {
        let now = Instant::now();
        Self {
            up,
            since: now,
            maybe_down: false,
            surely_down: false,
            returned: now,
            missing: None,
        }
    }

    /// A read that starts now.
    fn read(&mut self, first: bool) {
        let now = Instant::now();
        if self.up {
            self.missing = None;
        } else {
            let missing = *self.missing.get_or_insert(now);
            self.maybe_down |= first || now - missing >= LOSS;
        }
    }

    fn flip(&mut self) {
        let now = Instant::now();
        if !self.up && now - self.since >= SEEN {
            self.returned = now;
        }
        (self.up, self.since) = (!self.up, now);
    }
}

struct Kernel {
    links: HashMap<IpAddr, Link>,
    reads_work: bool,
    since: Instant,
    lag: u64,
    /// The notification socket. It can lose everything, and stays silent then.
    events: Arc<Notify>,
    deaf: bool,
}

impl Kernel {
    fn flip(&mut self, hop: IpAddr) {
        self.links.get_mut(&hop).unwrap().flip();
        if !self.deaf {
            self.events.notify_one();
        }
    }
}

fn hop(n: u64) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 239, 0, u8::try_from(n).unwrap()))
}

fn paths(peer: u64, prefix: u64, next_hop: IpAddr, pref: u32) -> (Route, VpnRibRoute) {
    let peer_ip = source(peer);
    let octet = u8::try_from(prefix).unwrap();
    let attributes = AttrSet::new(vec![PathAttribute::LocalPref(pref)]);
    let addr = Ipv4Addr::new(10, 1, octet, 0);
    let unicast = Route {
        prefix: Prefix::V4(Ipv4Prefix::new(addr, 24)),
        next_hop,
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: PeerId::from_addr(peer_ip.into()),
        attributes: attributes.clone(),
        received_at: rustbgpd_rib::route::ReceivedAt::now(),
        origin_type: RouteOrigin::Ibgp,
        peer_router_id: peer_ip,
        is_stale: false,
        status: PathStatus::default(),
        path_id: 0,
        validation_state: RpkiValidation::NotFound,
        aspa_state: AspaValidation::Unknown,
        received_as_path: None,
        aspa_context: AspaContextId::default(),
    };
    let vpn = VpnRibRoute {
        nlri: VpnNlri {
            labels: vec![MplsLabelEntry::try_new(100, 0, true).unwrap()],
            route_distinguisher: "65000:1".parse().unwrap(),
            prefix: VpnPrefix::v4(addr, 24).unwrap(),
        },
        next_hop,
        link_local_next_hop: None,
        next_hop_scope: None,
        peer: unicast.peer,
        attributes,
        received_at: std::time::Instant::now(),
        origin_type: RouteOrigin::Ibgp,
        peer_router_id: peer_ip,
        is_stale: false,
        status: PathStatus::default(),
        path_id: 0,
    };
    (unicast, vpn)
}

async fn reader(
    kernel: Arc<Mutex<Kernel>>,
    mut keys: watch::Receiver<Arc<HashSet<Key>>>,
    out: watch::Sender<Snapshot>,
) {
    let mut timer = tokio::time::interval(Duration::from_millis(500));
    let events = Arc::clone(&kernel.lock().unwrap().events);
    let mut rested = Instant::now();
    // No answer may stand from before `first`, so the next applies at once.
    let (mut last, mut first) = (None, Instant::now());
    loop {
        tokio::select! {
            biased;
            changed = keys.changed() => if changed.is_err() { return; },
            _ = timer.tick() => {}
            () = events.notified() => sleep(Duration::from_millis(25)).await,
        }
        sleep_until(rested).await;
        let wanted = keys.borrow_and_update().clone();
        if wanted.is_empty() {
            out.send_replace(Snapshot::default());
            last = None;
            continue;
        }
        let now = Instant::now();
        let (routes, works, lag) = {
            let mut kernel = kernel.lock().unwrap();
            if kernel.reads_work {
                if last.is_none_or(|at| now - at + Duration::from_secs(2) > NEXT_HOP_EXPIRY) {
                    first = now;
                }
                last = Some(now);
                for link in kernel.links.values_mut() {
                    link.read(now - first < Duration::from_secs(2));
                }
            }
            let routes = wanted.iter().map(|&key| {
                let up = key.table == 254 && kernel.links[&key.addr].up;
                (key, up.then(route))
            });
            (Arc::new(routes.collect()), kernel.reads_work, kernel.lag)
        };
        sleep(Duration::from_millis(lag)).await;
        rested = Instant::now() + Duration::from_millis(100);
        timer.reset();
        if works {
            out.send_replace(Snapshot {
                routes,
                started: Some(now),
                completed: Some(Instant::now()),
                degraded: false,
            });
        } else {
            out.send_modify(|last| last.degraded = true);
        }
    }
}

type Model = BTreeMap<u64, BTreeMap<u32, (u64, IpAddr, Instant)>>;

fn source(peer: u64) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, u8::try_from(peer + 1).unwrap())
}

/// The source of the best unicast and the best VPN path of every prefix.
async fn selected(
    tx: &mpsc::Sender<RibUpdate>,
    model: &Model,
) -> BTreeMap<u64, [Option<Ipv4Addr>; 2]> {
    let (reply, best) = oneshot::channel();
    tx.send(RibUpdate::QueryBestRoutes {
        deadline: Instant::now() + Duration::from_secs(60),
        reply,
    })
    .await
    .unwrap();
    let best = best.await.unwrap();
    let mut all = BTreeMap::new();
    for &prefix in model.keys() {
        let (unicast, vpn) = paths(0, prefix, hop(1), 1);
        let key: VpnRouteKey = vpn.nlri.key();
        let (reply, vpn) = oneshot::channel();
        tx.send(RibUpdate::QueryVpnBest {
            keys: vec![key],
            reply,
        })
        .await
        .unwrap();
        let unicast = best.iter().find(|r| r.prefix == unicast.prefix);
        let vpn = vpn.await.unwrap().first().map(|r| r.peer_router_id);
        all.insert(prefix, [unicast.map(|r| r.peer_router_id), vpn]);
    }
    all
}

struct Bed {
    kernel: Arc<Mutex<Kernel>>,
    tx: mpsc::Sender<RibUpdate>,
    gauges: NextHopTrackingGauges,
    _queries: mpsc::Sender<RibUpdate>,
    _sessions: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
}

impl Bed {
    /// A RIB, the tracking task and a fake reader over six links.
    async fn new(up: impl Fn(u64) -> bool) -> Self {
        let kernel = Arc::new(Mutex::new(Kernel {
            links: (1..=6).map(|n| (hop(n), Link::new(up(n)))).collect(),
            reads_work: true,
            since: Instant::now(),
            lag: 5,
            events: Arc::default(),
            deaf: false,
        }));
        let (inventory, watched) = watch::channel(Inventory::default());
        let (answers, latest) = watch::channel(NextHopVerdicts::default());
        let (requests, keys) = watch::channel(Arc::default());
        let (found, snapshots) = watch::channel(Snapshot::default());
        let metrics = BgpMetrics::new();
        let gauges = metrics.register_next_hop_tracking();
        tokio::spawn(reader(Arc::clone(&kernel), keys, found));
        tokio::spawn(run(
            watched,
            answers,
            requests,
            snapshots,
            gauges.clone(),
            tokio::sync::mpsc::channel(1).1,
        ));
        let (tx, rx) = mpsc::channel(64);
        let (queries, query_rx) = mpsc::channel(1);
        let range = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 239, 0, 0), 24));
        tokio::spawn(
            RibManager::new(rx, query_rx, None, None, metrics)
                .with_next_hop_tracking(vec![range], inventory, latest)
                .run(),
        );

        let mut sessions = vec![];
        for peer in 0..4 {
            let (route, _) = paths(peer, 0, hop(1), 100);
            let (outbound_tx, outbound) = mpsc::channel(1);
            sessions.push(outbound);
            tx.send(RibUpdate::PeerUp {
                supersedes: None,
                peer: route.peer,
                session_id: 0,
                peer_asn: 65000,
                peer_router_id: route.peer_router_id,
                outbound_tx,
                export_policy: None,
                sendable_families: vec![],
                is_ebgp: false,
                route_reflector_client: true,
                sole_neighbor: false,
                orr_vantage: None,
                per_client_best: false,
                interpret_rfc1997: true,
                add_path_send_families: vec![],
                negotiated_orf_recv: vec![],
                negotiated_llgr_families: vec![],
            })
            .await
            .unwrap();
        }

        Self {
            kernel,
            tx,
            gauges,
            _queries: queries,
            _sessions: sessions,
        }
    }

    async fn receive(&self, peer: u64, prefix: u64, next_hop: IpAddr, withdraw: bool) {
        let (unicast, vpn) = paths(peer, prefix, next_hop, pref(peer));
        let (mut up, mut vpn_up) = (vec![], vec![]);
        let (mut gone, mut vpn_gone) = (vec![], vec![]);
        let sender = unicast.peer;
        if withdraw {
            gone.push((unicast.prefix, 0));
            vpn_gone.push(VpnRibRouteKey {
                nlri_key: vpn.nlri.key(),
                path_id: 0,
            });
        } else {
            up.push(unicast);
            vpn_up.push(vpn);
        }
        for update in [
            RibUpdate::RoutesReceived {
                peer: sender,
                session_id: 0,
                announced: up,
                withdrawn: gone,
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            },
            RibUpdate::VpnRoutesReceived {
                peer: sender,
                session_id: 0,
                announced: vpn_up,
                withdrawn: vpn_gone,
            },
        ] {
            self.tx.send(update).await.unwrap();
        }
    }

    fn flip(&self, n: u64) {
        self.kernel.lock().unwrap().flip(hop(n));
    }
}

fn pref(peer: u64) -> u32 {
    100 + u32::try_from(peer).unwrap()
}

#[allow(clippy::too_many_lines, reason = "one history reads top to bottom")]
async fn history(seed: u64) -> [u64; 3] {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let bed = Bed::new(|n| n % 3 != 0).await;
    let (kernel, tx) = (&bed.kernel, &bed.tx);
    let mut watched: HashMap<IpAddr, Instant> = HashMap::new();
    let mut model = Model::new();
    let (mut lost, mut held, mut waited) = (0, 0, 0);
    for step in 0..220 {
        let now = Instant::now();
        // The last steps only wait, so every history ends settled.
        match if step < 200 { rng.below(12) } else { 11 } {
            0..=3 => bed.flip(1 + rng.below(6)),
            // Gone and back, on one link or on all as when the IGP restarts.
            10 => {
                let (one, gap) = (rng.below(12), 1 + rng.below(400));
                for _ in 0..2 {
                    for n in (1..=6).filter(|&n| one >= 6 || one + 1 == n) {
                        bed.flip(n);
                        sleep(Duration::from_millis(rng.below(3) * 20)).await;
                    }
                    sleep(Duration::from_millis(gap)).await;
                }
            }
            8 => kernel.lock().unwrap().deaf = rng.below(2) == 0,
            4 => {
                let mut kernel = kernel.lock().unwrap();
                // Reads fail for a while now and then, sometimes past expiry.
                let works = !kernel.reads_work || rng.below(3) != 0;
                if works != kernel.reads_work {
                    (kernel.reads_work, kernel.since) = (works, now);
                }
                kernel.lag = [1, 20, 200][usize::try_from(rng.below(3)).unwrap()];
            }
            5..=7 => {
                let (peer, prefix) = (rng.below(4), rng.below(5));
                let next_hop = hop(1 + rng.below(6));
                let withdraw = rng.below(4) == 0;
                let entry = model.entry(prefix).or_default();
                if withdraw {
                    entry.remove(&pref(peer));
                } else {
                    entry.insert(pref(peer), (peer, next_hop, now));
                }
                bed.receive(peer, prefix, next_hop, withdraw).await;
            }
            _ => {}
        }
        let wait = [30, 300, 900, 2500][usize::try_from(rng.below(4)).unwrap()];
        sleep(Duration::from_millis(if step < 200 { wait } else { 1000 })).await;

        let mut best = selected(tx, &model).await;
        // A walk publishes unicast and VPN in separate turns.
        if best.iter().any(|(_, [unicast, vpn])| unicast != vpn) {
            sleep(Duration::from_millis(1)).await;
            best = selected(tx, &model).await;
        }
        let now = Instant::now();
        let used: HashSet<_> = model
            .values()
            .flat_map(|paths| paths.values().map(|path| path.1))
            .collect();
        watched.retain(|hop, _| used.contains(hop));
        for &hop in &used {
            watched.entry(hop).or_insert(now);
        }
        let (links, works, reader_since) = {
            let mut kernel = kernel.lock().unwrap();
            let (works, reader_since) = (kernel.reads_work, kernel.since);
            for (hop, link) in &mut kernel.links {
                let stood = now - link.since.max(reader_since);
                if link.up && works && stood > settled_after(true) {
                    link.maybe_down = false;
                }
                let known = watched.get(hop).map(|&at| stood.min(now - at));
                if !works || known.is_none() || link.up && now - link.returned >= RECOVERY {
                    link.surely_down = false;
                } else if !link.up && known > Some(settled_after(false)) {
                    link.surely_down = true;
                }
            }
            (kernel.links.clone(), kernel.reads_work, kernel.since)
        };
        for (&prefix, candidates) in &model {
            let [chosen, vpn] = best[&prefix];
            assert_eq!(chosen, vpn, "seed {seed} step {step}");
            let Some(chosen) = chosen else {
                assert!(candidates.is_empty(), "seed {seed} step {step}");
                continue;
            };
            let chosen = candidates
                .iter()
                .find(|(_, (peer, ..))| chosen == source(*peer))
                .expect("selected path exists");
            let settled = |(_, next_hop, learned): &(u64, IpAddr, Instant), up: bool| {
                let link = links[next_hop];
                works
                    && link.up == up
                    && [reader_since, *learned, link.since]
                        .iter()
                        .all(|&since| now - since > settled_after(up))
            };
            for better in candidates.range(chosen.0 + 1..) {
                assert!(
                    links[&better.1.1].maybe_down,
                    "seed {seed} step {step}: {better:?} lost without a confirmed outage"
                );
                assert!(
                    !settled(better.1, true),
                    "seed {seed} step {step}: a path stays down after its route returned"
                );
                assert!(
                    works || now - reader_since < NEXT_HOP_EXPIRY + Duration::from_secs(3),
                    "seed {seed} step {step}: an answer outlives a dead reader"
                );
                lost += 1;
            }
            let link = links[&chosen.1.1];
            if settled(chosen.1, false) || link.surely_down {
                assert!(
                    !candidates.values().any(|path| settled(path, true)),
                    "seed {seed} step {step}: a dead or held exit has the prefix"
                );
                held += 1;
                waited += u64::from(link.up);
            }
        }
    }
    [lost, held, waited]
}

/// Peer 3 is preferred and uses link 1, then peer 2 on link 2, and so on.
async fn two_exits(up: bool) -> Bed {
    let bed = Bed::new(|n| n != 1 || up).await;
    bed.receive(3, 0, hop(1), false).await;
    bed.receive(2, 0, hop(2), false).await;
    bed
}

/// Watch the selection this long. Returns when it moved and to which peer.
async fn watch(bed: &Bed, millis: u64) -> Vec<(u128, u64)> {
    let start = Instant::now();
    let model = Model::from([(0, BTreeMap::new())]);
    let (mut last, mut moves) = (None, vec![]);
    while start.elapsed() < Duration::from_millis(millis) {
        let [unicast, vpn] = selected(&bed.tx, &model).await[&0];
        sleep(Duration::from_millis(10)).await;
        if unicast != vpn {
            continue; // between the two turns of a walk
        }
        let peer = (0..4).find(|&p| unicast == Some(source(p)));
        let peer = peer.expect("one of the exits");
        if last.replace(peer).is_some_and(|last| last != peer) {
            moves.push((start.elapsed().as_millis(), peer));
            // The gauge says what selection does: every better exit is down.
            assert_eq!(
                bed.gauges.unreachable.get(),
                3 - i64::try_from(peer).unwrap()
            );
        }
    }
    moves
}

#[tokio::test(start_paused = true)]
async fn a_flapping_exit_moves_its_routes_once() {
    let bed = two_exits(true).await;
    assert_eq!(watch(&bed, 5_000).await, []);
    for _ in 0..10 {
        bed.flip(1);
        assert_eq!(watch(&bed, 100).await, [], "too short to count");
        bed.flip(1);
        assert_eq!(watch(&bed, 600).await, [], "recovered before confirmation");
    }
    assert_eq!(watch(&bed, 3_000).await, []);
    // A minute of 2.5 s down, 2.5 s up. Only the first loss moves anything.
    let mut moves = vec![];
    for _ in 0..24 {
        bed.flip(1);
        moves.extend(watch(&bed, 2_500).await);
    }
    assert!(matches!(moves[..], [(200..=950, 2)]), "{moves:?}");
    // The last flip brought it back 2.5 s ago, and it stays.
    let back = watch(&bed, 10_000).await;
    assert!(matches!(back[..], [(2_300..=3_900, 3)]), "{back:?}");
}

#[tokio::test(start_paused = true)]
async fn a_lost_notification_only_costs_the_wait_for_the_next_poll() {
    for (deaf, limit) in [(false, 330), (true, 730)] {
        let bed = two_exits(true).await;
        // The last poll just ran: an event still waits for its rest of 100 ms.
        assert_eq!(watch(&bed, 5_050).await, []);
        bed.kernel.lock().unwrap().deaf = deaf;
        bed.flip(1);
        let moves = watch(&bed, 2_000).await;
        assert!(
            matches!(moves[..], [(at, 2)] if (200..=limit).contains(&at)),
            "{deaf} {moves:?}"
        );
    }
}

/// The reads follow the events here, so the first exit could be confirmed by a
/// read that already misses the other two.
#[tokio::test(start_paused = true)]
async fn exits_lost_one_by_one_move_their_routes_once() {
    for gap in [60, 120, 150, 180] {
        let bed = Bed::new(|_| true).await;
        for peer in 0..4 {
            bed.receive(peer, 0, hop(4 - peer), false).await;
        }
        assert_eq!(watch(&bed, 5_000).await, []);
        let mut moves = vec![];
        for (n, wait) in [(1, gap), (2, gap), (3, 5_000)] {
            bed.flip(n);
            moves.extend(watch(&bed, wait).await);
        }
        assert!(matches!(moves[..], [(_, 0)]), "{gap}: {moves:?}");
    }
}

/// The routing daemon of the reflector stops and starts again. It removes and
/// adds its routes one by one, and reads see every step.
#[tokio::test(start_paused = true)]
async fn an_igp_restart_on_the_reflector_moves_nothing() {
    let bed = two_exits(true).await;
    assert_eq!(watch(&bed, 5_000).await, []);
    for order in [[1, 2], [2, 1]] {
        for down in [true, false] {
            for n in order {
                bed.flip(n);
                assert_eq!(watch(&bed, 120).await, [], "{order:?} {down}");
            }
            assert_eq!(watch(&bed, 8_000).await, [], "{order:?} {down}");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn the_first_answer_applies_at_once_at_start_and_after_expiry() {
    let bed = two_exits(false).await;
    let start = watch(&bed, 8_000).await;
    // The first census ran before the routes came, and the next waits a
    // second. The first answer does not need a confirming read.
    assert!(matches!(start[..], [(0..=1_400, 2)]), "{start:?}");
    bed.kernel.lock().unwrap().reads_work = false;
    let expired = watch(&bed, 20_000).await;
    assert!(matches!(expired[..], [(9_400..=10_400, 3)]), "{expired:?}");
    bed.kernel.lock().unwrap().reads_work = true;
    let again = watch(&bed, 8_000).await;
    assert!(matches!(again[..], [(0..=900, 2)]), "{again:?}");
}

#[tokio::test(start_paused = true)]
async fn random_kernel_histories_follow_the_timeline() {
    let count = std::env::var("NEXT_HOP_HISTORIES").map_or(20, |n| n.parse().unwrap());
    let mut seen = [0; 3];
    for seed in 1..=count {
        for (sum, n) in seen.iter_mut().zip(history(seed).await) {
            *sum += n;
        }
    }
    // A preferred path lost, a dead one avoided, a returned one held: each has
    // to occur, or the checks above proved nothing.
    assert!(seen.iter().all(|&n| n > 0), "{seen:?}");
}
