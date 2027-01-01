//! Random kernel, reader, and route histories against a plain timeline.
//! The model knows only when an address was up, when reads worked and which
//! paths exist. It says when a path may lose and when it must.
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustbgpd_rib::route::{AspaContextId, PathStatus, RouteOrigin, VpnRibRoute, VpnRibRouteKey};
use rustbgpd_rib::{AttrSet, PeerId, RibManager, RibUpdate, Route};
use rustbgpd_telemetry::BgpMetrics;
use rustbgpd_wire::{
    AspaValidation, Ipv4Prefix, MplsLabelEntry, PathAttribute, Prefix, RpkiValidation, VpnNlri,
    VpnPrefix, VpnRouteKey,
};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::time::{Instant, sleep};

use super::tests::route;
use super::*;

/// Discovery, one read, the hold, the walk gap and every poll in between.
const SETTLED: Duration = Duration::from_secs(6);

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
    longest_loss: Duration,
}

struct Kernel {
    links: HashMap<IpAddr, Link>,
    reads_work: bool,
    since: Instant,
    lag: u64,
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
    loop {
        tokio::select! {
            biased;
            changed = keys.changed() => if changed.is_err() { return; },
            _ = timer.tick() => {}
        }
        let wanted = keys.borrow_and_update().clone();
        if wanted.is_empty() {
            out.send_replace(Snapshot::default());
            continue;
        }
        let (routes, works, lag) = {
            let kernel = kernel.lock().unwrap();
            let routes = wanted.iter().map(|&key| {
                let up = key.table == 254 && kernel.links[&key.addr].up;
                (key, up.then(route))
            });
            (Arc::new(routes.collect()), kernel.reads_work, kernel.lag)
        };
        sleep(Duration::from_millis(lag)).await;
        if works {
            out.send_replace(Snapshot {
                routes,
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

#[allow(clippy::too_many_lines, reason = "one history reads top to bottom")]
async fn history(seed: u64) -> (u64, u64) {
    let mut rng = Rng(seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1);
    let start = Instant::now();
    let link = |up| Link {
        up,
        since: start,
        longest_loss: Duration::ZERO,
    };
    let kernel = Arc::new(Mutex::new(Kernel {
        links: (1..=6).map(|n| (hop(n), link(n % 3 != 0))).collect(),
        reads_work: true,
        since: start,
        lag: 5,
    }));
    let (inventory, watched) = watch::channel(Inventory::default());
    let (answers, latest) = watch::channel(NextHopVerdicts::default());
    let (requests, keys) = watch::channel(Arc::default());
    let (found, snapshots) = watch::channel(Snapshot::default());
    let metrics = BgpMetrics::new();
    let gauges = metrics.register_next_hop_tracking();
    tokio::spawn(reader(Arc::clone(&kernel), keys, found));
    tokio::spawn(run(watched, answers, requests, snapshots, gauges));
    let (tx, rx) = mpsc::channel(64);
    let (_queries, query_rx) = mpsc::channel(1);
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

    let mut model = Model::new();
    let (mut lost, mut held) = (0, 0);
    for step in 0..220 {
        let now = Instant::now();
        // The last steps only wait, so every history ends settled.
        match if step < 200 { rng.below(10) } else { 9 } {
            0..=3 => {
                let mut kernel = kernel.lock().unwrap();
                let link = kernel.links.get_mut(&hop(1 + rng.below(6))).unwrap();
                if !link.up {
                    link.longest_loss = link.longest_loss.max(now - link.since);
                }
                (link.up, link.since) = (!link.up, now);
            }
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
                let pref = 100 + u32::try_from(peer).unwrap();
                let next_hop = hop(1 + rng.below(6));
                let (unicast, vpn) = paths(peer, prefix, next_hop, pref);
                let withdraw = rng.below(4) == 0;
                let entry = model.entry(prefix).or_default();
                let (mut up, mut vpn_up) = (vec![], vec![]);
                let (mut gone, mut vpn_gone) = (vec![], vec![]);
                let sender = unicast.peer;
                if withdraw {
                    entry.remove(&pref);
                    gone.push((unicast.prefix, 0));
                    vpn_gone.push(VpnRibRouteKey {
                        nlri_key: vpn.nlri.key(),
                        path_id: 0,
                    });
                } else {
                    entry.insert(pref, (peer, next_hop, now));
                    up.push(unicast);
                    vpn_up.push(vpn);
                }
                tx.send(RibUpdate::RoutesReceived {
                    peer: sender,
                    session_id: 0,
                    announced: up,
                    withdrawn: gone,
                    flowspec_announced: vec![],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                })
                .await
                .unwrap();
                tx.send(RibUpdate::VpnRoutesReceived {
                    peer: sender,
                    session_id: 0,
                    announced: vpn_up,
                    withdrawn: vpn_gone,
                })
                .await
                .unwrap();
            }
            _ => {}
        }
        let wait = [30, 300, 900, 2500][usize::try_from(rng.below(4)).unwrap()];
        sleep(Duration::from_millis(if step < 200 { wait } else { 1000 })).await;

        let mut best = selected(&tx, &model).await;
        // A walk publishes unicast and VPN in separate turns.
        if best.iter().any(|(_, [unicast, vpn])| unicast != vpn) {
            sleep(Duration::from_millis(1)).await;
            best = selected(&tx, &model).await;
        }
        let now = Instant::now();
        let (links, works, reader_since) = {
            let kernel = kernel.lock().unwrap();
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
                        .all(|&since| now - since > SETTLED)
            };
            for better in candidates.range(chosen.0 + 1..) {
                let link = links[&better.1.1];
                let current = if link.up {
                    Duration::ZERO
                } else {
                    now - link.since
                };
                let outage = current.max(link.longest_loss);
                // Two reads a second apart, each up to 200 ms old, saw it gone.
                assert!(
                    outage >= Duration::from_millis(800),
                    "seed {seed} step {step}: {better:?} lost after only {outage:?}"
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
            if settled(chosen.1, false) {
                assert!(
                    !candidates.values().any(|path| settled(path, true)),
                    "seed {seed} step {step}: a dead exit keeps the prefix"
                );
                held += 1;
            }
        }
    }
    (lost, held)
}

#[tokio::test(start_paused = true)]
async fn random_kernel_histories_follow_the_timeline() {
    let count = std::env::var("NEXT_HOP_HISTORIES").map_or(40, |n| n.parse().unwrap());
    let (mut lost, mut held) = (0, 0);
    for seed in 1..=count {
        let (a, b) = history(seed).await;
        (lost, held) = (lost + a, held + b);
    }
    // Both outcomes have to occur, or the checks above proved nothing.
    assert!(lost > 0 && held > 0, "{lost} {held}");
    eprintln!("{count} histories: {lost} preferred paths lost, {held} prefixes had no live exit");
}
