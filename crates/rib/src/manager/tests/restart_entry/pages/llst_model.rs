//! Random session histories of one source against a small model of
//! RFC 4724 §4.2 and RFC 9494 §4.2, in pages and in one turn.

use super::super::oracle::Rng;
use super::end_of_rib::{dual_stack, end_of_rib, finish_pages, v6_row};
use super::*;
use crate::manager::graceful_restart::StaleExpiry;
use tokio::time::Instant;

type Key = (Prefix, u32);
const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const FAMS: [(Afi, Safi); 2] = [FAMILY, V6];
const STALE_TIME: u64 = 50;

/// Histories per run, unless `LLST_MODEL_SEEDS` names another number.
const SEEDS: u64 = 32;

#[derive(Default)]
struct Client {
    rx: Option<mpsc::Receiver<OutboundRouteUpdate>>,
    held: BTreeMap<Key, PeerId>,
    withdrawn: usize,
}

impl Client {
    /// Apply what was sent. Returns a path that was withdrawn but not held.
    fn receive(&mut self) -> Option<Key> {
        let rx = self.rx.as_mut().unwrap();
        while let Ok(update) = rx.try_recv().map(delivered) {
            for key in update.unicast_withdrawals() {
                if self.held.remove(key).is_none() {
                    return Some(*key);
                }
                self.withdrawn += 1;
            }
            for route in update.announce.iter() {
                if update.announce_source_exclusion != Some(route.peer) {
                    self.held.insert((route.prefix, route.path_id), route.peer);
                }
            }
        }
        None
    }
}

struct Side {
    m: RibManager,
    clients: [Client; 2],
    /// Keeps the source's current session open.
    source: Option<mpsc::Receiver<OutboundRouteUpdate>>,
}

fn family_of(key: &Key) -> usize {
    usize::from(matches!(key.0, Prefix::V6(_)))
}

fn both(
    receives: Receives,
    address: Ipv4Addr,
    id: u64,
    tx: mpsc::Sender<OutboundRouteUpdate>,
) -> RibUpdate {
    dual_stack(peer_up(address, id, receives, tx))
}

/// Kind 0 does everything in one turn, 1 and 2 use pages of one and three
/// rows, and 3 has the shipped page size, which these tables do not reach.
fn new_side(kind: usize) -> Side {
    let mut m = new_manager();
    m.full_restart_entry = kind == 0;
    if kind == 1 {
        m.retention_page_rows = 1;
    }
    if kind == 2 {
        m.retention_page_rows = 3;
    }
    let clients = [Receives::Winner, Receives::AddPath].map(|receives| {
        let index = u32::from(receives == Receives::AddPath);
        let (tx, rx) = mpsc::channel(4096);
        m.handle_update(both(receives, client(index), 1, tx));
        Client {
            rx: Some(rx),
            ..Client::default()
        }
    });
    register_test_peer(&mut m, peer_v4(OTHER), 1);
    let mut theirs: Vec<_> = (0..5)
        .map(|row| make_route_with_lp(prefix(2 * row), OTHER, 50))
        .collect();
    theirs.extend((0..5).map(|row| v6_row(2 * row, OTHER, 50)));
    m.handle_update(received(OTHER, 1, theirs));
    finish_pages(&mut m);
    Side {
        m,
        clients,
        source: None,
    }
}

fn row(rng: &mut Rng) -> Route {
    let n = u32::try_from(rng.below(10)).unwrap();
    let mut route = if rng.below(2) == 0 {
        make_route_with_lp(prefix(n), SOURCE, 100)
    } else {
        v6_row(n, SOURCE, 100)
    };
    route.path_id = rng.pick([0, 0, 7]);
    route
}

/// After every step each table is what the RFCs keep, no timer moved or was
/// lost, and every client holds what the tables say.
#[tokio::test(start_paused = true)]
async fn llst_model() {
    let mut count: BTreeMap<&'static str, usize> = BTreeMap::new();
    let seeds = std::env::var("LLST_MODEL_SEEDS").map_or(SEEDS, |seeds| seeds.parse().unwrap());
    for seed in 0..seeds {
        if let Err(what) = history(seed, &mut count).await {
            panic!("seed {seed}: {what}");
        }
    }
    eprintln!("{count:?}");
    for case in [
        "paged LLST",
        "LLST up removes",
        "LLST down",
        "GR timer up",
        "GR timer down",
        "dropped after its LLST",
        "replaced without retention",
        "bits clear",
        "one bit clear",
        "one bit clear, some kept",
        "paged whole table",
        "paged family",
    ] {
        assert!(count.contains_key(case), "never met {case}: {count:?}");
    }
}

#[expect(
    clippy::too_many_lines,
    reason = "one loop applies each step to the model and to every manager"
)]
async fn history(seed: u64, count: &mut BTreeMap<&'static str, usize>) -> Result<(), String> {
    let mut rng = Rng(seed);
    let peer = peer_v4(SOURCE);
    let mut sides: Vec<_> = (0..4).map(new_side).collect();
    // IPv4 always has a positive LLST, so its rows follow the model exactly.
    let zero_v6 = rng.below(4) == 0;
    let lengths = [20_u32, 45, 90];
    let llst = [
        rng.pick(lengths),
        if zero_v6 { 0 } else { rng.pick(lengths) },
    ];
    let exact = [true, !zero_v6];
    let repeated = rng.below(3) == 0;
    let mut listed = Vec::new();
    for f in 0..2 {
        let entry = |time| rustbgpd_wire::LlgrFamily {
            afi: FAMS[f].0,
            safi: Safi::Unicast,
            forwarding_preserved: true,
            stale_time: time,
        };
        // Listed twice, the shortest time counts.
        if repeated {
            listed.push(entry(llst[f] + 100));
        }
        listed.push(entry(llst[f]));
    }
    let mut id = 0_u64;
    let mut up = false;
    let mut wait = 0_u16;
    let mut n_bit = false;
    let mut expected = [BTreeSet::<Key>::new(), BTreeSet::new()];
    let mut current = BTreeSet::<Key>::new();
    let mut ended = [false; 2];
    let mut deadline: [Option<Instant>; 2] = [None; 2];
    let mut log = Vec::<String>::new();
    macro_rules! ensure {
        ($ok:expr, $($arg:tt)*) => {
            if !$ok {
                return Err(format!("{}: {log:#?}", format!($($arg)*)));
            }
        };
    }
    for _ in 0..40 {
        let choice = if up {
            rng.below(12)
        } else if rng.below(3) == 0 {
            11
        } else {
            100
        };
        match choice {
            100 | 8..=10 => {
                // 8, 9: the session ends. 10: a replacement. 100: a return.
                let ends = choice < 10;
                if ends {
                    for side in &mut sides {
                        side.m.handle_update(RibUpdate::PeerGracefulRestart {
                            peer,
                            session_id: id,
                            restart_time: wait,
                            stale_routes_time: STALE_TIME,
                            gr_families: FAMS.to_vec(),
                            peer_notification_gr: n_bit,
                            peer_llgr_capable: true,
                            peer_llgr_families: listed.clone(),
                            llgr_stale_time: 1000,
                        });
                    }
                }
                // Without retention, a replacement starts from an empty table.
                if choice == 10 && !sides[0].m.in_graceful_restart(peer) {
                    expected = Default::default();
                    *count.entry("replaced without retention").or_default() += 1;
                }
                if choice != 100 {
                    for f in 0..2 {
                        // "any remaining routes MUST be removed immediately"
                        if ended[f] {
                            expected[f].clear();
                            *count.entry("dropped after its LLST").or_default() += 1;
                        }
                    }
                    ended = [false; 2];
                    up = false;
                    current.clear();
                }
                if !ends {
                    let old = id;
                    id += 1;
                    wait = rng.pick([0, 30, 30]);
                    n_bit = rng.below(3) == 0;
                    // The forwarding bits of each family for GR and LLGR. A
                    // clear one ends the routes of its own phase only.
                    let kept: [[bool; 2]; 2] = std::array::from_fn(|_| {
                        let gr = rng.below(4) != 0;
                        // A replacement also changes the phase of the routes.
                        let one = choice == 100 && rng.below(3) == 0;
                        [gr, gr != one]
                    });
                    log.push(format!("kept {kept:?}"));
                    for f in 0..2 {
                        let rib = sides[0].m.ribs.get(&peer);
                        let before = expected[f].len();
                        expected[f].retain(|key| {
                            let long_lived = rib
                                .and_then(|rib| rib.get(&key.0, key.1))
                                .is_some_and(|route| route.status.is_llgr_stale());
                            kept[f][usize::from(long_lived)]
                        });
                        if expected[f].len() < before {
                            let what = match (expected[f].is_empty(), kept[f]) {
                                (_, [false, false]) => "bits clear",
                                (true, _) => "one bit clear",
                                (false, _) => "one bit clear, some kept",
                            };
                            *count.entry(what).or_default() += 1;
                        }
                        if !kept[f][1] {
                            deadline[f] = None;
                        }
                    }
                    for side in &mut sides {
                        side.m
                            .handle_update(RibUpdate::SetPeerGracefulRestartContext {
                                peer,
                                session_id: id,
                                peer_restart_state: true,
                                peer_gr_helper: true,
                                peer_restart_time: wait,
                                peer_gr_families: (0..2)
                                    .map(|f| rustbgpd_wire::GracefulRestartFamily {
                                        afi: FAMS[f].0,
                                        safi: Safi::Unicast,
                                        forwarding_preserved: kept[f][0],
                                    })
                                    .collect(),
                                peer_enhanced_refresh: true,
                                local_llgr_stale_time: 1000,
                                peer_llgr_families: (listed.iter())
                                    .map(|&entry| rustbgpd_wire::LlgrFamily {
                                        forwarding_preserved: kept
                                            [usize::from(entry.afi == Afi::Ipv6)][1],
                                        ..entry
                                    })
                                    .collect(),
                            });
                        let (tx, rx) = mpsc::channel(4096);
                        let mut message = both(Receives::Winner, SOURCE, id, tx);
                        if choice == 10
                            && let RibUpdate::PeerUp { supersedes, .. } = &mut message
                        {
                            *supersedes = std::num::NonZero::new(old);
                        }
                        side.m.handle_update(message);
                        side.source = Some(rx);
                        if let Some(job) = &side.m.source_departure
                            && choice == 100
                        {
                            let what = if job.whole_table() {
                                "paged whole table"
                            } else {
                                "paged family"
                            };
                            *count.entry(what).or_default() += 1;
                        }
                    }
                    up = true;
                }
                let name = match choice {
                    100 => "up",
                    10 => "replaced",
                    _ => "ends",
                };
                *count.entry(name).or_default() += 1;
                log.push(format!("{name} id {id} wait {wait} n {n_bit}"));
            }
            0..4 => {
                let routes: Vec<_> = (0..=rng.below(6)).map(|_| row(&mut rng)).collect();
                let mut keys = Vec::new();
                for route in &routes {
                    let key = (route.prefix, route.path_id);
                    current.insert(key);
                    expected[family_of(&key)].insert(key);
                    keys.push(format!("{}#{}", key.0, key.1));
                }
                log.push(format!("announce {keys:?}"));
                for side in &mut sides {
                    side.m.handle_update(received(SOURCE, id, routes.clone()));
                }
            }
            4 => {
                let gone = row(&mut rng);
                let key = (gone.prefix, gone.path_id);
                current.remove(&key);
                expected[family_of(&key)].remove(&key);
                log.push(format!("withdraw {}#{}", key.0, key.1));
                for side in &mut sides {
                    let mut message = received(SOURCE, id, Vec::new());
                    if let RibUpdate::RoutesReceived { withdrawn, .. } = &mut message {
                        withdrawn.push(key);
                    }
                    side.m.handle_update(message);
                }
            }
            5 => {
                let f = rng.pick([0, 1]);
                log.push(format!("end-of-rib {f}"));
                for side in &mut sides {
                    side.m.handle_update(end_of_rib(id, FAMS[f]));
                }
                ended[f] = false;
                deadline[f] = None;
                expected[f] = (current.iter().filter(|key| family_of(key) == f))
                    .copied()
                    .collect();
            }
            _ => {
                let by = rng.pick([1, 7, 15, 35]);
                log.push(format!("advance {by}"));
                tokio::time::advance(Duration::from_secs(by)).await;
            }
        }
        for side in &mut sides {
            finish_pages(&mut side.m);
        }
        // Timers, one at a time.
        loop {
            let now = Instant::now();
            let map = |m: &RibManager, f: usize| {
                let (afi, safi) = FAMS[f];
                m.llgr_stale_deadlines.get(&(peer, afi, safi)).copied()
            };
            for f in 0..2 {
                let first = map(&sides[0].m, f);
                for side in &sides[1..] {
                    ensure!(map(&side.m, f) == first, "deadline differs f{f}");
                }
                match (deadline[f], first) {
                    (Some(was), Some(is)) => ensure!(was == is, "deadline of {f} moved"),
                    (None, Some(is)) => {
                        let most = now + Duration::from_secs(u64::from(llst[f]));
                        ensure!(is <= most, "deadline of {f} too late");
                        ensure!(!ended[f], "a second LLST for {f} in the same replay");
                    }
                    (Some(_), None) => {
                        ensure!(expected[f].is_empty() || !exact[f], "deadline of {f} lost");
                    }
                    (None, None) => {}
                }
                deadline[f] = first;
            }
            let gr = sides[0].m.next_gr_deadline().filter(|d| *d <= now);
            let ll = sides[0].m.next_llgr_deadline().filter(|d| *d <= now);
            let fire_gr = match (gr, ll) {
                (Some(_), Some(_)) => rng.below(2) == 0,
                (Some(_), None) => true,
                (None, Some(_)) => false,
                (None, None) => break,
            };
            let due: Vec<_> = (0..2)
                .filter(|&f| deadline[f].is_some_and(|d| d <= now))
                .collect();
            log.push(format!("timer gr={fire_gr} due {due:?}"));
            for side in &mut sides {
                side.m.stale_expiry = Some(if fire_gr {
                    StaleExpiry::Gr(now)
                } else {
                    StaleExpiry::Llgr(now)
                });
                while let Some(expiry) = side.m.stale_expiry.take() {
                    side.m.advance_stale_expiry(expiry);
                    if !fire_gr && side.m.paging_retention() {
                        *count.entry("paged LLST").or_default() += 1;
                    }
                    finish_pages(&mut side.m);
                }
            }
            if fire_gr {
                *count
                    .entry(if up { "GR timer up" } else { "GR timer down" })
                    .or_default() += 1;
                continue;
            }
            for f in due {
                let keep: BTreeSet<_> = (current.iter())
                    .filter(|key| up && family_of(key) == f)
                    .copied()
                    .collect();
                *count
                    .entry(if up { "LLST up" } else { "LLST down" })
                    .or_default() += 1;
                if up && expected[f].len() > keep.len() {
                    *count.entry("LLST up removes").or_default() += 1;
                }
                expected[f] = keep;
                ended[f] = up;
                deadline[f] = None;
            }
        }
        // The tables.
        let text = tables(&sides[0].m);
        for (index, side) in sides.iter_mut().enumerate() {
            let m = &side.m;
            ensure!(tables(m) == text, "side {index} differs");
            let mut got = [BTreeSet::new(), BTreeSet::new()];
            let mut stale = 0;
            for route in m.ribs.get(&peer).into_iter().flat_map(AdjRibIn::iter) {
                let key = (route.prefix, route.path_id);
                let fresh = !route.is_stale && !route.status.is_llgr_stale();
                ensure!(
                    fresh == (up && current.contains(&key)),
                    "side {index} {key:?} fresh {fresh}"
                );
                stale += u64::from(!fresh);
                got[family_of(&key)].insert(key);
            }
            for f in 0..2 {
                ensure!(
                    got[f] == expected[f] || (!exact[f] && got[f].is_subset(&expected[f])),
                    "side {index} family {f}: got {:?}, expected {:?}",
                    got[f],
                    expected[f]
                );
            }
            ensure!(m.retained_stale_count(peer) == stale, "stale count");
            let timer = m.gr_stale_deadlines.get(&peer).is_some()
                || !m.llgr_stale_deadlines.for_peer(peer).is_empty();
            ensure!(stale == 0 || timer, "stale without a timer");
            for receiver in &mut side.clients {
                let wrong = receiver.receive();
                ensure!(wrong.is_none(), "side {index} withdrawn twice {wrong:?}");
            }
            let winners: BTreeMap<Prefix, PeerId> = (m.loc_rib.iter())
                .map(|route| (route.prefix, route.peer))
                .collect();
            let held: BTreeMap<Prefix, PeerId> = (side.clients[0].held.iter())
                .map(|(key, from)| (key.0, *from))
                .collect();
            ensure!(held == winners, "winner client {held:?} {winners:?}");
            let mut paths: BTreeMap<Prefix, usize> = BTreeMap::new();
            for route in m.ribs.values().flat_map(AdjRibIn::iter) {
                *paths.entry(route.prefix).or_default() += 1;
            }
            for number in paths.values_mut() {
                *number = (*number).min(2);
            }
            let mut sent: BTreeMap<Prefix, usize> = BTreeMap::new();
            for key in side.clients[1].held.keys() {
                *sent.entry(key.0).or_default() += 1;
            }
            ensure!(sent == paths, "add-path client {sent:?} {paths:?}");
        }
        let gone: Vec<_> = (sides.iter())
            .map(|side| side.clients[0].withdrawn)
            .collect();
        ensure!(
            gone.iter().all(|n| *n == gone[0]),
            "withdrawal counts {gone:?}"
        );
    }
    Ok(())
}
