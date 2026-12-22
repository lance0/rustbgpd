//! Random histories against the full entry.

use super::super::outbound_commit_accounting::barrier;
use super::*;

const SOURCES: [Ipv4Addr; 3] = [SOURCE, OTHER, THIRD];
const PREFIXES: u64 = 10;
const SEEDS: u64 = 48;

/// splitmix64.
struct Rng(u64);

impl Rng {
    fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % bound
    }

    fn pick<T: Copy, const N: usize>(&mut self, from: [T; N]) -> T {
        from[usize::try_from(self.below(N as u64)).unwrap()]
    }

    fn prefix(&mut self) -> Ipv4Prefix {
        prefix(u32::try_from(self.below(PREFIXES)).unwrap())
    }

    fn route(&mut self, source: Ipv4Addr) -> Route {
        let preference = self.pick([100, 100, 200]);
        let path: &[u32] = self.pick([&[65_001], &[65_002], &[65_003, 65_001]]);
        let mut route = make_multipath_route(self.prefix(), source, path.to_vec(), preference);
        let community = self.pick([
            None,
            None,
            None,
            None,
            None,
            None,
            Some(rustbgpd_wire::COMMUNITY_NO_LLGR),
            Some(rustbgpd_wire::COMMUNITY_LLGR_STALE),
        ]);
        if let Some(community) = community {
            let mut attributes: Vec<_> = route.attributes.iter().cloned().collect();
            attributes.push(PathAttribute::Communities(vec![community]));
            route.attributes = AttrSet::new(attributes);
        }
        route.path_id = self.pick([0, 0, 0, 0, 1, 2]);
        route
    }
}

type Wire = BTreeMap<(Prefix, u32), String>;

/// One running manager and what its receivers hold.
struct Side {
    tx: mpsc::Sender<RibUpdate>,
    actor: tokio::task::JoinHandle<()>,
    fib: tokio::sync::watch::Receiver<u64>,
    wires: BTreeMap<Ipv4Addr, (mpsc::Receiver<OutboundRouteUpdate>, Wire)>,
}

/// What one step left behind. Sent path IDs are left out: they name a path
/// for one receiver, and depend on which ones were free at the time.
#[derive(Debug, PartialEq)]
struct Outcome {
    best: Vec<String>,
    received: Vec<Vec<String>>,
    advertised: Vec<Vec<String>>,
    wires: Vec<Vec<String>>,
    multipath: Vec<String>,
    fib_woken: bool,
}

fn sorted(routes: &[Route]) -> Vec<String> {
    let mut rows: Vec<_> = routes.iter().map(seen).collect();
    rows.sort();
    rows
}

#[derive(Clone, Copy)]
struct Session {
    address: Ipv4Addr,
    id: u64,
    receives: Receives,
    long_lived: bool,
    replaces: Option<u64>,
}

impl Session {
    fn new(address: Ipv4Addr, id: u64, long_lived: bool, receives: Receives) -> Self {
        Self {
            address,
            id,
            receives,
            long_lived,
            replaces: None,
        }
    }
}

impl Side {
    fn new(full: bool) -> Self {
        let (tx, rx) = mpsc::channel(64);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        manager.full_restart_entry = full;
        let fib = manager.fib_candidate_changes_tx.subscribe();
        Self {
            tx,
            actor: tokio::spawn(manager.run()),
            fib,
            wires: BTreeMap::new(),
        }
    }

    async fn send(&self, update: RibUpdate) {
        self.tx.send(update).await.unwrap();
    }

    async fn up(&mut self, session: Session) {
        let long_lived = session.long_lived;
        self.send(RibUpdate::SetPeerGracefulRestartContext {
            peer: peer_v4(session.address),
            session_id: session.id,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: if long_lived { 0 } else { 60 },
            peer_gr_families: ipv4_sendable(),
            peer_enhanced_refresh: true,
            local_llgr_stale_time: if long_lived { 30 } else { 0 },
            peer_llgr_families: long_lived
                .then_some(rustbgpd_wire::LlgrFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    forwarding_preserved: false,
                    stale_time: 30,
                })
                .into_iter()
                .collect(),
        })
        .await;
        if !SOURCES.contains(&session.address) {
            // The clients share an update group where their settings allow.
            self.send(RibUpdate::SetPeerExportEncoder {
                peer: peer_v4(session.address),
                session_id: session.id,
                encoder: ReusableExactExportEncoder::new(u64::from(u32::from(session.address)), 1),
            })
            .await;
        }
        let (outbound, rx) = mpsc::channel(1024);
        let mut up = peer_up(session.address, session.id, session.receives, outbound);
        let RibUpdate::PeerUp {
            negotiated_llgr_families,
            supersedes,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        if long_lived {
            *negotiated_llgr_families = ipv4_sendable();
        }
        *supersedes = session.replaces.and_then(std::num::NonZero::new);
        self.send(up).await;
        self.wires.insert(session.address, (rx, BTreeMap::new()));
    }

    /// Fold the rows sent since the last call and return their number.
    fn fold_wires(&mut self) -> usize {
        let mut sent = 0;
        for (rx, table) in self.wires.values_mut() {
            while let Ok(update) = rx.try_recv().map(delivered) {
                for key in update.unicast_withdrawals() {
                    table.remove(key);
                    sent += 1;
                }
                for route in update
                    .announce
                    .iter()
                    .filter(|route| update.announce_source_exclusion != Some(route.peer))
                {
                    let row = format!(
                        "{} {} {:?}",
                        route.peer,
                        route.next_hop,
                        route.attributes.iter().collect::<Vec<_>>()
                    );
                    table.insert((route.prefix, route.path_id), row);
                    sent += 1;
                }
            }
        }
        sent
    }

    async fn outcome(&mut self) -> (Outcome, usize) {
        barrier(&self.tx).await;
        let sent = self.fold_wires();
        let mut received = Vec::new();
        for source in SOURCES {
            let routes = query_received_routes(&self.tx, peer_v4(source)).await;
            received.push(sorted(&routes));
        }
        let mut advertised = Vec::new();
        for &address in self.wires.keys() {
            let routes = collect_advertised_routes(&self.tx, peer_v4(address)).await;
            let unnamed = |route: &Route| Route {
                path_id: 0,
                ..route.clone()
            };
            advertised.push(sorted(&routes.iter().map(unnamed).collect::<Vec<_>>()));
        }
        let mut multipath = Vec::new();
        for relax in [false, true] {
            for set in query_fib_install_candidates_relax(&self.tx, 4, relax).await {
                multipath.push(format!("{relax} {} {:?}", seen(&set.best), set.next_hops));
            }
        }
        multipath.sort();
        let wires = self.wires.values().map(|(_, wire)| {
            let mut rows: Vec<_> = wire
                .iter()
                .map(|((prefix, _), row)| format!("{prefix} {row}"))
                .collect();
            rows.sort();
            rows
        });
        let wires = wires.collect();
        let fib_woken = self.fib.has_changed().unwrap();
        self.fib.borrow_and_update();
        let outcome = Outcome {
            best: sorted(&query_best_routes(&self.tx).await),
            received,
            advertised,
            wires,
            multipath,
            fib_woken,
        };
        (outcome, sent)
    }
}

/// Rows of an entering source by what its entry may do with them: the only
/// path, not the winner, or re-selected. Read from the state both managers
/// agreed on before the entry.
fn rows_by_rule(before: &Outcome, source: usize, ranks_losers: bool) -> [usize; 3] {
    fn field(row: &str, index: usize) -> &str {
        row.split(' ').nth(index).unwrap()
    }
    let address = peer_v4(SOURCES[source]).to_string();
    let mut counts = [0; 3];
    for row in &before.received[source] {
        let paths = before
            .received
            .iter()
            .flatten()
            .filter(|other| field(other, 0) == field(row, 0))
            .count();
        let wins = before
            .best
            .iter()
            .any(|best| field(best, 0) == field(row, 0) && field(best, 1) == address);
        let rule = if paths == 1 {
            0
        } else if !wins && !ranks_losers {
            1
        } else {
            2
        };
        counts[rule] += 1;
    }
    counts
}

/// One session event of `source`, sent to both managers. Returns its text,
/// and whether it entered restart.
async fn step(
    rng: &mut Rng,
    sides: &mut [Side; 2],
    source: usize,
    receives: Receives,
    session: &mut (u64, bool),
) -> (String, Option<usize>) {
    let address = SOURCES[source];
    let peer = peer_v4(address);
    let (id, up) = *session;
    let long_lived = rng.below(3) == 0;
    let choice = rng.below(12);
    if !up {
        if choice < 9 {
            *session = (id + 1, true);
            for side in sides {
                side.up(Session::new(address, id + 1, long_lived, receives))
                    .await;
            }
            return (format!("{source} up long_lived={long_lived}"), None);
        }
        // Short of every retention deadline, or past all of them.
        let wait = if choice == 11 { 70 } else { 5 };
        tokio::time::advance(Duration::from_secs(wait)).await;
        return (format!("wait {wait}"), None);
    }
    match choice {
        0..6 => {
            let routes: Vec<_> = (0..=rng.below(6)).map(|_| rng.route(address)).collect();
            for side in sides {
                side.send(received(address, id, routes.clone())).await;
            }
            (format!("{source} announce {:#?}", sorted(&routes)), None)
        }
        6 => {
            let gone = Prefix::V4(rng.prefix());
            for side in sides {
                let mut update = received(address, id, Vec::new());
                let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                    unreachable!()
                };
                *withdrawn = (0..3).map(|path| (gone, path)).collect();
                side.send(update).await;
            }
            (format!("{source} withdraw {gone}"), None)
        }
        7 => {
            for side in sides {
                side.send(RibUpdate::EndOfRib {
                    peer,
                    session_id: id,
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                })
                .await;
            }
            (format!("{source} end-of-rib"), None)
        }
        8 => {
            // The replacement registers before the old session's end.
            *session = (id + 1, true);
            let mut replacement = Session::new(address, id + 1, long_lived, receives);
            replacement.replaces = Some(id);
            for side in sides {
                side.up(replacement).await;
            }
            (
                format!("{source} replaced long_lived={long_lived}"),
                Some(2),
            )
        }
        _ => {
            *session = (id, false);
            let keep = rng.below(2) == 0;
            for side in sides {
                let mut end = if long_lived {
                    llgr_end(address)
                } else {
                    restart(address, id, 60, 60)
                };
                let RibUpdate::PeerGracefulRestart {
                    session_id,
                    peer_notification_gr,
                    ..
                } = &mut end
                else {
                    unreachable!()
                };
                *session_id = id;
                *peer_notification_gr = keep;
                side.send(end).await;
                // What a pass still sends to the ended session is lost.
                side.wires.remove(&address);
            }
            let text = format!("{source} restart long_lived={long_lived} keep={keep}");
            (text, Some(usize::from(long_lived)))
        }
    }
}

/// One to three sources end every step with the tables, reads, receiver
/// state, multipath sets and FIB wake of the full entry, and send no more.
#[tokio::test(start_paused = true)]
async fn random_histories_match_the_full_entry() {
    let mut entries = [0; 3];
    let mut rows = [0; 3];
    let mut sent = [0; 2];
    for seed in 0..SEEDS {
        let mut rng = Rng(seed);
        let sources = 1 + seed % 3;
        let receives = match seed / 3 % 4 {
            0 => Receives::AddPath,
            1 => Receives::ClientBest,
            _ => Receives::Winner,
        };
        let mut sides = [Side::new(true), Side::new(false)];
        for side in &mut sides {
            for index in 0..3 {
                let receives = if index == 2 {
                    receives
                } else {
                    Receives::Winner
                };
                side.up(Session::new(client(index), 1, index == 1, receives))
                    .await;
            }
        }
        let mut sessions = [(0, false); 3];
        let mut before: Option<Outcome> = None;
        let mut history = Vec::new();
        for _ in 0..40 {
            let source = usize::try_from(rng.below(sources)).unwrap();
            let (text, entry) = step(
                &mut rng,
                &mut sides,
                source,
                receives,
                &mut sessions[source],
            )
            .await;
            history.push(text);
            if let (Some(kind), Some(before)) = (entry, &before) {
                entries[kind] += 1;
                let counts = rows_by_rule(before, source, receives != Receives::Winner);
                for (total, count) in rows.iter_mut().zip(counts) {
                    *total += count;
                }
            }
            // Paused time moves only once both actors are idle, so paged
            // departures and sends have finished.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let [full, skipping] = &mut sides;
            let (reference, full_sent) = full.outcome().await;
            let (outcome, skip_sent) = skipping.outcome().await;
            assert_eq!(outcome, reference, "seed={seed} {history:#?}");
            assert!(
                skip_sent <= full_sent,
                "seed={seed} sent {skip_sent}, full {full_sent}: {history:#?}"
            );
            sent = [sent[0] + full_sent, sent[1] + skip_sent];
            before = Some(outcome);
        }
        for side in sides {
            drop(side.tx);
            side.actor.await.unwrap();
        }
    }
    eprintln!(
        "entries [restart, long-lived, replaced] {entries:?}; rows [only path, not the winner, \
         re-selected] {rows:?}; rows sent [full, skipping] {sent:?}"
    );
    assert!(entries.iter().all(|&count| count >= 50), "{entries:?}");
    assert!(rows.iter().all(|&count| count >= 50), "{rows:?}");
}
