//! Random histories against the full entry: one that skips unchanged
//! prefixes in one turn, and one that also takes its rows in pages.

use super::super::outbound_commit_accounting::barrier;
use super::*;

mod events;

const SOURCES: [Ipv4Addr; 3] = [SOURCE, OTHER, THIRD];
const PREFIXES: u64 = 10;
const SEEDS: u64 = 48;

/// splitmix64.
pub(super) struct Rng(pub(super) u64);

impl Rng {
    pub(super) fn below(&mut self, bound: u64) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        (z ^ (z >> 31)) % bound
    }

    pub(super) fn pick<T: Copy, const N: usize>(&mut self, from: [T; N]) -> T {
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
            route = tagged(route, community);
        }
        route.path_id = self.pick([0, 0, 0, 0, 1, 2]);
        route
    }
}

/// `stale` and `llgr_stale`, each only if the source's paths agree on it.
type Flags = (Option<bool>, Option<bool>);
type Wire = BTreeMap<(Prefix, u32), String>;

thread_local! {
    /// Turns that ended with a retention job live, and those of them with a
    /// message waiting behind it.
    static PAGE_TURNS: std::cell::Cell<[usize; 2]> = const { std::cell::Cell::new([0; 2]) };
}

fn count_page_turn(manager: &RibManager) {
    if manager.paging_source_input() {
        let [turns, waiting] = PAGE_TURNS.get();
        let behind = usize::from(manager.primary_backlog() > 0);
        PAGE_TURNS.set([turns + 1, waiting + behind]);
    }
}

/// How a manager enters retention.
#[derive(Clone, Copy)]
enum Entry {
    /// Every retained prefix, in one turn.
    Full,
    /// One turn without the unchanged prefixes.
    Skipping,
    /// Pages of this many rows, for a larger table.
    Paged(usize),
}

/// One running manager and what its receivers hold.
struct Side {
    tx: mpsc::Sender<RibUpdate>,
    actor: tokio::task::JoinHandle<()>,
    fib: tokio::sync::broadcast::Receiver<Option<Prefix>>,
    wires: BTreeMap<Ipv4Addr, (mpsc::Receiver<OutboundRouteUpdate>, Wire)>,
    /// A client with an outbound prefix limit, and its unlimited twin.
    limited: Option<Limited>,
    /// The session of the source that replays.
    replaying: u64,
    /// The next session of the source, if it is away.
    returning: u64,
    bmp: Option<mpsc::Receiver<rustbgpd_bmp::BmpEvent>>,
    /// The last state of each prefix that BMP was told.
    monitored: BTreeMap<Prefix, String>,
    /// Every session has IPv6 too, and each route an IPv6 twin.
    both: bool,
}

#[derive(Clone, Copy)]
struct Limited {
    address: Ipv4Addr,
    twin: Ipv4Addr,
    limit: usize,
}

/// What one step left behind. Sent path IDs are left out: they name a path
/// for one receiver, and depend on which ones were free at the time. Each
/// side checks them against its own table instead.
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

/// The same message for a session with both families.
fn add_ipv6(update: &mut RibUpdate) {
    let long_lived = |families: &mut Vec<rustbgpd_wire::LlgrFamily>| {
        if let [ipv4] = families[..] {
            families.push(rustbgpd_wire::LlgrFamily {
                afi: Afi::Ipv6,
                ..ipv4
            });
        }
    };
    let other = |families: &mut Vec<(Afi, Safi)>| {
        if *families == [FAMILY] {
            families.push((Afi::Ipv6, Safi::Unicast));
        }
    };
    match update {
        RibUpdate::RoutesReceived {
            announced,
            withdrawn,
            ..
        } => {
            *announced = with_ipv6(std::mem::take(announced));
            let twins: Vec<_> = (withdrawn.iter())
                .map(|&(prefix, path)| (ipv6_of(prefix), path))
                .collect();
            withdrawn.extend(twins);
        }
        RibUpdate::PeerGracefulRestart {
            gr_families,
            peer_llgr_families,
            ..
        } => {
            other(gr_families);
            long_lived(peer_llgr_families);
        }
        RibUpdate::SetPeerGracefulRestartContext {
            peer_gr_families,
            peer_llgr_families,
            ..
        } => {
            if !peer_gr_families.is_empty() {
                *peer_gr_families = preserved([FAMILY, (Afi::Ipv6, Safi::Unicast)]);
            }
            long_lived(peer_llgr_families);
        }
        RibUpdate::PeerUp {
            sendable_families,
            negotiated_llgr_families,
            add_path_send_families,
            ..
        } => {
            other(sendable_families);
            other(negotiated_llgr_families);
            if let [(FAMILY, paths)] = add_path_send_families[..] {
                add_path_send_families.push(((Afi::Ipv6, Safi::Unicast), paths));
            }
        }
        _ => {}
    }
}

fn of_family<T>(table: &BTreeMap<(Prefix, u32), T>, ipv6: bool) -> usize {
    let same = |(prefix, _): &&(Prefix, u32)| matches!(prefix, Prefix::V6(_)) == ipv6;
    table.keys().filter(same).count()
}

/// The end of session `id`, with its routes kept.
fn ended(address: Ipv4Addr, id: u64, long_lived: bool, keep: bool) -> RibUpdate {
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
    end
}

impl Side {
    fn new(entry: Entry) -> Self {
        Self::with(entry, |manager| manager)
    }

    fn with(entry: Entry, adjust: impl FnOnce(RibManager) -> RibManager) -> Self {
        let (tx, rx) = mpsc::channel(64);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        super::super::distribution_window::untimed_window(&mut manager);
        if matches!(entry, Entry::Full) {
            manager.full_restart_entry = true;
            manager.retention_page_rows = usize::MAX;
        }
        if let Entry::Paged(rows) = entry {
            manager.retention_page_rows = rows;
            manager.actor_turn_check = Some(count_page_turn);
        }
        let mut manager = adjust(manager);
        let fib = manager.subscribe_fib_candidate_changes();
        Self {
            tx,
            actor: tokio::spawn(manager.run()),
            fib,
            wires: BTreeMap::new(),
            limited: None,
            replaying: 2,
            returning: 2,
            bmp: None,
            monitored: BTreeMap::new(),
            both: false,
        }
    }

    async fn send(&self, mut update: RibUpdate) {
        if self.both {
            add_ipv6(&mut update);
        }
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
            peer_gr_families: preserved(ipv4_sendable()),
            peer_enhanced_refresh: true,
            local_llgr_stale_time: if long_lived { 30 } else { 0 },
            peer_llgr_families: long_lived
                .then_some(rustbgpd_wire::LlgrFamily {
                    afi: Afi::Ipv4,
                    safi: Safi::Unicast,
                    forwarding_preserved: true,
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
        let limited = self.limited;
        for (address, (rx, table)) in &mut self.wires {
            let limit = limited
                .filter(|limited| limited.address == *address)
                .map_or(usize::MAX, |limited| limited.limit);
            while let Ok(update) = rx.try_recv().map(delivered) {
                for key in update.unicast_withdrawals() {
                    let held = table.remove(key);
                    assert!(held.is_some(), "{address} never held {key:?}");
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
                for ipv6 in [false, true] {
                    assert!(
                        of_family(table, ipv6) <= limit,
                        "{address} exceeds its limit"
                    );
                }
            }
        }
        sent
    }

    /// Which prefixes a full client holds depends on the order in which
    /// routes asked for its slots. It uses every slot it can, and holds the
    /// routes its twin does.
    fn check_limited(&self, limited: Limited) {
        let [held, all] = [limited.address, limited.twin].map(|address| &self.wires[&address].1);
        for ipv6 in [false, true] {
            let all = of_family(all, ipv6);
            assert_eq!(
                of_family(held, ipv6),
                limited.limit.min(all),
                "slots in use, IPv6 {ipv6}"
            );
        }
        for (key, row) in held {
            assert_eq!(Some(row), all.get(key), "{key:?}");
        }
    }

    // Advertised pages use each current flag the source's paths agree on.
    // Otherwise check against this side's committed row: a full pass can
    // replace its metadata without emitting a different UPDATE. The query
    // predicate sees that row before the live flags are filled in.
    async fn check_flags(
        &self,
        peer: PeerId,
        routes: &[Route],
        flags: &BTreeMap<(PeerId, Prefix), Flags>,
    ) {
        let mut committed = BTreeMap::new();
        for row in routes {
            let listed = (row.is_stale, row.status.is_llgr_stale());
            let (stale, llgr) = flags
                .get(&(row.peer, row.prefix))
                .copied()
                .unwrap_or_default();
            let live = (stale.unwrap_or(listed.0), llgr.unwrap_or(listed.1));
            assert_eq!(listed, live, "{peer} {row:?}");
            if stale.is_none() || llgr.is_none() {
                let kept = (
                    stale.is_none().then_some(listed.0),
                    llgr.is_none().then_some(listed.1),
                );
                committed.insert((row.prefix, row.path_id), kept);
            }
        }
        let expected_count = u64::try_from(committed.len()).unwrap();
        if expected_count == 0 {
            return;
        }
        let (reply, response) = oneshot::channel();
        self.send(RibUpdate::QueryRoutesPage {
            accept_releasing: false,
            live: false,
            scope: RouteQueryScope::Advertised { peer },
            filter: Some(Box::new(move |row| {
                committed
                    .get(&(row.prefix, row.path_id))
                    .is_some_and(|(stale, llgr)| {
                        stale.is_none_or(|stale| stale == row.is_stale)
                            && llgr.is_none_or(|llgr| llgr == row.status.is_llgr_stale())
                    })
            })),
            after: None,
            expected_version: None,
            page_size: 1,
            reply,
        })
        .await;
        assert_eq!(response.await.unwrap().unwrap().total, expected_count);
    }

    async fn outcome(&mut self) -> (Outcome, usize) {
        barrier(&self.tx).await;
        let sent = self.fold_wires();
        if let Some(limited) = self.limited {
            self.check_limited(limited);
        }
        let mut received = Vec::new();
        let mut flags = BTreeMap::new();
        for source in SOURCES {
            let routes = query_received_routes(&self.tx, peer_v4(source)).await;
            for route in &routes {
                let current = (
                    route.is_stale,
                    route.status.is_llgr_stale()
                        || route
                            .communities()
                            .contains(&rustbgpd_wire::COMMUNITY_LLGR_STALE),
                );
                let agreed = flags
                    .entry((route.peer, route.prefix))
                    .or_insert((Some(current.0), Some(current.1)));
                agreed.0 = agreed.0.filter(|&stale| stale == current.0);
                agreed.1 = agreed.1.filter(|&llgr| llgr == current.1);
            }
            received.push(sorted(&routes));
        }
        let mut advertised = Vec::new();
        for (&address, (_, wire)) in &self.wires {
            let routes = collect_advertised_routes(&self.tx, peer_v4(address)).await;
            let listed: BTreeSet<_> = routes
                .iter()
                .map(|route| (route.prefix, route.path_id))
                .collect();
            assert_eq!(listed, wire.keys().copied().collect(), "{address}");
            self.check_flags(peer_v4(address), &routes, &flags).await;
            if self
                .limited
                .is_some_and(|limited| limited.address == address)
            {
                continue;
            }
            let unnamed = |route: &Route| Route {
                path_id: 0,
                // Only ordinary GR status can differ between committed
                // rows, and only when the source's paths disagree on it.
                is_stale: route.is_stale
                    && flags
                        .get(&(route.peer, route.prefix))
                        .is_some_and(|(stale, _)| stale.is_some()),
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
        let limited = self.limited.map(|limited| limited.address);
        let compared = self
            .wires
            .iter()
            .filter(|(address, _)| limited != Some(**address));
        let wires = compared.map(|(_, (_, wire))| {
            let mut rows: Vec<_> = wire
                .iter()
                .map(|((prefix, _), row)| format!("{prefix} {row}"))
                .collect();
            rows.sort();
            rows
        });
        let wires = wires.collect();
        let fib_woken = !fib_candidate_changes(&mut self.fib).is_empty();
        let mut best: Vec<_> = query_best_routes(&self.tx).await.iter().map(seen).collect();
        best.sort();
        let outcome = Outcome {
            best,
            received,
            advertised,
            wires,
            multipath,
            fib_woken,
        };
        (outcome, sent)
    }
}

/// Shape coverage: only paths, losers at winner-only clients, and paths
/// that a receiver may have advertised alongside a competing route.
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
    sides: &mut [Side],
    source: usize,
    receives: Receives,
    session: &mut (u64, bool),
    may_wait: bool,
) -> (String, Option<usize>) {
    let address = SOURCES[source];
    let peer = peer_v4(address);
    let (id, up) = *session;
    let long_lived = rng.below(3) == 0;
    let choice = rng.below(12);
    if !up {
        if choice < 9 || !may_wait {
            *session = (id + 1, true);
            for side in sides {
                side.up(Session::new(address, id + 1, long_lived, receives))
                    .await;
            }
            return (format!("{source} up long_lived={long_lived}"), None);
        }
        // Short of every retention deadline, or past all of them. The caller
        // has let the queue run empty: a deadline that finds a message
        // queued runs after it, however long the messages before it take.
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
                side.send(ended(address, id, long_lived, keep)).await;
                // What a pass still sends to the ended session is lost.
                side.wires.remove(&address);
            }
            let text = format!("{source} restart long_lived={long_lived} keep={keep}");
            (text, Some(usize::from(long_lived)))
        }
    }
}

/// One to three sources end every step with the tables, reads, receiver
/// state, multipath sets and FIB wake of the full entry, and a step on its own
/// sends no more. Steps that queue at once meet the pages of those before.
#[tokio::test(start_paused = true)]
async fn random_histories_match_the_full_entry() {
    let mut entries = [0; 3];
    let mut rows = [0; 3];
    let mut sent = [0; 3];
    for seed in
        0..crate::manager::tests::orr_and_held_first_table::setting("RESTART_HISTORIES", SEEDS)
    {
        let mut rng = Rng(seed);
        let sources = 1 + seed % 3;
        let receives = match seed / 3 % 4 {
            0 => Receives::AddPath,
            1 => Receives::ClientBest,
            _ => Receives::Winner,
        };
        let page = 1 + usize::try_from(seed % 4).unwrap();
        let mut sides = [Entry::Full, Entry::Skipping, Entry::Paged(page)].map(Side::new);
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
                before.is_some(),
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
            if rng.below(3) == 0 {
                // The next step queues behind this one.
                history.push("at once".to_owned());
                before = None;
                continue;
            }
            // Paused time moves only once every actor is idle, so paged
            // departures and sends have finished.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let alone = before.is_some();
            let mut reference: Option<(Outcome, usize)> = None;
            for (index, side) in sides.iter_mut().enumerate() {
                let (outcome, count) = side.outcome().await;
                sent[index] += count;
                let Some((reference, most)) = &reference else {
                    reference = Some((outcome, count));
                    continue;
                };
                assert_eq!(&outcome, reference, "seed={seed} side={index} {history:#?}");
                // Queued steps share passes, and how depends on their timing.
                assert!(
                    !alone || count <= *most,
                    "seed={seed} side={index} sent {count}, full {most}: {history:#?}"
                );
            }
            before = reference.map(|(outcome, _)| outcome);
        }
        for side in sides {
            drop(side.tx);
            side.actor.await.unwrap();
        }
    }
    eprintln!(
        "entries [restart, long-lived, replaced] {entries:?}; rows [only path, not the winner, \
         contested] {rows:?}; rows sent [full, skipping, paged] {sent:?}; turns with pages left \
         [all, with a message waiting] {:?}",
        PAGE_TURNS.get()
    );
    assert!(PAGE_TURNS.get().iter().all(|&count| count >= 200));
    assert!(entries.iter().all(|&count| count >= 50), "{entries:?}");
    assert!(rows.iter().all(|&count| count >= 50), "{rows:?}");
}
