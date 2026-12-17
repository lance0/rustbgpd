//! A large source departs while one client has an outbound prefix limit.
//! Every message goes through the actor's own queue, so an event arrives
//! between pages only where the daemon can admit it there.
use std::pin::Pin;

use super::super::lifecycle::test_session_routes_received;
use super::super::outbound_prefix_limits::{apply, limit_config, prepare};
use super::*;

const THIRD: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 3);
const SOURCES: [Ipv4Addr; 3] = [SOURCE, OTHER, THIRD];
/// Rows of the departing source: three input pages.
const SIZE: u32 = 2_600;

thread_local! {
    /// Actor turns seen, and what the last one left.
    static TURNS: Cell<usize> = const { Cell::new(0) };
    static OWED: Cell<bool> = const { Cell::new(false) };
    static LIVE: Cell<bool> = const { Cell::new(false) };
}

fn observe(m: &RibManager) {
    TURNS.set(TURNS.get() + 1);
    LIVE.set(m.source_departure.is_some());
    OWED.set(
        m.source_departure.is_some()
            || m.primary_backlog() != 0
            || !m.dirty_peers.is_empty()
            || m.outbound_limit_recovery_pending()
            || m.resync_tick_pending(),
    );
}

/// One client's routes as its own channel delivered them.
struct Client {
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    routes: BTreeMap<Prefix, PeerId>,
    markers: usize,
}

impl Client {
    fn new(rx: mpsc::Receiver<OutboundRouteUpdate>) -> Self {
        Self {
            rx,
            routes: BTreeMap::new(),
            markers: 0,
        }
    }

    fn read(&mut self) {
        while let Ok(update) = self.rx.try_recv().map(delivered) {
            for (prefix, _) in update.unicast_withdrawals() {
                self.routes.remove(prefix);
            }
            for route in update.announce.iter() {
                self.routes.insert(route.prefix, route.peer);
            }
            self.markers += usize::from(update.end_of_rib.contains(&V4));
        }
    }
}

fn peer_of(index: usize) -> PeerId {
    peer_v4(Ipv4Addr::from(0xc000_0201 + u32::try_from(index).unwrap()))
}

fn client_up(index: usize, session: u64, private: bool) -> (RibUpdate, Client) {
    let (tx, rx) = mpsc::channel(256);
    let mut up = test_peer_up(peer_of(index), session, tx);
    let RibUpdate::PeerUp { export_policy, .. } = &mut up else {
        unreachable!()
    };
    *export_policy = private.then(super::super::update_groups::peer_context_chain);
    (up, Client::new(rx))
}

fn limits(limit: Option<u32>) -> crate::update::OutboundPrefixLimitConfig {
    limit_config(&[(peer_of(0), limit, None)], &[])
}

fn rows(source: Ipv4Addr, session: u64, rows: impl Iterator<Item = u32>) -> RibUpdate {
    let routes = rows.map(|row| make_route(prefix(row), source)).collect();
    test_session_routes_received(peer_v4(source), session, routes)
}

#[derive(Clone, Copy, Debug)]
enum Event {
    /// 24 rows from this one on, from a source by its index.
    Announce(usize, u32),
    Withdraw(usize, u32),
    Limit(Option<u32>),
    Down(usize),
    Up(usize),
    ClientReconnects,
    Refresh,
}

type Applied = oneshot::Receiver<Result<(), String>>;

struct Bench {
    tx: mpsc::Sender<RibUpdate>,
    actor: Pin<Box<dyn Future<Output = RibManager>>>,
    /// The first client may be limited, the second never is.
    clients: [Client; 2],
    private: bool,
    limit: usize,
    /// Most routes the limited client may hold now: its limit, or what it
    /// already held when a lower limit took effect.
    ceiling: usize,
    reloads: Vec<(Option<u32>, Applied)>,
    /// What each source announces in queue order, and the sessions in use.
    rows: [BTreeSet<u32>; 3],
    sessions: [Option<u64>; 3],
    last_session: u64,
    client_session: u64,
    /// End-of-RIB markers owed to the limited client's session.
    markers: usize,
}

fn ceiling(limit: Option<u32>) -> usize {
    limit.map_or(usize::MAX, |limit| limit as usize)
}

impl Bench {
    fn new(limit: Option<u32>, private: bool) -> Self {
        let (tx, rx) = mpsc::channel(64);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        for source in SOURCES {
            register_test_peer(&mut manager, peer_v4(source), 0);
        }
        let clients = [0, 1].map(|index| {
            let (up, client) = client_up(index, 1, private && index == 0);
            manager.handle_update(up);
            client
        });
        prepare(&mut manager, 1, limits(limit)).unwrap();
        apply(&mut manager, 1, true).unwrap();
        let held: [BTreeSet<u32>; 3] = [
            (0..SIZE).collect(),
            (0..SIZE / 2).chain(SIZE..SIZE + 100).collect(),
            (SIZE / 4..SIZE).collect(),
        ];
        for (source, held) in SOURCES.into_iter().zip(&held) {
            manager.handle_update(rows(source, 0, held.iter().copied()));
        }
        drain_route_chunks(&mut manager);
        // One departure unit per turn, so that an event can follow each.
        manager.flush_poll_budget = Duration::ZERO;
        manager.actor_turn_check = Some(observe);
        Self {
            tx,
            actor: Box::pin(manager.run_actor()),
            clients,
            private,
            limit: ceiling(limit),
            ceiling: ceiling(limit),
            reloads: Vec::new(),
            rows: held,
            sessions: [Some(0); 3],
            last_session: 0,
            client_session: 1,
            markers: 1,
        }
    }

    fn send(&self, update: RibUpdate) {
        self.tx.try_send(update).unwrap();
    }

    fn event(&mut self, event: Event, txn: u64) {
        match event {
            Event::Announce(from, start) => {
                if let Some(session) = self.sessions[from] {
                    let added = start..start + 24;
                    self.rows[from].extend(added.clone());
                    self.send(rows(SOURCES[from], session, added));
                }
            }
            Event::Withdraw(from, start) => {
                if let Some(session) = self.sessions[from] {
                    let gone = start..start + 24;
                    self.rows[from].retain(|row| !gone.contains(row));
                    let mut update = rows(SOURCES[from], session, 0..0);
                    let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
                        unreachable!()
                    };
                    withdrawn.extend(gone.map(|row| (Prefix::V4(prefix(row)), 0)));
                    self.send(update);
                }
            }
            Event::Limit(limit) => {
                self.send(RibUpdate::PrepareOutboundPrefixLimits {
                    txn,
                    config: limits(limit),
                    reply: oneshot::channel().0,
                });
                let (reply, applied) = oneshot::channel();
                self.send(RibUpdate::ApplyOutboundPrefixLimits {
                    txn,
                    activate: true,
                    reply,
                });
                self.reloads.push((limit, applied));
            }
            Event::Down(from) => {
                if let Some(session_id) = self.sessions[from].take() {
                    self.rows[from].clear();
                    self.send(RibUpdate::PeerDown {
                        peer: peer_v4(SOURCES[from]),
                        session_id,
                    });
                }
            }
            Event::Up(from) => {
                if self.sessions[from].is_none() {
                    self.last_session += 1;
                    let session = self.last_session;
                    self.sessions[from] = Some(session);
                    self.rows[from] = (500..2_100).collect();
                    self.send(registering_peer_up(peer_v4(SOURCES[from]), session));
                    self.send(rows(SOURCES[from], session, 500..2_100));
                }
            }
            Event::ClientReconnects => {
                self.send(RibUpdate::PeerDown {
                    peer: peer_of(0),
                    session_id: self.client_session,
                });
                self.client_session += 1;
                let (up, client) = client_up(0, self.client_session, self.private);
                self.send(up);
                self.clients[0] = client;
                self.markers = 1;
            }
            // Without enhanced refresh, the replay ends in an End-of-RIB.
            Event::Refresh => {
                self.markers += 1;
                self.send(RibUpdate::RouteRefreshRequest {
                    peer: peer_of(0),
                    session_id: self.client_session,
                    afi: V4.0,
                    safi: V4.1,
                    queued: Arc::default(),
                });
            }
        }
    }

    /// Poll the actor once, read both clients and check the limit.
    async fn turn(&mut self) -> Option<RibManager> {
        let end = match poll_fn(|cx| std::task::Poll::Ready(self.actor.as_mut().poll(cx))).await {
            std::task::Poll::Ready(manager) => Some(manager),
            std::task::Poll::Pending => None,
        };
        // Return the cooperative budget this manual poll spent.
        tokio::task::yield_now().await;
        self.clients.iter_mut().for_each(Client::read);
        let held = self.clients[0].routes.len();
        // Deliveries may straddle several reloads in one poll. Allow the
        // highest ceiling in force, never one derived from this poll's count.
        self.reloads.retain_mut(|(limit, applied)| {
            let Ok(result) = applied.try_recv() else {
                return true;
            };
            if result.is_ok() {
                self.limit = ceiling(*limit);
                self.ceiling = self.ceiling.max(self.limit);
            }
            false
        });
        assert!(
            held <= self.ceiling,
            "{held} routes above the ceiling {}",
            self.ceiling
        );
        self.ceiling = self.ceiling.min(held).max(self.limit);
        end
    }

    /// Run until `done` holds while the actor only waits for a timer. A turn
    /// can take two polls, so a few silent ones in a row mean that it waits.
    async fn run_until(&mut self, done: impl Fn() -> bool) -> Option<RibManager> {
        let mut silent = 0;
        for _ in 0..20_000 {
            let turns = TURNS.get();
            if let Some(manager) = self.turn().await {
                return Some(manager);
            }
            silent = if TURNS.get() == turns { silent + 1 } else { 0 };
            if silent > 3 {
                if done() {
                    return None;
                }
                tokio::time::advance(Duration::from_millis(10)).await;
            }
        }
        panic!("work or a timer is still owed");
    }
}

/// Run `events`, each followed by its number of actor turns, and compare both
/// clients with the routes that the queue order leaves announced. Returns how
/// many events were queued while a departure ran.
async fn check(limit: Option<u32>, private: bool, events: &[(Event, usize)]) -> usize {
    let what = format!("limit {limit:?} private {private} {events:?}");
    let mut bench = Bench::new(limit, private);
    assert!(bench.run_until(|| !OWED.get()).await.is_none());
    let mut between = 0;
    let mut limited_reconnects = 0_u32;
    for (txn, &(event, turns)) in (2..).zip(events) {
        between += usize::from(LIVE.get());
        if matches!(event, Event::ClientReconnects)
            && (bench.limit != ceiling(None) || bench.reloads.iter().any(|(l, _)| l.is_some()))
        {
            limited_reconnects += 1;
        }
        bench.event(event, txn);
        for _ in 0..turns {
            bench.turn().await;
        }
    }
    assert!(bench.run_until(|| !OWED.get()).await.is_none());
    assert!(bench.reloads.is_empty(), "{what}: unanswered reload");
    // Close the queue: the actor ends once it has nothing left to do.
    bench.tx = mpsc::channel(1).0;
    let manager = bench.run_until(|| false).await.unwrap();
    // The sources' routes are equal, so the lowest source address wins.
    let mut best = BTreeMap::new();
    for (source, held) in SOURCES.into_iter().zip(&bench.rows).rev() {
        let held = held.iter().map(|&row| Prefix::V4(prefix(row)));
        best.extend(held.map(|prefix| (prefix, peer_v4(source))));
    }
    let [limited, unlimited] = &bench.clients;
    assert_eq!(manager.loc_rib.len(), best.len(), "{what}");
    assert_eq!(unlimited.routes, best, "{what}: unlimited client");
    let slots = best.len().min(bench.ceiling);
    assert_eq!(limited.routes.len(), slots, "{what}: used slots");
    for (prefix, peer) in &limited.routes {
        assert_eq!(best.get(prefix), Some(peer), "{what}: limited {prefix}");
    }
    let markers = [limited.markers, unlimited.markers];
    assert_eq!(markers, [bench.markers, 1], "{what}: End-of-RIB");
    // A reconnect can now find a sparse group even with fewer than 10k
    // routes. A configured limit refuses that replay once per reconnect;
    // no departure or other job may fall back.
    let refused = counter_metric_value(
        &manager.metrics,
        "bgp_rib_paced_fallback_total",
        &[("job", "initial_replay"), ("cause", "prefix_limit")],
    );
    if refused > 0.0 {
        assert!(refused <= f64::from(limited_reconnects), "{what}");
        assert_paced_fallbacks(
            &manager.metrics,
            &[("initial_replay", "prefix_limit", refused)],
        );
    } else {
        assert_paced_fallbacks(&manager.metrics, &[]);
    }
    between
}

#[tokio::test(start_paused = true)]
async fn a_limited_client_survives_each_event_between_departure_pages() {
    for event in [
        // The first page retires the source's highest rows.
        Event::Announce(1, SIZE - 30),
        Event::Announce(1, 1_400),
        Event::Announce(1, SIZE + 200),
        Event::Withdraw(1, 0),
        Event::Limit(None),
        Event::Limit(Some(2_000)),
        Event::Limit(Some(900)),
        Event::Down(2),
        Event::Up(0),
        Event::ClientReconnects,
        Event::Refresh,
    ] {
        for (limit, private) in [(Some(1_000), false), (Some(1_000), true), (None, false)] {
            let between = check(limit, private, &[(Event::Down(0), 12), (event, 0)]).await;
            assert_eq!(between, 1, "{event:?} must arrive during the departure");
        }
    }
}

#[tokio::test(start_paused = true)]
async fn random_events_between_departure_pages_leave_exact_clients() {
    let mut between = 0;
    for seed in 0..16_u64 {
        let mut state = seed;
        let mut next = move |bound: u32| {
            state = state
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963_407);
            u32::try_from(state >> 33).unwrap() % bound
        };
        let limits = [None, Some(300), Some(1_000), Some(2_500)];
        let limit = limits[next(4) as usize];
        let mut events = vec![(Event::Down(0), next(60) as usize)];
        for _ in 0..7 {
            let (row, peer, any) = (next(SIZE + 50), 1 + next(2) as usize, next(3) as usize);
            let event = match next(12) {
                0..=2 => Event::Announce(peer, row),
                3..=4 => Event::Withdraw(peer, row),
                5..=6 => Event::Limit(limits[next(4) as usize]),
                7 => Event::Down(any),
                8..=9 => Event::Up(any),
                10 => Event::ClientReconnects,
                _ => Event::Refresh,
            };
            events.push((event, next(60) as usize));
        }
        between += check(limit, seed % 2 == 1, &events).await;
    }
    assert!(between > 16, "only {between} events during a departure");
}
