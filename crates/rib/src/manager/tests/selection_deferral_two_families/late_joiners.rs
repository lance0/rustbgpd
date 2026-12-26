//! Clients that connect while a release runs. Each still owes the routes that
//! went out before it came, and gets them one client per turn.

use super::super::update_groups::community_chain;
use super::*;

const ROWS: u32 = 4_096;
const NEIGHBOR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 3);
const TAG: u32 = 0xfde8_0001;
/// The interval between two clients that both have room.
const STEP: Duration = Duration::from_millis(10);

type Output = mpsc::Receiver<OutboundRouteUpdate>;

fn client(n: u8) -> Ipv4Addr {
    Ipv4Addr::new(192, 0, 2, 10 + n)
}

/// One client's session.
struct Client {
    rx: Output,
    rows: BTreeMap<Prefix, Vec<u32>>,
    sent: usize,
    markers: Vec<Duration>,
    /// Routes it had at its first End-of-RIB.
    at_marker: usize,
}

impl Client {
    fn new(rx: Output) -> Self {
        Self {
            rx,
            rows: BTreeMap::new(),
            sent: 0,
            markers: Vec::new(),
            at_marker: 0,
        }
    }

    fn read(&mut self, since: tokio::time::Instant) {
        while let Ok(update) = self.rx.try_recv() {
            for (prefix, _) in update.unicast_withdrawals() {
                assert!(self.rows.remove(prefix).is_some(), "{prefix:?} not sent");
            }
            self.sent += update.announce.len();
            for row in update.announce.iter() {
                self.rows.insert(row.prefix, row.communities().to_vec());
            }
            if self.markers.is_empty() {
                self.at_marker = self.rows.len();
            }
            self.markers
                .extend(update.end_of_rib.iter().map(|_| since.elapsed()));
        }
    }

    #[track_caller]
    fn complete(&self, rows: u32, context: &str) {
        assert_eq!(self.rows.len(), rows as usize, "{context}");
        assert_eq!(self.markers.len(), 1, "{context}: {:?}", self.markers);
        assert_eq!(self.at_marker, rows as usize, "{context}: early marker");
    }
}

fn up(n: u8, session_id: u64, tag: Option<u32>, room: usize) -> (RibUpdate, Client) {
    let (tx, rx) = mpsc::channel(room);
    let mut up = registration_with_sender(peer_v4(client(n)), session_id, tx);
    let RibUpdate::PeerUp {
        sendable_families,
        export_policy,
        ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = vec![V4];
    *export_policy = tag.map(community_chain);
    (up, Client::new(rx))
}

fn refresh(n: u8) -> RibUpdate {
    RibUpdate::RouteRefreshRequest {
        peer: peer_v4(client(n)),
        session_id: 1,
        afi: V4.0,
        safi: V4.1,
        queued: Arc::new(std::sync::atomic::AtomicBool::new(true)),
    }
}

/// A release with its first page out, and client 0, which was there before.
/// With `collided` the source's first session outlives a second one: the
/// neighbor's routes go out, and End-of-RIB waits for a refresh. With `paged`
/// the table is large enough for a late client to get its rest in pages.
fn mid_release(collided: bool, paged: bool) -> (RibManager, mpsc::Sender<RibUpdate>, Client) {
    let (m, tx, mut early) = mid_release_with(1, collided, paged);
    (m, tx, early.remove(0))
}

/// [`mid_release`] with several clients that were there before.
fn mid_release_with(
    early: u8,
    collided: bool,
    paged: bool,
) -> (RibManager, mpsc::Sender<RibUpdate>, Vec<Client>) {
    let (tx, rx) = mpsc::channel(128);
    let mut m = manager_waiting_for(rx, &[(SOURCE, V4)]);
    m.initial_member_replays.min_routes = paged.then_some(1);
    register_test_peer(&mut m, peer_v4(NEIGHBOR), 1);
    let mut early: Vec<_> = (0..early)
        .map(|n| {
            let (message, client) = up(n, 1, None, 4_096);
            m.handle_update(message);
            client
        })
        .collect();
    let rows = (0..ROWS).map(|n| make_indexed_route(n, NEIGHBOR)).collect();
    m.handle_update(update(NEIGHBOR, rows));
    drain_route_chunks(&mut m);
    if collided {
        for message in receive_only_waiter(peer_v4(SOURCE), 2, &[V4]) {
            m.handle_update(message);
        }
        m.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(SOURCE),
            session_id: 2,
        });
    }
    m.handle_update(end_of_rib(SOURCE, V4));
    while early[0].sent == 0 || m.release_delivery_pending() {
        assert!(m.unicast_release_runnable());
        m.advance_unicast_release();
        for client in &mut early {
            client.read(tokio::time::Instant::now());
        }
    }
    assert!(early[0].sent < ROWS as usize && early[0].markers.is_empty());
    (m, tx, early)
}

/// Read every client each millisecond until `end`.
async fn read_until(clients: &mut [Client], since: tokio::time::Instant, end: Duration) {
    while since.elapsed() < end {
        for client in &mut *clients {
            client.read(since);
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
}

fn paged_late_joins() -> usize {
    crate::manager::slice_timing::group_work()
        .get("paged_late_joins")
        .copied()
        .unwrap_or(0)
}

/// The release takes no time on the paused clock, so each marker's time is the
/// wait behind it. Two clients in one turn would have the same time.
#[tokio::test(start_paused = true)]
async fn late_clients_follow_the_release_without_a_pause() {
    for (paged, own_policy) in [(false, false), (false, true), (true, false), (true, true)] {
        for late in [1_u8, 8, 32] {
            let context = format!("{late} clients, own policy {own_policy}, paged {paged}");
            let (mut m, tx, early) = mid_release(false, paged);
            let mut clients = vec![early];
            for n in 1..=late {
                let tag = own_policy.then(|| TAG + u32::from(n));
                let (message, client) = up(n, 1, tag, 4_096);
                m.handle_update(message);
                clients.push(client);
            }
            let before = paged_late_joins();
            let metrics = m.metrics.clone();
            let actor = tokio::spawn(m.run_actor());
            let since = tokio::time::Instant::now();
            read_until(&mut clients, since, Duration::from_mins(1)).await;
            for (n, client) in clients.iter().enumerate() {
                client.complete(ROWS, &format!("{context}, client {n}"));
                assert_eq!(
                    client.sent, ROWS as usize,
                    "{context}, client {n}: sent twice"
                );
            }
            assert!(clients[0].markers[0] < STEP, "{context}");
            let mut times: Vec<_> = clients[1..].iter().map(|c| c.markers[0]).collect();
            times.sort_unstable();
            let last = *times.last().unwrap();
            assert!(last <= STEP * u32::from(late + 1), "{context}: {last:?}");
            times.dedup();
            assert_eq!(times.len(), usize::from(late), "{context}: shared a turn");
            let expected = if paged { usize::from(late) } else { 0 };
            assert_eq!(paged_late_joins() - before, expected, "{context}");
            assert_paced_fallbacks(&metrics, &[]);
            drop(tx);
            let m = actor.await.unwrap();
            for n in 0..=late {
                let peer = peer_v4(client(n));
                let context = format!("{context}, client {n}");
                assert_eq!(
                    m.grouped_advertised_unicast_lens(peer),
                    Some([ROWS as usize, 0])
                );
                assert!(!m.retain_initial_group_admitted(peer), "{context}");
                assert!(m.pending_group_admitted.get(&peer).is_none(), "{context}");
            }
        }
    }
}

/// A second release ends while a replay of the client is live. The replay that
/// the first release started knows that the routes already sent are current and
/// goes on. An ordinary first table starts over, and that is counted.
#[tokio::test(start_paused = true)]
async fn only_the_replay_of_a_late_client_goes_on_through_a_release() {
    for own in [true, false] {
        let (mut m, _tx, _early) = mid_release(false, true);
        let peer = peer_v4(client(1));
        let (message, mut late) = up(1, 1, None, 4_096);
        let mut message = Some(message);
        if own {
            m.handle_update(message.take().unwrap());
        }
        while m.unicast_release_runnable() {
            m.advance_unicast_release();
        }
        if let Some(message) = message {
            m.handle_update(message);
        }
        let _ = m.resync_dirty_peers_bounded();
        while late.sent == 0 {
            m.service_initial_member_replay();
            late.read(tokio::time::Instant::now());
        }
        assert!(m.is_initial_member_replay(peer), "own {own}");

        m.set_owed_release_open(V4, true);
        assert!(m.track_late_release_join(peer), "own {own}");
        m.set_owed_release_open(V4, false);
        let _ = m.resync_dirty_peers_bounded();
        assert!(m.next_late_release_join().is_none(), "own {own}");
        for _ in 0..100 {
            late.read(tokio::time::Instant::now());
            let _ = m.resync_dirty_peers_bounded();
            m.service_initial_member_replay();
        }
        late.complete(ROWS, &format!("own {own}"));
        assert_eq!(late.sent == ROWS as usize, own, "sent {}", late.sent);
        let counted = [("initial_replay", "selection_release", 1.0)];
        assert_paced_fallbacks(&m.metrics, if own { &[] } else { &counted });
    }
}

fn resync_ticks(metrics: &BgpMetrics) -> f64 {
    ["still_dirty", "owing", "cleared"]
        .map(|outcome| {
            counter_metric_value(
                metrics,
                "bgp_rib_dirty_resync_total",
                &[("outcome", outcome)],
            )
        })
        .iter()
        .sum()
}

/// Clients whose writers have room for one more message take every replay slot
/// and keep it. The others wait for a slot: they do not get their table in one
/// turn, no fallback is counted, and the tick runs once per second. Free slots
/// wake it.
#[tokio::test(start_paused = true)]
async fn late_clients_wait_for_a_replay_slot() {
    let (mut m, tx, early) = mid_release(false, true);
    let mut clients = vec![early];
    let mut writers = Vec::new();
    for n in 1..=66 {
        let (message, client) = up(n, 1, None, 64);
        let RibUpdate::PeerUp { outbound_tx, .. } = &message else {
            unreachable!()
        };
        writers.push(outbound_tx.clone());
        m.handle_update(message);
        clients.push(client);
    }
    while m.unicast_release_runnable() {
        m.advance_unicast_release();
    }
    let room: Vec<_> = writers
        .iter()
        .map(|writer| writer.try_reserve_many(writer.capacity() - 1).unwrap())
        .collect();
    let before = paged_late_joins();
    let metrics = m.metrics.clone();
    let actor = tokio::spawn(m.run_actor());
    let since = tokio::time::Instant::now();
    read_until(&mut clients[..1], since, Duration::from_secs(2)).await;
    let limit = crate::manager::peer_lifecycle::MAX_JOIN_COHORT;
    assert_eq!(paged_late_joins() - before, limit);
    let ticks = resync_ticks(&metrics);
    read_until(&mut clients[..1], since, Duration::from_secs(7)).await;
    let ticks = resync_ticks(&metrics) - ticks;
    assert!(
        (1.0..=6.0).contains(&ticks),
        "{ticks} ticks in five seconds"
    );
    // One client leaves. The next one takes its slot at once.
    tx.try_send(RibUpdate::PeerDown {
        peer: peer_v4(client(1)),
        session_id: 1,
    })
    .unwrap();
    read_until(&mut clients[..1], since, Duration::from_millis(7_015)).await;
    assert_eq!(paged_late_joins() - before, limit + 1);
    clients.remove(1);
    // The next tick sees the room in the writers, at most one second later.
    drop(room);
    drop(writers);
    read_until(&mut clients, since, Duration::from_millis(8_100)).await;
    assert_eq!(paged_late_joins() - before, 66);
    for (n, client) in clients.iter().enumerate() {
        client.complete(ROWS, &format!("client {n}"));
        assert_eq!(client.sent, ROWS as usize, "client {n}");
    }
    assert_paced_fallbacks(&metrics, &[]);
    drop(tx);
    actor.await.unwrap();
}

#[tokio::test(start_paused = true)]
async fn a_refresh_inside_a_release_is_answered_at_its_end() {
    let (m, tx, early) = mid_release(false, false);
    tx.try_send(refresh(0)).unwrap();
    let actor = tokio::spawn(m.run_actor());
    let mut clients = [early];
    read_until(&mut clients, tokio::time::Instant::now(), 2 * STEP).await;
    clients[0].complete(ROWS, "refresh");
    assert_eq!(clients[0].sent, 2 * ROWS as usize);
    drop(tx);
    actor.await.unwrap();
}

/// The end of the release visits its clients in batches. A tick can run between
/// two of them, so each batch with a refresh must wake it again.
#[tokio::test(start_paused = true)]
async fn each_batch_of_refreshes_wakes_the_tick() {
    let (mut m, _tx, mut clients) = mid_release_with(40, false, false);
    for n in 0..40 {
        m.handle_update(refresh(n));
    }
    let latch = Arc::clone(&m.outbound_latch_released);
    let woken = || std::pin::pin!(latch.notified()).enable();
    let mut batches = 0;
    let mut served = 0;
    while m.unicast_release_runnable() {
        m.advance_unicast_release();
        for client in &mut clients {
            client.read(tokio::time::Instant::now());
        }
        let now = clients.iter().filter(|c| !c.markers.is_empty()).count();
        if now > served {
            served = now;
            batches += 1;
            assert!(woken(), "batch {batches}");
        }
    }
    assert_eq!((batches, served), (2, 40));
}

#[derive(Clone, Copy, Debug)]
enum Event {
    /// A waiting client's session ends and it connects again.
    Flap,
    /// Every client gets a new export policy.
    Reload,
    /// The source restarts, and its family waits a second time.
    Hold,
    /// A waiting client does not read for some seconds.
    FullWriter,
}

/// Each event comes when two of eight clients have their routes. The others
/// go on right after it, or after the release that ends a second hold.
#[tokio::test(start_paused = true)]
async fn waiting_clients_are_complete_after_an_event_in_between() {
    for paged in [false, true] {
        for event in [Event::Flap, Event::Reload, Event::Hold, Event::FullWriter] {
            event_in_between(event, paged).await;
        }
    }
}

async fn event_in_between(event: Event, paged: bool) {
    let context = format!("{event:?}, paged {paged}");
    let (m, tx, early) = mid_release(matches!(event, Event::Hold), paged);
    let mut clients = vec![early];
    for n in 1..=8 {
        let blocked = n == 8 && matches!(event, Event::FullWriter);
        let (message, client) = up(n, 1, None, if blocked { 1 } else { 4_096 });
        tx.try_send(message).unwrap();
        clients.push(client);
    }
    let blocked = matches!(event, Event::FullWriter).then(|| clients.pop().unwrap());
    let metrics = m.metrics.clone();
    let actor = tokio::spawn(m.run_actor());
    let since = tokio::time::Instant::now();
    read_until(&mut clients, since, Duration::from_millis(25)).await;
    let served = clients[1..]
        .iter()
        .filter(|c| c.rows.len() == ROWS as usize)
        .count();
    assert_eq!(served, 2, "{context}");

    let mut rows = ROWS;
    let mut tag = vec![];
    let mut wait = STEP * 10;
    let mut old = None;
    match event {
        Event::Flap => {
            tx.try_send(RibUpdate::PeerDown {
                peer: peer_v4(client(8)),
                session_id: 1,
            })
            .unwrap();
            let (message, again) = up(8, 2, None, 4_096);
            tx.try_send(message).unwrap();
            old = Some(std::mem::replace(&mut clients[8], again));
        }
        Event::Reload => {
            tag = vec![TAG];
            for n in 0..=8 {
                let (reply, done) = oneshot::channel();
                tx.try_send(RibUpdate::ReplacePeerExportPolicy {
                    expected_registration: None,
                    peer: peer_v4(client(n)),
                    export_policy: Some(community_chain(TAG)),
                    reply,
                })
                .unwrap();
                done.await.unwrap().unwrap();
            }
            wait = Duration::from_secs(3);
        }
        Event::Hold => {
            for message in receive_only_waiter(peer_v4(SOURCE), 3, &[V4]) {
                tx.try_send(message).unwrap();
            }
            read_until(&mut clients, since, Duration::from_secs(5)).await;
            assert!(clients.iter().all(|c| c.markers.is_empty()), "{context}");
            rows += 1;
            for mut message in [
                update(SOURCE, vec![make_indexed_route(ROWS, SOURCE)]),
                end_of_rib(SOURCE, V4),
            ] {
                if let RibUpdate::RoutesReceived { session_id, .. }
                | RibUpdate::EndOfRib { session_id, .. } = &mut message
                {
                    *session_id = 3;
                }
                tx.try_send(message).unwrap();
            }
        }
        Event::FullWriter => {}
    }
    let end = since.elapsed() + wait;
    read_until(&mut clients, since, end).await;
    if let Some(mut blocked) = blocked {
        let ticks = || resync_ticks(&metrics);
        let before = ticks();
        read_until(&mut clients, since, end + Duration::from_secs(5)).await;
        let spent = ticks() - before;
        assert!(spent <= 6.0, "{spent} ticks beside a full writer");
        assert_eq!(blocked.markers, [] as [Duration; 0]);
        let end = since.elapsed() + Duration::from_secs(5);
        read_until(std::slice::from_mut(&mut blocked), since, end).await;
        clients.push(blocked);
    }
    for (n, client) in clients.iter().enumerate() {
        let context = format!("{context}, client {n}");
        client.complete(rows, &context);
        let wrong = client.rows.values().filter(|sent| **sent != tag).count();
        assert_eq!(wrong, 0, "{context}: rows with another policy");
    }
    if let Some(mut old) = old {
        old.read(since);
        assert!(old.markers.is_empty(), "the old session got a marker");
    }
    drop(tx);
    actor.await.unwrap();
}

/// Every slot has a client that does not read, and two more wait. One replay
/// ends, by a disconnect beside other input or by a reload, and a waiting
/// client gets its slot at once.
#[tokio::test(start_paused = true)]
async fn the_end_of_a_replay_gives_its_slot_to_a_waiting_client() {
    for reload in [false, true] {
        let (mut m, tx, early) = mid_release(false, true);
        let mut clients = vec![early];
        let mut writers = Vec::new();
        for n in 1..=66 {
            let (message, client) = up(n, 1, None, 64);
            let RibUpdate::PeerUp { outbound_tx, .. } = &message else {
                unreachable!()
            };
            writers.push(outbound_tx.clone());
            m.handle_update(message);
            clients.push(client);
        }
        while m.unicast_release_runnable() {
            m.advance_unicast_release();
        }
        let _room: Vec<_> = writers
            .iter()
            .map(|writer| writer.try_reserve_many(writer.capacity() - 1).unwrap())
            .collect();
        let start = paged_late_joins();
        let actor = tokio::spawn(m.run_actor());
        let since = tokio::time::Instant::now();
        // Just behind a tick, so that the next one is far away.
        read_until(&mut clients[..1], since, Duration::from_millis(5_500)).await;
        let limit = crate::manager::peer_lifecycle::MAX_JOIN_COHORT;
        assert_eq!(paged_late_joins() - start, limit);
        let peer = peer_v4(client(1));
        if reload {
            let (reply, _) = oneshot::channel();
            tx.try_send(RibUpdate::ReplacePeerExportPolicy {
                expected_registration: None,
                peer,
                export_policy: Some(community_chain(TAG)),
                reply,
            })
            .unwrap();
        } else {
            let rows = || {
                let rows = (0..3_000).map(|n| make_indexed_route(n, NEIGHBOR));
                update(NEIGHBOR, rows.collect())
            };
            tx.try_send(rows()).unwrap();
            let session_id = 1;
            tx.try_send(RibUpdate::PeerDown { peer, session_id })
                .unwrap();
            tx.try_send(rows()).unwrap();
        }
        read_until(&mut clients[..1], since, since.elapsed() + 3 * STEP).await;
        assert!(paged_late_joins() - start > limit, "reload {reload}");
        actor.abort();
    }
}

/// The session of a late client ends, a release page drops the record of what
/// it was sent, and its first limit installs before the end is handled. The
/// limit must not charge it the group's whole table.
#[test]
fn a_first_limit_charges_an_ended_late_session_nothing() {
    use super::super::outbound_prefix_limits::{apply, limit_config, prepare};

    const LIMIT: u32 = 10;
    let (mut m, _tx, mut early) = mid_release(false, false);
    let peer = peer_v4(client(1));
    let (message, late) = up(1, 1, None, 4_096);
    m.handle_update(message);
    assert!(m.pending_group_admitted.contains_key(&peer));
    drop(late);
    while m.pending_group_admitted.contains_key(&peer) {
        assert!(m.unicast_release_runnable());
        m.advance_unicast_release();
    }
    let group = m.grouped_member_of(peer).unwrap();
    let held = m.group_ribs[&group].table.unicast_prefix_count(Afi::Ipv4);
    assert!(held > LIMIT as usize);

    let config = limit_config(&[(peer, Some(LIMIT), None)], &[]);
    prepare(&mut m, 1, config).unwrap();
    apply(&mut m, 1, true).unwrap();
    let limits = m.outbound_prefix_limit_rows(peer);
    let row = limits.iter().find(|row| row.family == "ipv4_unicast");
    let row = row.unwrap();
    assert_eq!(
        (row.limit, row.usage, row.blocking),
        (Some(LIMIT), 0, false)
    );

    m.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 1,
    });
    while m.unicast_release_runnable() {
        m.advance_unicast_release();
        early.read(tokio::time::Instant::now());
    }
    early.complete(ROWS, "the client that was there before");
}
