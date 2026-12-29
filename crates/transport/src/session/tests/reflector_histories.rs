//! Replay a failure with `REFLECTOR_START` and `REFLECTOR_COUNT=1`.
use super::*;
use ledger::Ledger;
use reference::Input;
use rustbgpd_rib::{
    RibManager, SelectionDeferralConfig, SelectionDeferralWaiterConfig, ValidationRanking,
};
use rustbgpd_wire::{EvpnRoute, ExtendedCommunity, MpReachNlri, MpUnreachNlri, RtcNlri};
use std::collections::BTreeMap;

mod capture;
mod fixtures;
mod ledger;
mod operations;
mod reference;
mod rs;
mod sessions;
mod validation;

type Family = (Afi, Safi);
type Tx = mpsc::Sender<RibUpdate>;
const RTC: Family = (Afi::Ipv4, Safi::RtConstrain);
const V4: Family = (Afi::Ipv4, Safi::Unicast);
const CLUSTER: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 254);
const VPN: Family = (Afi::Ipv4, Safi::MplsVpn);

fn addr(id: u8) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 0, id)
}
fn families(id: u8) -> Vec<Family> {
    if id == 8 {
        return vec![V4, (Afi::Ipv6, Safi::Unicast)];
    }
    if id == 9 {
        return vec![(Afi::Ipv6, Safi::Unicast)];
    }
    let mut all = vec![
        V4,
        VPN,
        (Afi::Ipv6, Safi::MplsVpn),
        (Afi::Ipv4, Safi::LabeledUnicast),
        (Afi::Ipv6, Safi::LabeledUnicast),
        (Afi::L2Vpn, Safi::Evpn),
        (Afi::BgpLs, Safi::BgpLs),
        (Afi::BgpLs, Safi::BgpLsVpn),
    ];
    if (3..=5).contains(&id) {
        all.push(RTC);
    }
    all
}

// A separate unicast group provides an unfinished job without leaking
// filler routes into the MP clients' tables.
fn backbone() -> MpReachNlri {
    MpReachNlri::unicast(
        Afi::Ipv6,
        "2001:db8::8".parse().unwrap(),
        (1..=16)
            .map(|i| rustbgpd_wire::NlriEntry {
                path_id: 0,
                prefix: Prefix::V6(Ipv6Prefix::new(
                    Ipv6Addr::new(0x2001, 0xdb8, i, 0, 0, 0, 0, 0),
                    48,
                )),
            })
            .collect(),
    )
}

struct Peer {
    // Drop the capture side first (see World::drop).
    wire: TcpStream,
    session: PeerSession,
}
struct World {
    tx: Tx,
    _queries: mpsc::Sender<RibUpdate>,
    actor: tokio::task::JoinHandle<()>,
    peers: BTreeMap<u8, Peer>,
    seen: BTreeMap<u8, Ledger>,
    seed: u64,
    page: Option<oneshot::Receiver<oneshot::Sender<()>>>,
}
impl Drop for World {
    fn drop(&mut self) {
        self.actor.abort();
        // All wire observations are over. Reset only the remaining capture
        // sockets so parallel histories don't exhaust loopback ports in
        // TIME_WAIT. In-history disconnects still use the session's close.
        for peer in self.peers.values() {
            let _ = socket2::SockRef::from(&peer.wire).set_linger(Some(Duration::ZERO));
        }
    }
}

fn announce(mp: MpReachNlri, source: u8, version: u8) -> UpdateMessage {
    let mut attrs = vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::LocalPref(100),
    ];
    if mp.safi != Safi::RtConstrain {
        attrs.push(PathAttribute::Communities(vec![
            0xfc00_0000 + u32::from(version),
        ]));
    }
    if matches!(mp.safi, Safi::Evpn | Safi::MplsVpn) {
        attrs.push(PathAttribute::ExtendedCommunities(vec![
            ExtendedCommunity::new(0x0002_fde8_0000_0000 + u64::from(version)),
        ]));
    }
    if source == 7 {
        attrs.push(PathAttribute::OriginatorId(addr(91)));
        attrs.push(PathAttribute::ClusterList(vec![addr(90)]));
    }
    nonunicast_update(attrs, mp, None, false)
}

impl World {
    fn start(
        seed: u64,
        cluster: Option<Ipv4Addr>,
        wait: Option<Vec<Family>>,
        ranking: ValidationRanking,
    ) -> Self {
        let (tx, rx) = mpsc::channel(512);
        let (queries, qrx) = mpsc::channel(8);
        let mut manager = RibManager::new(rx, qrx, None, cluster, BgpMetrics::new())
            .with_validation_ranking(ranking);
        if let Some(families) = wait {
            let timeout = Duration::from_secs(30);
            let waiters = vec![SelectionDeferralWaiterConfig {
                peer: PeerId::from_ipv4(addr(1)).into(),
                families,
            }];
            let now = tokio::time::Instant::now();
            manager = manager
                .with_selection_deferral(SelectionDeferralConfig {
                    timeout,
                    waiters: waiters.clone(),
                })
                .with_eor_source_wait(waiters, now, now + timeout);
        }
        let (ready, page) = oneshot::channel();
        let actor = tokio::spawn(manager.with_bench_history_pages(ready).run());
        Self {
            tx,
            _queries: queries,
            actor,
            peers: BTreeMap::new(),
            seen: BTreeMap::new(),
            seed,
            page: Some(page),
        }
    }

    async fn new(seed: u64, restart: bool, ranking: ValidationRanking) -> Self {
        let mut world = Self::start(seed, Some(CLUSTER), restart.then(|| families(1)), ranking);
        world.load_validation_tables().await;
        for id in 1..=8 {
            world.join(id, 1, false).await;
        }
        // Peer 4 defers its IPv4 table until its first ORF request.
        world.refresh(4, true).await;
        world.send(8, announce(backbone(), 8, 1)).await;
        world.barrier().await;
        world
    }

    async fn overlap(&mut self, slot: u64, event: impl AsyncFnOnce(&mut Self)) {
        if self.seed % 14 != slot {
            event(self).await;
            return;
        }
        self.join(9, 1, false).await;
        let resume = self.page.take().unwrap().await.unwrap();
        // Submit before the next page. Commands that wait for the manager's
        // acknowledgment must finish after releasing the actor.
        let mut event = Box::pin(event(self));
        tokio::select! {
            biased;
            ()=&mut event=>{resume.send(()).unwrap();}
            ()=std::future::ready(())=>{resume.send(()).unwrap();event.await;}
        }
    }

    async fn join(&mut self, id: u8, generation: u64, forwarding: bool) {
        let peer = sessions::connect(&self.tx, id, generation, forwarding).await;
        self.handshake(id, peer).await;
    }

    async fn handshake(&mut self, id: u8, mut peer: Peer) {
        assert!(matches!(
            read_single_bgp_message(&mut peer.wire).await,
            Message::Open(_)
        ));
        assert!(matches!(
            read_single_bgp_message(&mut peer.wire).await,
            Message::Keepalive
        ));
        self.peers.insert(id, peer);
        self.seen.insert(id, Ledger::default());
    }

    async fn send(&mut self, id: u8, update: UpdateMessage) {
        let session = &mut self.peers.get_mut(&id).unwrap().session;
        session.process_update(update).await;
        session.flush_rib_backlog().await;
        assert_eq!(
            session.fsm.state(),
            SessionState::Established,
            "seed {} speaker {id}",
            self.seed
        );
    }

    async fn eor(&mut self, id: u8, family: Family) {
        let attrs = if family == V4 {
            vec![]
        } else {
            vec![PathAttribute::MpUnreachNlri(Box::new(
                empty_nonunicast_unreach(family.0, family.1),
            ))]
        };
        self.send(
            id,
            UpdateMessage::build(&[], &[], &attrs, true, false, Ipv4UnicastMode::Body),
        )
        .await;
    }

    async fn path(&mut self, input: &mut Input, key: (u8, u8, u8), version: u8) {
        let (kind, rd, source) = key;
        self.send(source, validation::update(kind, rd, source, version))
            .await;
        input.paths.insert(key, version);
    }

    async fn erase(&mut self, input: &mut Input, key: (u8, u8, u8), malformed: bool) {
        let (kind, rd, source) = key;
        let mp = fixtures::reach(kind, rd, source, input.paths.remove(&key).unwrap());
        self.send(
            source,
            if malformed {
                fixtures::taw(&mp)
            } else {
                fixtures::withdraw(&mp)
            },
        )
        .await;
    }

    async fn interest(&mut self, input: &mut Input, id: u8, target: u8, add: bool) {
        let mp = fixtures::membership(target);
        let update = if add {
            assert!(input.interest.insert((id, target)));
            announce(mp, id, 0)
        } else {
            assert!(input.interest.remove(&(id, target)));
            fixtures::withdraw(&mp)
        };
        self.send(id, update).await;
        // Regaining interest can start a private table without another
        // End-of-RIB. A best-route query can pass that walk between pages.
        if add {
            let peer = self.peers[&id].session.rib_peer();
            loop {
                let (reply, pending) = oneshot::channel();
                self.tx
                    .send(RibUpdate::HistoryVpnScanPending { peer, reply })
                    .await
                    .unwrap();
                if !pending.await.unwrap() {
                    break;
                }
                tokio::time::advance(Duration::from_millis(1)).await;
            }
        }
    }

    async fn barrier(&self) {
        let (reply, done) = oneshot::channel();
        self.tx
            .send(RibUpdate::QueryBestRoutes {
                deadline: tokio::time::Instant::now() + Duration::from_secs(30),
                reply,
            })
            .await
            .unwrap();
        done.await.unwrap();
    }

    async fn collect(&mut self, held: Option<&[u8]>) {
        self.barrier().await;
        for (&id, peer) in &mut self.peers {
            // A query may overtake a paged join or release. Its reply is
            // not proof that the terminal envelope reached the writer.
            let ledger = self.seen.get_mut(&id).unwrap();
            let mut pending = families(id);
            pending.retain(|&f| {
                !ledger.markers.contains(&f)
                    && held.is_some_and(|peers| {
                        !peers.contains(&id) || !matches!(f.1, Safi::MplsVpn | Safi::Evpn)
                    })
            });
            let messages = capture::flush(peer, pending).await;
            ledger.record(id, messages);
        }
    }

    async fn check(&mut self, input: &Input, stage: &str, held: &[u8]) {
        self.collect(Some(held)).await;
        for &id in self.peers.keys() {
            let seen = &self.seen[&id];
            let expected = input.expected(id);
            for (key, want) in &expected {
                assert_eq!(
                    seen.rows.get(key),
                    Some(want),
                    "seed {} {stage} peer {id} {key:?}",
                    self.seed
                );
            }
            for key in seen.rows.keys() {
                assert!(
                    expected.contains_key(key),
                    "seed {} {stage} peer {id} unexpected {key:?}",
                    self.seed
                );
            }
            let mut markers = families(id);
            if held.contains(&id) {
                markers.retain(|&(_, s)| !matches!(s, Safi::MplsVpn | Safi::Evpn));
            }
            assert!(
                seen.markers.len() == markers.len()
                    && markers.iter().all(|f| seen.markers.contains(f)),
                "seed {} {stage} peer {id} EOR {:?} expected {markers:?}",
                self.seed,
                seen.markers
            );
        }
    }
}

async fn replay(seed: u64, input: &Input) -> World {
    let mut fresh = World::new(seed, true, input.ranking).await;
    let mut loaded = Input::default();
    drop(fresh.page.take());
    fresh.join(9, 1, false).await;
    fresh.policy(&mut loaded, true).await;
    fresh.policy(&mut loaded, false).await;
    for (&key, &version) in &input.paths {
        fresh.path(&mut loaded, key, version).await;
    }
    for &(id, target) in &input.interest {
        fresh.interest(&mut loaded, id, target, true).await;
    }
    for id in [3, 4] {
        fresh.eor(id, RTC).await;
    }
    fresh.collect(None).await;
    for (&id, ledger) in &fresh.seen {
        if id < 8 {
            assert!(
                ledger.rows.values().all(|r| r.mp.safi == Safi::RtConstrain),
                "seed {seed} selection escaped before EOR"
            );
        }
    }
    for f in families(1) {
        fresh.eor(1, f).await;
    }
    fresh.barrier().await;
    tokio::time::advance(Duration::from_secs(61)).await;
    fresh.check(input, "restart", &[]).await;
    fresh
}

async fn restart_source(world: &mut World, input: &mut Input, mode: u64) {
    let hard = mode == 0;
    let preserved = mode % 2 == 1;
    let mut old = world.peers.remove(&1).unwrap();
    sessions::disconnect(&mut old, hard).await;
    if hard {
        input.paths.retain(|&(_, _, s), _| s != 1);
    }
    world.check(input, "disconnect", &[]).await;
    if mode >= 3 {
        tokio::time::advance(Duration::from_secs(121)).await;
        while world.peers[&2].session.outbound_rx.is_empty() {
            tokio::task::yield_now().await;
        }
        input.long_stale = Some(1);
        world.check(input, "long-lived", &[]).await;
    }
    world.join(1, 2, preserved).await;
    if !preserved {
        input.paths.retain(|&(_, _, s), _| s != 1);
    }
    world.check(input, "reconnect", &[]).await;
    world.path(input, (0, 1, 1), 2).await;
    for f in families(1) {
        world.eor(1, f).await;
    }
    input.paths.retain(|&key, _| key.2 != 1 || key == (0, 1, 1));
    input.long_stale = None;
    world.check(input, "sweep", &[]).await;
}

async fn refreshes(w: &mut World, input: &Input) {
    // Basic refresh owes a second End-of-RIB. Enhanced refresh instead
    // brackets the replay with BoRR and EoRR (RFC 7313).
    w.seen.get_mut(&5).unwrap().markers.retain(|f| *f != VPN);
    w.overlap(8, async |w| {
        w.refresh(4, false).await;
        w.refresh(5, false).await;
    })
    .await;
    w.check(input, "refresh", &[]).await;
    assert_eq!(w.seen[&4].refresh, [(1, 128, 1), (1, 128, 2)]);
    assert_eq!(w.seen[&5].refresh, []);
    for id in [4, 5] {
        assert!(w.seen[&id].sent.contains(&VPN));
    }
    w.overlap(12, async |w| w.refresh(4, true).await).await;
    w.check(input, "ORF", &[]).await;
    assert_eq!(w.seen[&4].refresh, [(1, 1, 1), (1, 1, 2)]);
}

fn generator(seed: u64) -> impl FnMut() -> u64 {
    let mut rng = seed.wrapping_add(1);
    move || {
        rng ^= rng << 13;
        rng ^= rng >> 7;
        rng ^= rng << 17;
        rng
    }
}

async fn day(seed: u64, ranking: ValidationRanking) {
    let mut w = World::new(seed, false, ranking).await;
    let mut input = Input {
        ranking,
        ..Input::default()
    };
    let mut draw = generator(seed);
    let kind = u8::try_from(seed % 11).unwrap();
    let key = (kind, 1, 1);
    let backup = (kind, 1, 2);
    let mut events = [
        key,
        backup,
        (0, 2, 7),
        (1, 2, 1),
        (2, 1, 2),
        (9, 1, 7),
        (5, 2, 2),
    ];
    for i in (1..events.len()).rev() {
        events.swap(
            i,
            usize::try_from(draw() % u64::try_from(i + 1).unwrap()).unwrap(),
        );
    }
    w.overlap(0, async |w| {
        for k in events {
            w.path(&mut input, k, 1).await;
        }
        for (k, version) in [
            ((validation::KIND, 1, 2), 1),
            ((validation::KIND, 1, 7), 1),
            ((validation::KIND, 2, 2), 1),
            ((validation::KIND, 2, 7), 2),
            ((validation::KIND, 3, 2), 1),
            ((validation::KIND, 3, 7), 2),
        ] {
            w.path(&mut input, k, version).await;
        }
    })
    .await;
    w.check(&input, "empty membership", &[3, 4, 5]).await;
    w.overlap(1, async |w| w.interest(&mut input, 3, 1, true).await)
        .await;
    w.interest(&mut input, 4, 0, true).await;
    w.overlap(2, async |w| {
        for id in [3, 4] {
            w.eor(id, RTC).await;
        }
    })
    .await;
    w.check(&input, "late interest", &[5]).await;
    w.overlap(3, async |w| w.path(&mut input, key, 2).await)
        .await;
    w.interest(&mut input, 3, 2, true).await;
    w.interest(&mut input, 3, 1, false).await;
    w.check(&input, "replace", &[5]).await;
    let malformed = draw() & 1 == 0;
    w.overlap(4, async |w| w.erase(&mut input, key, malformed).await)
        .await;
    w.check(&input, "backup", &[5]).await;
    w.overlap(10, async |w| w.erase(&mut input, backup, false).await)
        .await;
    w.overlap(11, async |w| w.interest(&mut input, 4, 0, false).await)
        .await;
    w.check(&input, "withdraw", &[5]).await;
    w.overlap(5, async |w| w.slow(true).await).await;
    // Leave peer 6 unread while the other writers consume the change.
    let mut late = [key, (0, 1, 1), (1, 2, 1)];
    late.rotate_left(usize::try_from(draw() % 3).unwrap());
    for path in late {
        w.path(&mut input, path, 1).await;
        w.barrier().await;
        for (&id, peer) in &mut w.peers {
            if id != 6 {
                let messages = capture::flush(peer, vec![]).await;
                w.seen.get_mut(&id).unwrap().record(id, messages);
            }
        }
    }
    assert!(!w.peers[&6].session.outbound_rx.is_empty());
    w.interest(&mut input, 4, 0, true).await;
    w.check(&input, "before timer", &[5]).await;
    tokio::time::advance(Duration::from_secs(61)).await;
    w.check(&input, "RTC timeout", &[]).await;
    w.slow(false).await;
    w.interest(&mut input, 5, 1, true).await;
    let first = draw() & 1 == 0;
    w.overlap(6, async |w| w.policy(&mut input, first).await)
        .await;
    w.policy(&mut input, !first).await;
    w.check(&input, "reload", &[]).await;
    w.overlap(7, async |w| w.drain(true).await).await;
    input.draining = true;
    w.check(&input, "drain", &[]).await;
    w.drain(false).await;
    input.draining = false;
    refreshes(&mut w, &input).await;
    w.overlap(13, async |w| w.path(&mut input, backup, 1).await)
        .await;
    w.check(&input, "tie before restart", &[]).await;
    let mode = draw() % 5;
    w.overlap(9, async |w| {
        Box::pin(restart_source(w, &mut input, mode)).await;
    })
    .await;
    let fresh = replay(seed, &input).await;
    for (&id, view) in &w.seen {
        assert_eq!(view.rows, fresh.seen[&id].rows, "seed {seed} peer {id}");
    }
}

#[tokio::test(start_paused = true)]
async fn mixed_reflector_histories() {
    let start = std::env::var("REFLECTOR_START").map_or(0, |v| v.parse::<u64>().unwrap());
    let count = std::env::var("REFLECTOR_COUNT").map_or(44, |v| v.parse::<u64>().unwrap());
    assert!(count > 0);
    for seed in start..start + count {
        for ranking in [ValidationRanking::Off, ValidationRanking::On] {
            let begin = Instant::now();
            tokio::select! {
                ()=Box::pin(RibManager::bench_history_rows(1, day(seed, ranking)))=>{},
                ()=async {while begin.elapsed()<Duration::from_secs(15){tokio::task::yield_now().await;}}=>panic!("seed {seed} {ranking:?} stalled"),
            }
        }
    }
}
