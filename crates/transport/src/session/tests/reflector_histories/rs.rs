//! RFC 7947 unicast member histories. Replay with `RS_START=N RS_COUNT=1`.
use super::*;
use ledger::Key;

mod explain;
mod limits;
mod policy;
mod recovery;
mod routes;
mod validation;

pub(super) const RS: u32 = 65001;
pub(super) const V6: Family = (Afi::Ipv6, Safi::Unicast);
/// Origin of the ranking fixture version; no ASPA record covers it.
pub(super) const UNLISTED_ORIGIN: u32 = 65096;

pub(super) fn asn(id: u8) -> u32 {
    if id == 8 {
        4_200_000_008
    } else {
        64500 + u32::from(id)
    }
}

fn prefix(slot: u8) -> Prefix {
    match slot {
        0 | 1 => Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(192, 0, 2, 0), 24 + slot)),
        2..=9 => Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 18, slot, 0), 24)),
        _ => Prefix::V6(Ipv6Prefix::new(
            Ipv6Addr::new(0x2001, 0xdb8, u16::from(slot), 0, 0, 0, 0, 0),
            48,
        )),
    }
}

fn hop(source: u8, version: u8) -> IpAddr {
    Ipv4Addr::new(10, 0, version, source).into()
}

#[derive(Default)]
struct Model {
    paths: BTreeMap<(u8, u8), u8>,
    bulk: Vec<Ipv4NlriEntry>,
    per_client: bool,
    draining: bool,
    long_stale: bool,
    withheld: Option<(u8, u8)>,
    policy: policy::State,
    validation: validation::State,
    ranking: ValidationRanking,
}

impl Model {
    // A separate group for the late joiner. Both modes see the same inputs.
    fn secondary(&self, id: u8) -> bool {
        self.per_client ^ (id == 9)
    }

    // RFC 4271, 7947 §2.3, 7911 and 9494. Paths have distinct lengths
    // except that a replacement can tie its backup (lower router ID wins).
    // No local preference, cost, or MED comparison across neighbor ASes.
    fn compare(&self, seen: &Ledger, id: u8, history: u64, stage: &str) {
        let mut by_slot = BTreeMap::<u8, Vec<_>>::new();
        for (&(source, slot), &version) in &self.paths {
            if self.policy.accepts(source, slot) {
                let (rpki, aspa) = self
                    .validation
                    .preference(source, slot, version, self.ranking);
                by_slot.entry(slot).or_default().push((
                    self.long_stale && source == 1,
                    rpki,
                    aspa,
                    source + u8::from(version == 2),
                    source,
                    version,
                ));
            }
        }
        let mut count = 0;
        for (slot, mut candidates) in by_slot {
            candidates.sort_unstable();
            let add = id == 3 && slot < 10;
            if !add && !self.secondary(id) {
                candidates.truncate(1);
            }
            let mut remaining = if add { 2 } else { 1 };
            for (stale, _, _, _, source, version) in candidates {
                if source == id
                    || self.withheld == Some((id, slot))
                    || (stale && matches!(id, 5 | 6))
                    || (source == 7 && slot < 10 && id != 9)
                    || !routes::allowed(version, id)
                    || !self.policy.allows(source, slot, id)
                    || !self.validation.allows(source, slot, version, id)
                {
                    continue;
                }
                let (mut mp, attrs) = routes::expected(self, source, slot, version, id);
                let p = prefix(slot);
                // RFC 7911 leaves path IDs local to the sender. Match by payload;
                // the ledger independently enforces the lifetime of each wire ID.
                let found = seen.rows.iter().any(|(key, row)| {
                    let Key::Unicast(net, path) = key else {
                        return false;
                    };
                    if *net != p || (!add && *path != 0) {
                        return false;
                    }
                    mp.announced[0].path_id = *path;
                    row.mp == mp && row.attrs == attrs
                });
                assert!(
                    found,
                    "seed {history} {stage} member {id} source {source} version {version}: want {mp:?} {attrs:?}, got {:?}",
                    seen.rows
                        .iter()
                        .filter(|(k, _)| matches!(k, Key::Unicast(net,_) if *net == p))
                        .collect::<Vec<_>>()
                );
                count += 1;
                remaining -= 1;
                if remaining == 0 {
                    break;
                }
            }
        }
        if !self.bulk.is_empty() && id != 2 {
            let (mut mp, attrs) = routes::expected(self, 2, 0, 1, id);
            for entry in &self.bulk {
                let p = Prefix::V4(entry.prefix);
                let row = if id == 3 {
                    seen.rows
                        .iter()
                        .find_map(|(k, r)| {
                            matches!(k, Key::Unicast(net,_) if *net == p).then_some(r)
                        })
                        .unwrap()
                } else {
                    &seen.rows[&Key::Unicast(p, 0)]
                };
                mp.announced[0] = rustbgpd_wire::NlriEntry {
                    prefix: p,
                    path_id: row.mp.announced[0].path_id,
                };
                assert_eq!(row.mp, mp);
                assert_eq!(row.attrs, attrs);
            }
            count += self.bulk.len();
        }
        assert_eq!(
            seen.rows.len(),
            count,
            "seed {history} {stage} member {id} extra rows {:?}",
            seen.rows
        );
    }
}

struct Day {
    w: World,
    input: Model,
}

impl Day {
    async fn new(seed: u64, restart: bool, ranking: ValidationRanking) -> Self {
        let mut day = Self {
            w: World::start(seed, None, restart.then(|| vec![V4, V6]), ranking),
            input: Model {
                per_client: seed % 2 == 1,
                ranking,
                ..Model::default()
            },
        };
        if restart {
            drop(day.w.page.take());
        }
        for id in 1..=if restart { 9 } else { 8 } {
            day.join(id, 1, false).await;
        }
        day
    }

    async fn join(&mut self, id: u8, generation: u64, forwarding: bool) {
        let peer = Box::pin(sessions::member(
            &self.w.tx,
            id,
            generation,
            forwarding,
            self.input.secondary(id),
        ))
        .await;
        self.w.handshake(id, peer).await;
        if id == 4 {
            for (afi, safi) in [V4, V6] {
                self.request(id, rustbgpd_wire::RouteRefreshMessage::new(afi, safi))
                    .await;
            }
        }
    }

    async fn put(&mut self, source: u8, slot: u8, version: u8) {
        self.w
            .send(source, routes::update(source, slot, version))
            .await;
        self.input.paths.insert((source, slot), version);
    }

    async fn erase(&mut self, source: u8, slot: u8) {
        self.w.send(source, routes::update(source, slot, 0)).await;
        self.input.paths.remove(&(source, slot)).unwrap();
    }

    async fn check(&mut self, stage: &str) {
        self.w.barrier().await;
        // A successful replacement can leave paged resync work. Wait for
        // dirty and forced sends to finish, not for the oracle to agree.
        if self.input.withheld.is_none() {
            for tick in 0..=300 {
                let (reply, answer) = oneshot::channel();
                self.w
                    .tx
                    .send(RibUpdate::QueryOutboundConvergence { reply })
                    .await
                    .unwrap();
                let pending = answer.await.unwrap();
                if pending.pending_peers == 0 {
                    break;
                }
                assert!(tick < 300, "seed {} {stage}: {pending:?}", self.w.seed);
                // The next page can need the writer credit held by this one.
                for (&id, peer) in &mut self.w.peers {
                    let frames = capture::flush(peer, vec![]).await;
                    self.w.seen.get_mut(&id).unwrap().record(id, frames);
                }
                tokio::time::advance(Duration::from_millis(100)).await;
            }
        }
        for (&id, peer) in &mut self.w.peers {
            let seen = self.w.seen.get_mut(&id).unwrap();
            let pending = [V4, V6]
                .into_iter()
                .filter(|f| !seen.markers.contains(f))
                .collect();
            seen.record(id, capture::flush(peer, pending).await);
            assert_eq!(
                seen.markers.len(),
                2,
                "seed {} {stage} member {id}",
                self.w.seed
            );
            self.input.compare(seen, id, self.w.seed, stage);
        }
        self.explain(stage).await;
    }

    async fn restart(&self) {
        let mut fresh = Self::new(self.w.seed, true, self.input.ranking).await;
        for (&(source, slot), &version) in &self.input.paths {
            fresh.put(source, slot, version).await;
        }
        fresh.w.collect(None).await;
        for (&id, seen) in &fresh.w.seen {
            assert!(
                seen.rows.is_empty() && seen.markers.is_empty(),
                "seed {} member {id} escaped selection deferral",
                self.w.seed
            );
        }
        for family in [V4, V6] {
            fresh.w.eor(1, family).await;
        }
        fresh.check("selection release").await;
        for (&id, seen) in &fresh.w.seen {
            // Both Add-Path tables were compared as multisets, not by the
            // (session-local) numbers that a fresh speaker is free to change.
            if id != 3 {
                assert_eq!(
                    seen.rows, self.w.seen[&id].rows,
                    "seed {} member {id} restart",
                    self.w.seed
                );
            }
        }
    }

    // Cross the shipped 1,024-row page boundary too. One such table per
    // block of histories keeps the ordinary suite small.
    async fn bulk(&mut self, announce: bool) {
        let template = routes::update(2, 0, 1).parse(true, false, &[]).unwrap();
        if announce {
            self.input.bulk = (0..1025u16)
                .map(|n| {
                    let [a, b] = n.to_be_bytes();
                    Ipv4NlriEntry {
                        prefix: Ipv4Prefix::new(Ipv4Addr::new(172, 16 + a, b, 0), 24),
                        path_id: 0,
                    }
                })
                .collect();
        }
        for chunk in self.input.bulk.chunks(400) {
            let msg = if announce {
                UpdateMessage::build(
                    chunk,
                    &[],
                    &template.attributes,
                    true,
                    false,
                    Ipv4UnicastMode::Body,
                )
            } else {
                UpdateMessage::build(&[], chunk, &[], true, false, Ipv4UnicastMode::Body)
            };
            self.w.send(2, msg).await;
        }
        if !announce {
            self.input.bulk.clear();
        }
    }

    async fn traffic(&mut self, draw: &mut impl FnMut() -> u64) {
        let mut events = [
            (1, 0),
            (2, 0),
            (1, 10),
            (2, 10),
            (1, 1),
            (8, 2),
            (7, 3),
            (7, 11),
        ];
        for i in (1..events.len()).rev() {
            events.swap(
                i,
                usize::try_from(draw() % u64::try_from(i + 1).unwrap()).unwrap(),
            );
        }
        for (source, slot) in events {
            self.put(source, slot, 1).await;
        }
        let full = self.w.seed % 3000 == 2;
        if full {
            self.bulk(true).await;
        }
        self.check("initial overlap").await;
        self.join(9, 1, false).await;
        let resume = self.w.page.take().unwrap().await.unwrap();
        // Queue a real UPDATE between the founder's scan and its next turn.
        let slot = if draw() & 1 == 0 { 0 } else { 10 };
        self.put(1, slot, 2).await;
        resume.send(()).unwrap();
        self.check("replace during join").await;
        if full {
            self.bulk(false).await;
        }
        self.put(1, slot, 1).await;
        self.check("restore").await;
        self.w.slow(true).await;
        for version in [2, 1] {
            self.put(1, 1, version).await;
            self.w.barrier().await;
            for (&id, peer) in &mut self.w.peers {
                if id != 6 {
                    let seen = self.w.seen.get_mut(&id).unwrap();
                    seen.record(id, capture::flush(peer, vec![]).await);
                    self.input.compare(seen, id, self.w.seed, "slow sibling");
                }
            }
        }
        assert!(!self.w.peers[&6].session.outbound_rx.is_empty());
        self.check("slow catchup").await;
        self.w.slow(false).await;
        if self.w.seed & 8 == 0 {
            self.maintenance().await;
        }
        for (source, slot) in events {
            if !matches!((source, slot), (1, 0 | 10) | (2, 0)) {
                self.erase(source, slot).await;
            }
        }
        self.check("withdraw").await;
    }

    async fn maintenance(&mut self) {
        for enabled in [true, false] {
            self.w.drain(enabled).await;
            self.input.draining = enabled;
            tokio::time::advance(Duration::from_secs(1)).await;
            self.check(if enabled { "drain" } else { "undo" }).await;
        }
    }
}

async fn history(seed: u64, ranking: ValidationRanking) {
    let mut draw = generator(seed);
    let mut day = Day::new(seed, false, ranking).await;
    Box::pin(day.traffic(&mut draw)).await;
    for version in [
        3 + u8::try_from(seed % 12).unwrap(),
        3 + u8::try_from(draw() % 12).unwrap(),
        15 + u8::try_from(seed % 6).unwrap(),
        1,
    ] {
        day.put(1, 0, version).await;
        day.check("controls").await;
    }
    let mode = draw() % 5;
    // Basic import refresh leaves a five-minute GR embargo. Exercise the
    // ordinary retention modes before opening that separate window.
    for step in 0..4 {
        match (seed + step) % 4 {
            0 => Box::pin(day.validate_tables()).await,
            1 => Box::pin(day.refreshes()).await,
            2 => Box::pin(day.limits()).await,
            _ => Box::pin(day.recover(mode)).await,
        }
    }
    Box::pin(day.policies()).await;
    if seed & 8 != 0 {
        day.maintenance().await;
    }
    day.check("final").await;
    Box::pin(day.restart()).await;
}

#[tokio::test(start_paused = true)]
async fn route_server_histories() {
    let start = std::env::var("RS_START").map_or(0, |v| v.parse::<u64>().unwrap());
    let count = std::env::var("RS_COUNT").map_or(24, |v| v.parse::<u64>().unwrap());
    assert!(count > 0);
    for seed in start..start + count {
        for ranking in [ValidationRanking::Off, ValidationRanking::On] {
            let begin = Instant::now();
            let run = async {
                let work = Box::pin(history(seed, ranking));
                match seed % 3 {
                    0 => RibManager::bench_history_rows(1, work).await,
                    1 => RibManager::bench_history_rows(4, work).await,
                    _ => work.await,
                }
            };
            tokio::select! {
                ()=Box::pin(run)=>{},
                ()=async {while begin.elapsed()<Duration::from_secs(15){tokio::task::yield_now().await;}}=>panic!("seed {seed} {ranking:?} stalled"),
            }
        }
    }
}
