//! Random histories of one neighbor, seen by two BMP collectors.
//!
//! The session, the RIB and the BMP manager are the real ones. The neighbor
//! announces, withdraws, sends a malformed UPDATE, answers route refreshes,
//! flaps with and without graceful restart, and the operator changes the
//! import policy and `retain_pre_policy`. The collectors read at different
//! speeds, and connect and leave at any time.
//!
//! Whenever the neighbor is quiet, the post-policy view of each collector is
//! what the neighbor has announced and policy permits. The pre-policy view is
//! all that the neighbor has announced if the collector saw the session start
//! or connected while the kept routes were complete, and nothing was lost on
//! the way; otherwise every route in it is still the neighbor's latest.
//!
//! `BMP_HISTORY_SEEDS=FIRST..END` selects the seeds.

use std::collections::VecDeque;

use rustbgpd_bmp::{BmpControlEvent, BmpManager, BmpMonitorFilter, BmpPostDumpRequest, BmpVersion};
use rustbgpd_wire::{AddPathFamily, GracefulRestartFamily};

use super::*;
use crate::handle::ImportPolicyInstall;
use crate::session::bmp_pre::TEST_PAGE_SIZE;
use crate::session::shared_group::ControlHead;
use crate::session::tests::pre_established::to_open_confirm;

const SEEDS: u64 = 1_000;
const STEPS: u32 = 40;
const KEYS: u32 = 12;
const UNICAST: [(Afi, Safi); 2] = [V4, V6];

/// MED, AS path and whether it has the community that a policy denies.
type Value = (u32, Vec<u32>, bool);
type Table = BTreeMap<Key, Value>;

fn family(key: &Key) -> usize {
    usize::from(matches!(key.0, Prefix::V6(_)))
}

fn chain(policy: u32) -> PolicyChain {
    if policy == 0 {
        import_chain(vec![])
    } else {
        tagged_or_invalid_deny()
    }
}

/// How the UPDATEs of the current connection are framed.
#[derive(Clone, Copy, Debug, Default)]
struct Framing {
    as4: bool,
    add_path: bool,
}

impl Framing {
    fn families(self) -> &'static [(Afi, Safi)] {
        if self.add_path { &[V4] } else { &[] }
    }
}

#[derive(Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts of a test model"
)]
struct Collector {
    rows: Option<mpsc::Receiver<Bytes>>,
    generation: u64,
    bootstrapping: bool,
    /// Pre-policy and post-policy.
    views: [Table; 2],
    /// Families with an End-of-RIB since the last Peer Up, per view.
    ended: [[bool; 2]; 2],
    up: bool,
    /// The pre-policy view must be whole once all is read.
    whole: bool,
    /// Connected after the session started: it depends on the table.
    late: bool,
    /// The event queue can lose changes. The session then sends Peer Down and
    /// Peer Up, and the pre-policy view starts empty until the next connection.
    lossy: bool,
}

impl Collector {
    fn clear(&mut self) {
        self.views = Default::default();
        self.ended = Default::default();
        self.up = false;
        self.whole = false;
    }

    /// One message, `live` or from the bootstrap.
    fn apply(&mut self, message: &Bytes, framing: Framing, live: bool) {
        match message[5] {
            0 => {}
            2 => return self.clear(),
            3 => {
                self.clear();
                self.up = true;
                self.whole = live && !self.lossy;
                self.late = !live;
                return;
            }
            other => panic!("unexpected BMP message type {other}"),
        }
        assert!(self.up, "a route without a Peer Up");
        let flags = message[7];
        let legacy = if framing.as4 { 0 } else { 0x20 };
        assert_eq!(flags & !0x40, legacy, "per-peer flags {flags:#x}");
        let view = usize::from(flags & 0x40 != 0);
        let Message::Update(update) = rustbgpd_wire::decode_message(
            &mut message.slice(48..),
            rustbgpd_wire::EXTENDED_MAX_MESSAGE_LEN,
        )
        .unwrap() else {
            panic!("a BMP route is not an UPDATE");
        };
        let revised = update
            .parse_revised(framing.as4, false, framing.add_path, framing.families())
            .unwrap();
        if let Some(family) = revised.update.end_of_rib_family() {
            self.ended[view][usize::from(family == V6)] = true;
            return;
        }
        let refused = !revised.malformed.is_empty();
        assert!(!refused || view == 0, "a malformed route after policy");
        let (mut gone, mut new, mut value) = (Vec::new(), Vec::new(), (0, Vec::new(), false));
        let update = revised.update;
        let body = |entry: &Ipv4NlriEntry| (Prefix::V4(entry.prefix), entry.path_id);
        gone.extend(update.withdrawn.iter().map(body));
        new.extend(update.announced.iter().map(body));
        for attribute in &update.attributes {
            match attribute {
                PathAttribute::MpReachNlri(mp) => {
                    new.extend(mp.announced.iter().map(|e| (e.prefix, e.path_id)));
                }
                PathAttribute::MpUnreachNlri(mp) => {
                    gone.extend(mp.withdrawn.iter().map(|e| (e.prefix, e.path_id)));
                }
                PathAttribute::Med(med) => value.0 = *med,
                PathAttribute::AsPath(path) => {
                    for segment in &path.segments {
                        if let AsPathSegment::AsSequence(asns) = segment {
                            value.1.extend(asns);
                        }
                    }
                }
                PathAttribute::Communities(list) => value.2 = list.contains(&DENY),
                _ => {}
            }
        }
        for key in gone {
            self.views[view].remove(&key);
        }
        for key in new {
            if refused {
                self.views[view].remove(&key);
            } else {
                self.views[view].insert(key, value.clone());
            }
        }
    }

    fn read(&mut self, most: usize, framing: Framing) -> usize {
        let mut read = 0;
        while read < most
            && !self.bootstrapping
            && let Some(rows) = self.rows.as_mut()
        {
            match rows.try_recv() {
                Ok(message) => self.apply(&message, framing, true),
                Err(mpsc::error::TryRecvError::Empty) => break,
                Err(mpsc::error::TryRecvError::Disconnected) => {
                    self.rows = None;
                    self.clear();
                    break;
                }
            }
            read += 1;
        }
        read
    }
}

#[derive(Default)]
struct Neighbor {
    /// What it announces on this connection, sent or not.
    standing: Table,
    /// Not sent yet on this connection.
    unsent: VecDeque<Key>,
    /// Families that owe the End-of-RIB of this connection.
    owes_end: [bool; 2],
    asked: VecDeque<usize>,
    /// The rest of a refresh of each family.
    answering: [Option<VecDeque<Key>>; 2],
}

struct World {
    session: PeerSession,
    _commands: mpsc::Sender<PeerCommand>,
    frames: mpsc::UnboundedReceiver<Bytes>,
    control: mpsc::Sender<BmpControlEvent>,
    collectors: [Collector; 2],
    neighbor: Neighbor,
    framing: Framing,
    enhanced: bool,
    connection: Option<TcpStream>,
    policy: u32,
    med: u32,
    _queries: mpsc::Sender<RibUpdate>,
}

fn address(id: usize) -> std::net::SocketAddr {
    format!("127.0.0.1:{}", 11_019 + id).parse().unwrap()
}

impl World {
    fn new(retain: bool, enhanced: bool, queue: usize) -> Self {
        // Registering all metrics takes a third of the time of a history.
        static METRICS: std::sync::LazyLock<BgpMetrics> = std::sync::LazyLock::new(BgpMetrics::new);
        let mut peer = PeerConfig::new(65001, 65002, Ipv4Addr::new(10, 0, 0, 1));
        peer.families = UNICAST.to_vec();
        peer.add_path_receive = true;
        peer.graceful_restart = true;
        peer.gr_restart_time = 120;
        let mut config = TransportConfig::new(peer, "10.0.0.2:179".parse().unwrap());
        config.retain_pre_policy = retain;
        config.bmp_rib_in_pre = true;
        config.bmp_rib_in_post = true;
        let metrics = METRICS.clone();
        let (commands, command_rx) = mpsc::channel(8);
        let (rib_tx, rib_rx) = mpsc::channel(4_096);
        let (queries, query_rx) = mpsc::channel(8);
        let (events, event_rx) = mpsc::channel(queue);
        let (control, control_rx) = mpsc::channel(8);
        let (dumps, mut dump_rx) = mpsc::channel::<BmpPostDumpRequest>(8);
        let filter = BmpMonitorFilter {
            rib_in_pre: true,
            rib_in_post: true,
            ..BmpMonitorFilter::default()
        };
        let collectors = (0..2).map(|id| (address(id), filter, BmpVersion::V3));
        let manager = BmpManager::new(event_rx, control_rx, collectors.collect(), metrics.clone())
            .with_rib_in_post(dumps);
        let rib = rustbgpd_rib::RibManager::new(rib_rx, query_rx, None, None, metrics.clone())
            .with_bmp_in_post_tx(events.clone())
            .with_bmp_in_post_loss(manager.rib_in_post_loss_signal());
        tokio::spawn(rib.run());
        tokio::spawn(manager.run());
        let forward = queries.clone();
        tokio::spawn(async move {
            while let Some(request) = dump_rx.recv().await {
                let query = RibUpdate::QueryBmpInPostDump {
                    neighbors: request.neighbors,
                    connections: request.connections,
                    cursor: request.cursor,
                    reply: request.reply,
                };
                if forward.send(query).await.is_err() {
                    return;
                }
            }
        });
        let mut session = PeerSession::new(
            config,
            metrics,
            command_rx,
            rib_tx,
            Some(chain(0)),
            None,
            None,
            Some(events),
            None,
            false,
        );
        session.session_identity = crate::SessionIdentity::primary(17);
        session.set_bmp_pre_commands(Some(commands.downgrade()));
        Self {
            session,
            _commands: commands,
            frames: mpsc::unbounded_channel().1,
            control,
            collectors: std::array::from_fn(|_| Collector {
                lossy: queue < 1_024,
                ..Collector::default()
            }),
            neighbor: Neighbor::default(),
            framing: Framing::default(),
            enhanced,
            connection: None,
            policy: 0,
            med: 0,
            _queries: queries,
        }
    }

    /// `restarting`: graceful restart is negotiated, with this Restart State.
    async fn up(&mut self, framing: Framing, restarting: Option<bool>) {
        let mut capabilities: Vec<_> = UNICAST
            .map(|(afi, safi)| Capability::MultiProtocol { afi, safi })
            .into();
        capabilities.push(Capability::RouteRefresh);
        if self.enhanced {
            capabilities.push(Capability::EnhancedRouteRefresh);
        }
        if framing.as4 {
            capabilities.push(Capability::FourOctetAs { asn: 65002 });
        }
        if framing.add_path {
            capabilities.push(Capability::AddPath(vec![AddPathFamily {
                afi: V4.0,
                safi: V4.1,
                send_receive: AddPathMode::Send,
            }]));
        }
        if let Some(restart_state) = restarting {
            let families = UNICAST.map(|(afi, safi)| GracefulRestartFamily {
                afi,
                safi,
                forwarding_preserved: true,
            });
            capabilities.push(Capability::GracefulRestart {
                restart_state,
                notification: false,
                restart_time: 120,
                families: families.into(),
            });
        }
        let open = rustbgpd_wire::OpenMessage {
            version: 4,
            my_as: 65002,
            hold_time: 90,
            bgp_identifier: Ipv4Addr::new(10, 0, 0, 2),
            capabilities,
        };
        self.connection = Some(to_open_confirm(&mut self.session, open).await);
        // A real collector takes the framing from Peer Up. This one reads
        // what is queued before the framing changes.
        self.read_all().await;
        self.framing = framing;
        self.session.drive_fsm(Event::KeepaliveReceived).await;
        assert_eq!(self.session.fsm.state(), SessionState::Established);
        // Nobody else reads the session's frames.
        let (tx, rx) = mpsc::unbounded_channel();
        self.session.writer_priority_tx = Some(tx);
        self.session.writer_refresh_pending =
            Some(crate::session::writer::RefreshPending::default());
        self.frames = rx;
        let standing = std::mem::take(&mut self.neighbor.standing);
        self.neighbor.standing = standing
            .into_iter()
            .map(|((prefix, path_id), value)| {
                let path_id = match prefix {
                    Prefix::V4(_) if framing.add_path => path_id.max(1),
                    _ => 0,
                };
                ((prefix, path_id), value)
            })
            .collect();
        self.neighbor.unsent = self.neighbor.standing.keys().copied().collect();
        self.neighbor.owes_end = [true; 2];
    }

    async fn down(&mut self) {
        self.connection = None;
        self.frames = mpsc::unbounded_channel().1;
        self.session.drive_fsm(Event::TcpConnectionFails).await;
        self.neighbor.asked.clear();
        self.neighbor.answering = Default::default();
        self.neighbor.unsent.clear();
        self.neighbor.owes_end = [false; 2];
    }

    async fn receive(&mut self, frame: &[u8]) {
        self.session.read_buf.buf.extend_from_slice(frame);
        self.session.process_read_buffer().await;
        assert!(self.session.read_buf.buf.is_empty(), "input is left");
    }

    async fn receive_update(&mut self, update: UpdateMessage) {
        let frame = rustbgpd_wire::encode_message(&Message::Update(update)).unwrap();
        self.receive(&frame).await;
    }

    /// Send `keys`, all of one family and with the value of the first.
    async fn send(&mut self, keys: &[Key], malformed: bool) {
        let Some((med, path, tagged)) = self.neighbor.standing.get(&keys[0]).cloned() else {
            return;
        };
        let mut attributes = vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath {
                segments: vec![AsPathSegment::AsSequence(path)],
            }),
            PathAttribute::Med(med),
        ];
        if tagged {
            attributes.push(PathAttribute::Communities(vec![DENY]));
        }
        let (mut four, mut six) = (Vec::new(), Vec::new());
        for &(prefix, path_id) in keys {
            match prefix {
                Prefix::V4(prefix) => four.push(Ipv4NlriEntry { path_id, prefix }),
                Prefix::V6(_) => six.push(NlriEntry { path_id, prefix }),
            }
        }
        attributes.push(if six.is_empty() {
            PathAttribute::NextHop(Ipv4Addr::new(10, 0, 0, 2))
        } else {
            v6_reach(six)
        });
        let mut update = UpdateMessage::build(
            &four,
            &[],
            &attributes,
            self.framing.as4,
            self.framing.add_path && !four.is_empty(),
            Ipv4UnicastMode::Body,
        );
        if malformed {
            // ORIGIN with two octets: treat-as-withdraw.
            let mut raw = update.path_attributes.to_vec();
            let origin = [0x40, 1, 1, 0];
            let at = raw.windows(4).position(|bytes| bytes == origin).unwrap();
            raw.splice(at..at + 4, [0x40, 1, 2, 0, 0]);
            update.path_attributes = raw.into();
            for key in keys {
                self.neighbor.standing.remove(key);
            }
        }
        self.receive_update(update).await;
    }

    async fn announce(&mut self, keys: &[Key], tagged: bool, malformed: bool) {
        self.med += 1;
        // A neighbor without 4-octet AS numbers sends this one in AS4_PATH.
        let value = (self.med, vec![65002, 70_000 + self.med % 3], tagged);
        for &key in keys {
            self.neighbor.standing.insert(key, value.clone());
            self.neighbor.unsent.retain(|unsent| *unsent != key);
        }
        self.send(keys, malformed).await;
    }

    async fn withdraw(&mut self, key: Key) {
        self.neighbor.standing.remove(&key);
        self.neighbor.unsent.retain(|unsent| *unsent != key);
        let update = model_withdraw(key, self.framing.add_path && family(&key) == 0);
        self.receive_update(update).await;
    }

    /// The neighbor sends the next message that it owes.
    async fn advance(&mut self) -> bool {
        while let Ok(frame) = self.frames.try_recv() {
            if frame.len() == 23
                && let [.., 5, 0, afi, 0, 1] = frame[..]
            {
                let pending = self.session.writer_refresh_pending.as_ref().unwrap();
                pending.release((u16::from(afi), 1));
                self.neighbor.asked.push_back(usize::from(afi == 2));
            }
        }
        if let Some(key) = self.neighbor.unsent.pop_front() {
            self.send(&[key], false).await;
            return true;
        }
        if let Some(of) = (0..2).find(|&of| self.neighbor.owes_end[of]) {
            self.neighbor.owes_end[of] = false;
            let end = rustbgpd_rib::bmp_sync::synthesize_end_of_rib(UNICAST[of].0, V4.1);
            self.receive(&end.unwrap()).await;
            return true;
        }
        for of in 0..2 {
            let Some(left) = self.neighbor.answering[of].as_mut() else {
                continue;
            };
            if let Some(key) = left.pop_front() {
                self.send(&[key], false).await;
            } else {
                self.neighbor.answering[of] = None;
                self.marker(of, RouteRefreshSubtype::EoRR).await;
            }
            return true;
        }
        if let Some(of) = self.neighbor.asked.pop_front() {
            self.refresh(of).await;
            return true;
        }
        false
    }

    async fn marker(&mut self, of: usize, subtype: RouteRefreshSubtype) {
        if self.enhanced {
            let (afi, safi) = UNICAST[of];
            buffer_route_refresh(&mut self.session, afi, safi, subtype);
            self.session.process_read_buffer().await;
        }
    }

    async fn refresh(&mut self, of: usize) {
        self.marker(of, RouteRefreshSubtype::BoRR).await;
        let standing = self.neighbor.standing.keys();
        let keys = standing.filter(|key| family(key) == of).copied().collect();
        self.neighbor.answering[of] = Some(keys);
    }

    async fn set_policy(&mut self, policy: u32) {
        let (reply, mut done) = tokio::sync::oneshot::channel();
        let change = PeerCommand::UpdateImportPolicy {
            policy: Some(Box::new(chain(policy))),
            limits: None,
            install: ImportPolicyInstall::Change,
            ticket: crate::CommandTicket::default(),
            reply,
        };
        let _ = self.session.handle_command(change).await;
        if done.try_recv().unwrap().is_err() {
            return;
        }
        self.policy = policy;
        if self.connection.is_some() {
            for (afi, safi) in UNICAST {
                let _ = self.session.answer_refresh_command(afi, safi, true, false);
            }
        }
    }

    /// Whether the kept routes are all that the neighbor has sent.
    fn kept_whole(&self) -> bool {
        let store = self.session.validation_retention.as_ref();
        self.connection.is_some()
            && self.session.config.retain_pre_policy
            && store.is_some_and(|store| {
                UNICAST.iter().all(|family| {
                    store.gap(family.0).is_none() && !self.session.rib_may_retain(*family)
                })
            })
    }

    async fn connect(&mut self, id: usize, room: usize) {
        self.leave(id).await;
        let (sender, rows) = mpsc::channel(room);
        let (bootstrap, reply) = tokio::sync::oneshot::channel();
        let connected = BmpControlEvent::CollectorConnected {
            collector_id: id,
            collector_addr: address(id),
            sender,
            bootstrap,
        };
        self.control.send(connected).await.unwrap();
        let bootstrap = reply.await.unwrap();
        let (framing, kept) = (self.framing, self.kept_whole());
        let collector = &mut self.collectors[id];
        collector.clear();
        collector.rows = Some(rows);
        collector.generation = bootstrap.generation;
        collector.bootstrapping = true;
        for message in &bootstrap.messages {
            collector.apply(message, framing, false);
        }
        collector.whole = kept;
    }

    async fn bootstrapped(&mut self, id: usize) {
        let collector = &mut self.collectors[id];
        if std::mem::take(&mut collector.bootstrapping) {
            let complete = BmpControlEvent::CollectorBootstrapComplete {
                collector_id: id,
                generation: collector.generation,
            };
            self.control.send(complete).await.unwrap();
        }
    }

    async fn leave(&mut self, id: usize) {
        let collector = &mut self.collectors[id];
        if collector.rows.take().is_some() {
            collector.bootstrapping = false;
            collector.clear();
            let left = BmpControlEvent::CollectorDisconnected {
                collector_id: id,
                collector_addr: address(id),
                generation: collector.generation,
            };
            self.control.send(left).await.unwrap();
        }
    }

    /// One turn of the run loop on a command and on the kept routes.
    async fn turn(&mut self) -> bool {
        while self.session.outbound_rx.try_recv().is_ok() {}
        let served = self.session.try_serve_control_head() != ControlHead::Empty;
        self.session.settle_import_replay().await;
        let replayable = self.session.revalidation_pending();
        let works = replayable || self.session.retention_sweeping();
        if works {
            self.session.advance_retention(replayable).await;
        }
        let diverged = self.session.bmp_stream_diverged;
        if diverged {
            self.session.retry_bmp_stream_repair();
        }
        served || works || diverged
    }

    /// All but the neighbor works until nothing is left.
    async fn read_all(&mut self) {
        let mut quiet = 0;
        for round in 0.. {
            assert!(round < 100_000, "the collectors never finish");
            let mut busy = self.turn().await;
            for id in 0..2 {
                self.bootstrapped(id).await;
                busy |= self.collectors[id].read(usize::MAX, self.framing) > 0;
            }
            quiet = if busy { 0 } else { quiet + 1 };
            if quiet > 5 {
                return;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    }

    /// The neighbor sends all that it owes, and the collectors read it all.
    async fn finish(&mut self) {
        for round in 0.. {
            assert!(round < 50, "the neighbor is asked without end");
            self.read_all().await;
            let mut sent = false;
            while self.advance().await {
                sent = true;
                self.turn().await;
                tokio::task::yield_now().await;
            }
            if !sent {
                return;
            }
        }
    }

    fn check(&self, context: &str) {
        let up = self.connection.is_some();
        let standing = if up {
            self.neighbor.standing.clone()
        } else {
            Table::new()
        };
        let mut accepted = standing.clone();
        accepted.retain(|_, (_, _, tagged)| self.policy == 0 || !*tagged);
        for (id, collector) in self.collectors.iter().enumerate() {
            if collector.rows.is_none() {
                continue;
            }
            let context = format!("{context} collector {id}");
            assert_eq!(collector.up, up, "{context}");
            let [pre, post] = &collector.views;
            assert_eq!(*post, accepted, "{context}: post-policy");
            for (key, value) in pre {
                assert_eq!(standing.get(key), Some(value), "{context}: {key:?} is old");
            }
            if collector.whole {
                assert_eq!(*pre, standing, "{context}: pre-policy");
            }
        }
    }
}

/// How often collectors connected, and the session, the policy and the
/// retention setting changed.
#[expect(clippy::too_many_lines, reason = "one arm per step of a history")]
async fn history(seed: u64) -> [u32; 4] {
    let mut rng = Rng(seed);
    TEST_PAGE_SIZE.set(1 + rng.below(4) as usize);
    let (enhanced, retain) = (rng.below(3) != 0, rng.below(4) != 0);
    // A small event queue loses changes, and the views start over.
    let queue = if rng.below(6) == 0 { 4 } else { 1_024 };
    let rooms = [64, 8];
    let mut w = World::new(retain, enhanced, queue);
    let framing = |rng: &mut Rng| Framing {
        as4: rng.below(3) != 0,
        add_path: rng.below(3) == 0,
    };
    let mut reached = [0; 4];
    for (id, room) in rooms.into_iter().enumerate() {
        if rng.below(2) == 0 {
            w.connect(id, room).await;
        }
    }
    w.up(framing(&mut rng), Some(false)).await;
    for step in 0..STEPS {
        let op = rng.below(100);
        let (id, of) = (rng.below(2) as usize, rng.below(2) as usize);
        let add_path = w.framing.add_path;
        let key = |rng: &mut Rng| {
            let multipath = add_path && of == 0;
            let path_id = if multipath { 1 + rng.below(2) } else { 0 };
            (model_prefix(of, rng.below(KEYS)), path_id)
        };
        let context = format!(
            "seed {seed} step {step} op {op} {:?} enhanced {enhanced} retain {} queue {queue}",
            w.framing, w.session.config.retain_pre_policy
        );
        let up = w.connection.is_some();
        match op {
            0..=24 if up => {
                let keys: BTreeSet<Key> = (0..=rng.below(4)).map(|_| key(&mut rng)).collect();
                let keys: Vec<Key> = keys.into_iter().collect();
                let (tagged, malformed) = (rng.below(3) == 0, rng.below(12) == 0);
                w.announce(&keys, tagged, malformed).await;
            }
            25..=36 if up => w.withdraw(key(&mut rng)).await,
            37..=52 if up => {
                w.advance().await;
            }
            53..=64 => {
                w.turn().await;
            }
            65..=73 => {
                w.collectors[id].read([64, 3][id], w.framing);
            }
            74..=80 => w.bootstrapped(id).await,
            81..=85 => {
                w.connect(id, rooms[id]).await;
                reached[0] += 1;
            }
            86 => w.leave(id).await,
            87 | 88 if up && w.neighbor.answering[of].is_none() => w.refresh(of).await,
            89..=91 if up => w.down().await,
            89..=91 => {
                let restarting = [None, Some(false), Some(true)][rng.below(3) as usize];
                w.up(framing(&mut rng), restarting).await;
                reached[1] += 1;
            }
            92..=94 => {
                w.set_policy(1 - w.policy).await;
                reached[2] += 1;
            }
            95..=97 => {
                set_limits(&mut w.session, |config| {
                    config.retain_pre_policy = !config.retain_pre_policy;
                })
                .await;
                // Its table may not have been read yet.
                for late in w.collectors.iter_mut().filter(|c| c.late) {
                    late.whole = false;
                }
                reached[3] += 1;
            }
            _ => {
                w.finish().await;
                w.check(&context);
            }
        }
        for _ in 0..rng.below(4) {
            tokio::task::yield_now().await;
        }
    }
    if w.connection.is_none() {
        w.up(framing(&mut rng), Some(true)).await;
    }
    w.finish().await;
    w.check(&format!("seed {seed} queue {queue} end"));
    for (id, room) in rooms.into_iter().enumerate() {
        w.connect(id, room).await;
    }
    w.finish().await;
    w.check(&format!("seed {seed} reconnected"));
    for collector in &w.collectors {
        assert_eq!(collector.ended[1], [true; 2], "seed {seed}: post-policy");
        let whole = w.kept_whole();
        assert_eq!(collector.ended[0], [whole; 2], "seed {seed}: pre-policy");
    }
    reached
}

#[tokio::test(start_paused = true)]
async fn collectors_hold_what_the_neighbor_announces_after_any_history() {
    let seeds = std::env::var("BMP_HISTORY_SEEDS").map_or(0..SEEDS, |range| {
        let (first, end) = range.split_once("..").expect("FIRST..END");
        first.parse().unwrap()..end.parse().unwrap()
    });
    let count = seeds.end - seeds.start;
    let mut reached = [0; 4];
    let mut failed = Vec::new();
    for seed in seeds {
        // A failed history prints its own context.
        match tokio::spawn(history(seed)).await {
            Ok(one) => {
                for (all, one) in reached.iter_mut().zip(one) {
                    *all += one;
                }
            }
            Err(_) => failed.push(seed),
        }
    }
    eprintln!(
        "{count} histories, {} failed; connects, sessions, policies, settings: {reached:?}",
        failed.len()
    );
    assert!(failed.is_empty(), "{} seeds {failed:?}", failed.len());
    assert!(
        count < SEEDS || reached.iter().all(|count| *count > 300),
        "{reached:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn monitoring_reset_replays_kept_input_but_fresh_peer_up_has_no_early_end() {
    let mut w = World::new(true, false, 1024);
    w.connect(0, 64).await;
    w.read_all().await;
    w.up(
        Framing {
            as4: true,
            add_path: true,
        },
        None,
    )
    .await;
    w.read_all().await;
    assert_eq!(w.collectors[0].ended[0], [false; 2]);
    w.set_policy(1).await;
    w.announce(&[(model_prefix(0, 1), 7)], true, false).await;
    w.announce(&[(model_prefix(1, 1), 0)], true, false).await;
    w.finish().await;
    assert!(w.kept_whole());
    assert_eq!(w.collectors[0].views[0], w.neighbor.standing);
    assert!(w.collectors[0].views[1].is_empty());

    // Force the same Peer Down/Up as a dropped UPDATE, without depending
    // on how many events the manager can consume in a scheduler turn.
    w.session.mark_bmp_stream_diverged();
    w.read_all().await;
    assert_eq!(w.collectors[0].views[0], w.neighbor.standing);
    assert_eq!(w.collectors[0].ended[0], [true; 2]);
    assert!(w.collectors[0].views[1].is_empty());
}
