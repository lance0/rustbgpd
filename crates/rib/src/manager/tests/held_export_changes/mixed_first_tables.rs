//! First tables of grouped clients that take unicast and VPN routes, read in
//! small pages, with every other event between the pages.
use super::*;
use crate::loc_rib::TEST_PAGE_ROWS;
use crate::manager::tests::exportability::MockExactExportEncoder;
use crate::manager::tests::outbound_prefix_limits::{apply, limit_config, prepare};
use crate::update::ExactExportKey;

const ALL: [(Afi, Safi); 5] = [
    (Afi::Ipv4, Safi::Unicast),
    (Afi::Ipv6, Safi::Unicast),
    (Afi::Ipv4, Safi::MplsVpn),
    (Afi::Ipv6, Safi::MplsVpn),
    RTC,
];
/// Families of a client, as places in [`ALL`].
const SHAPES: [&[usize]; 7] = [
    &[0, 1, 2, 3],
    &[0, 2],
    &[0, 1, 3],
    &[0, 1],
    &[0, 1, 2, 3, 4],
    &[0, 2, 4],
    &[0, 1, 3, 4],
];
/// The place of RT-Constrain in [`ALL`].
const TARGETS: usize = 4;
const SOURCES: [Ipv4Addr; 2] = [SOURCE, Ipv4Addr::new(10, 0, 0, 2)];
const READERS: usize = 4;

fn setting(name: &str, default: u64) -> u64 {
    std::env::var(name).map_or(default, |text| text.parse().unwrap())
}

struct Rng(u64);
impl Rng {
    fn next(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        usize::try_from((self.0 >> 8) % n as u64).unwrap()
    }
}

/// Family as a place in [`ALL`], and the row's name.
type Key = (usize, String);
/// Source, family, number. The clients come after the two sources.
type Row = (usize, usize, u8);

#[expect(
    clippy::struct_excessive_bools,
    reason = "each is one independent fact about the session"
)]
struct Reader {
    addr: Ipv4Addr,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    shape: usize,
    /// Source and attributes of each row.
    table: BTreeMap<Key, (PeerId, String)>,
    /// Rows of the session before, which its End-of-RIB sweeps.
    stale: BTreeSet<Key>,
    ended: BTreeMap<usize, usize>,
    /// Each answered refresh request ends with an End-of-RIB too.
    asked: BTreeMap<usize, usize>,
    joined: usize,
    session: u64,
    policy: usize,
    /// One of its policies since it connected can deny.
    strict: bool,
    refused: BTreeSet<(usize, u8)>,
    limits: [Option<u32>; 2],
    /// One of them was set since it connected.
    limited: bool,
    encoder: bool,
    /// Route targets it asked for; 0 asks for all.
    interest: BTreeSet<u16>,
    /// The ones it asked for before its own first RT-Constrain End-of-RIB.
    early: BTreeSet<u16>,
    ended_targets: bool,
}

impl Reader {
    fn filters(&self) -> bool {
        SHAPES[self.shape].contains(&TARGETS)
    }
}

#[derive(Default, Debug)]
struct Seen {
    paged: usize,
    mixed_paged: usize,
    filtered_paged: usize,
    counts: usize,
    counts_in_pages: usize,
    ends: usize,
    ends_in_pages: usize,
    limits: usize,
    /// Withdrawals of a row that the client does not have.
    needless: usize,
    fallbacks: BTreeMap<String, u64>,
}

struct History {
    m: RibManager,
    rng: Rng,
    now: usize,
    /// Origin, preference and route target.
    rows: BTreeMap<Row, (u32, u32, u16)>,
    touched: BTreeMap<Row, usize>,
    set: Arc<DatasetHandle>,
    policies: [PolicyChain; 3],
    readers: Vec<Reader>,
    waiting: Vec<usize>,
    started: Vec<usize>,
    others: Vec<mpsc::Receiver<OutboundRouteUpdate>>,
    source_sessions: [u64; 2],
    wrong: Vec<String>,
    keys: usize,
    /// Only new routes, joins and reads.
    quiet: bool,
    txn: u64,
    /// Answers that a policy command owes behind a table that is built.
    replies: Vec<oneshot::Receiver<Result<(), crate::update::RibCommandError>>>,
    log: Vec<String>,
    seen: Seen,
}

fn target(source: Ipv4Addr, target: u16) -> crate::route::RtcRibRoute {
    let mut route = make_rtc_rib_route(source, target, 100);
    if target == 0 {
        route.nlri = rustbgpd_wire::RtcNlri::DEFAULT;
    }
    route
}

fn target_name(key: &crate::route::RtcRibRouteKey) -> Key {
    (TARGETS, format!("{key:?}"))
}

fn unicast(source: Ipv4Addr, v6: bool, key: u8, pref: u32) -> Route {
    let v4 = Ipv4Prefix::new(Ipv4Addr::new(203, 0, key, 0), 24);
    let mut route = make_route_with_lp(v4, source, pref);
    if v6 {
        let bits = [0x2001, 0xdb8, key.into(), 0, 0, 0, 0, 0];
        route.prefix = Prefix::V6(Ipv6Prefix::new(bits.into(), 48));
    }
    AttrSet::edit(&mut route.attributes, |attributes| {
        attributes.retain(|a| !matches!(a, PathAttribute::AsPath(_)));
    });
    route.origin_type = crate::route::RouteOrigin::Ibgp;
    route.peer_router_id = source;
    route
}

fn vpn(source: Ipv4Addr, v6: bool, key: u8, pref: u32) -> VpnRibRoute {
    let mut route = make_vpn_rib_route(source, key, 100, pref);
    if v6 {
        let bits = [0x2001, 0xdb8, key.into(), 0, 0, 0, 0, 0];
        route.nlri.prefix = VpnPrefix::v6(bits.into(), 48).unwrap();
    }
    route
}

fn unicast_name(prefix: &Prefix) -> Key {
    (
        usize::from(matches!(prefix, Prefix::V6(_))),
        format!("{prefix}"),
    )
}

fn vpn_name(key: &rustbgpd_wire::VpnRouteKey) -> Key {
    let v6 = matches!(key.prefix, VpnPrefix::V6 { .. });
    (2 + usize::from(v6), format!("{:?}", key.prefix))
}

fn row_name(family: usize, n: u8) -> Key {
    if family < 2 {
        unicast_name(&unicast(SOURCE, family == 1, n, 100).prefix)
    } else {
        vpn_name(&vpn(SOURCE, family == 3, n, 100).key().nlri_key)
    }
}

/// A client that still waits for its turn takes the policy when it registers.
fn applied(result: Result<(), crate::update::RibCommandError>) {
    if let Err(error) = result {
        assert!(matches!(error, crate::update::RibCommandError::NotFound(_)));
    }
}

fn waiter(at: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 2, u8::try_from(at).unwrap())
}

fn client(at: usize) -> Ipv4Addr {
    Ipv4Addr::new(10, 0, 1, u8::try_from(at).unwrap())
}

fn address(source: usize) -> Ipv4Addr {
    (SOURCES.get(source).copied()).unwrap_or_else(|| client(source - 2))
}

fn encoder(refused: &BTreeSet<(usize, u8)>) -> Arc<MockExactExportEncoder> {
    let encoder = MockExactExportEncoder::accepting(1);
    let keys: Vec<_> = (refused.iter())
        .map(|&(family, n)| {
            if family < 2 {
                ExactExportKey::Unicast(unicast(SOURCE, family == 1, n, 1).prefix, 0)
            } else {
                ExactExportKey::Vpn(vpn(SOURCE, family == 3, n, 1).key())
            }
        })
        .collect();
    encoder.set_profile(2, keys);
    encoder
}

impl History {
    fn new(seed: u64, min: usize) -> Self {
        let mut rng = Rng(seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1);
        let (_tx, rx) = mpsc::channel(1);
        let mut m = RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            Some(Ipv4Addr::new(10, 0, 0, 254)),
            BgpMetrics::new(),
        );
        // A family that a restart may still hold is not paged. In most
        // histories none is.
        let waiting: Vec<usize> = if rng.next(4) == 0 {
            (0..ALL.len()).filter(|_| rng.next(2) == 0).collect()
        } else {
            vec![]
        };
        if !waiting.is_empty() {
            m = m.with_selection_deferral(crate::SelectionDeferralConfig {
                timeout: Duration::from_hours(1),
                waiters: (waiting.iter())
                    .map(|at| crate::SelectionDeferralWaiterConfig {
                        peer: peer_v4(waiter(*at)).into(),
                        families: vec![ALL[*at]],
                    })
                    .collect(),
            });
        }
        m.initial_member_replays.min_routes = Some(min);
        m.first_group_build_min_routes = min;
        if seed.is_multiple_of(2) {
            // Each client waits for its turn.
            m.initial_dump_defer_min_routes = min;
        }
        m.retention_page_rows = [1, 3, 1_024][usize::try_from(seed / 3 % 3).unwrap()];
        let set = dataset("changing", &[]);
        let policies = [
            policy(&dataset("open", &[])),
            policy(&dataset("denied", &[65_001])),
            policy(&set),
        ];
        let keys = [4, 12, 30][rng.next(3)];
        let mut h = Self {
            m,
            rng,
            now: 0,
            rows: BTreeMap::new(),
            touched: BTreeMap::new(),
            set,
            policies,
            readers: vec![],
            waiting,
            started: vec![],
            others: vec![],
            source_sessions: [0; 2],
            wrong: vec![],
            keys,
            quiet: seed.is_multiple_of(3),
            txn: 0,
            replies: vec![],
            log: vec![],
            seen: Seen::default(),
        };
        for at in 0..2 {
            h.source_up(at);
        }
        for _ in 0..4 + h.rng.next(8) {
            h.routes(None);
        }
        for at in 0..READERS {
            let reader = h.connect(at, 1, false);
            h.readers.push(reader);
        }
        h
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "one session has this many settings"
    )]
    fn up(
        &mut self,
        addr: Ipv4Addr,
        session_id: u64,
        families: Vec<(Afi, Safi)>,
        export_policy: Option<PolicyChain>,
        restarting: bool,
        slots: usize,
        refused: &BTreeSet<(usize, u8)>,
    ) -> mpsc::Receiver<OutboundRouteUpdate> {
        let peer = peer_v4(addr);
        let (outbound_tx, rx) = mpsc::channel(slots);
        self.m
            .handle_update(RibUpdate::SetPeerGracefulRestartContext {
                peer,
                session_id,
                peer_restart_state: restarting,
                peer_gr_helper: true,
                peer_restart_time: 120,
                peer_gr_families: preserved(families.clone()),
                peer_enhanced_refresh: false,
                peer_llgr_families: vec![],
                local_llgr_stale_time: 0,
            });
        self.m.handle_update(RibUpdate::SetPeerExportEncoder {
            peer,
            session_id,
            encoder: encoder(refused),
        });
        self.m.handle_update(RibUpdate::PeerUp {
            peer,
            session_id,
            supersedes: std::num::NonZeroU64::new(session_id - 1),
            peer_router_id: addr,
            peer_asn: 65_000,
            outbound_tx,
            export_policy,
            sendable_families: families,
            is_ebgp: false,
            route_reflector_client: true,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: vec![],
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        });
        rx
    }

    fn source_up(&mut self, at: usize) {
        self.source_sessions[at] += 1;
        let session = self.source_sessions[at];
        let none = BTreeSet::new();
        let rx = self.up(SOURCES[at], session, ALL.to_vec(), None, false, 4096, &none);
        self.others.push(rx);
    }

    fn connect(&mut self, at: usize, session: u64, returning: bool) -> Reader {
        let slots = [1, 2, 64][self.rng.next(3)];
        let shape = [0, 1, 2, 3, 4, 4, 4, 5, 6][self.rng.next(9)];
        let policy = self.rng.next(3);
        let mut refused = BTreeSet::new();
        if self.rng.next(4) == 0 {
            for _ in 0..3 {
                let n = u8::try_from(self.rng.next(self.keys)).unwrap();
                refused.insert((self.rng.next(TARGETS), n));
            }
        }
        let addr = client(at);
        self.log.push(format!(
            "  client {at} session {session} shape {shape} policy {policy} slots {slots} \
             refused {refused:?}"
        ));
        let limits = self.readers.get(at).map_or([None; 2], |r| r.limits);
        let families = SHAPES[shape].iter().map(|f| ALL[*f]).collect();
        let chain = Some(self.policies[policy].clone());
        let rx = self.up(addr, session, families, chain, returning, slots, &refused);
        Reader {
            addr,
            rx,
            shape,
            table: BTreeMap::new(),
            stale: BTreeSet::new(),
            ended: BTreeMap::new(),
            asked: BTreeMap::new(),
            joined: self.now,
            session,
            policy,
            strict: policy != 0,
            refused,
            limits,
            limited: limits != [None; 2],
            encoder: true,
            interest: BTreeSet::new(),
            early: BTreeSet::new(),
            ended_targets: false,
        }
    }

    /// One source, or a client, announces and withdraws some rows of a family.
    fn routes(&mut self, from: Option<usize>) {
        let source = from.unwrap_or_else(|| {
            if self.readers.len() == READERS && self.rng.next(4) == 0 {
                2 + self.rng.next(READERS)
            } else {
                self.rng.next(2)
            }
        });
        let families: &[usize] = match source.checked_sub(2) {
            Some(at) => SHAPES[self.readers[at].shape],
            None => &[0, 1, 2, 3],
        };
        let family = families[self.rng.next(families.len())];
        if family == TARGETS {
            return self.interest(source - 2);
        }
        let (mut new, mut gone) = (vec![], vec![]);
        let odds = [2, 6, 12][self.rng.next(3)];
        for n in 0..self.keys {
            let n = u8::try_from(n).unwrap();
            if self.rng.next(odds) != 0 {
                continue;
            }
            self.touched.insert((source, family, n), self.now);
            if self.rng.next(3) == 0 {
                self.rows.remove(&(source, family, n));
                gone.push(n);
            } else {
                let origin = 65_001 + u32::try_from(self.rng.next(2)).unwrap();
                let pref = [100, 110, 120][self.rng.next(3)];
                let wanted = 1 + u16::try_from(self.rng.next(3)).unwrap();
                self.rows
                    .insert((source, family, n), (origin, pref, wanted));
                new.push((n, (origin, pref, wanted)));
            }
        }
        self.send(source, family, &new, &gone);
    }

    fn send(&mut self, source: usize, family: usize, new: &[(u8, (u32, u32, u16))], gone: &[u8]) {
        let addr = address(source);
        let session_id = match source.checked_sub(2) {
            Some(at) => self.readers[at].session,
            None => self.source_sessions[source],
        };
        let peer = peer_v4(addr);
        let v6 = family % 2 == 1;
        let update = if family < 2 {
            RibUpdate::RoutesReceived {
                peer,
                session_id,
                announced: (new.iter())
                    .map(|&(n, (origin, pref, wanted))| {
                        let mut route = unicast(addr, v6, n, pref);
                        tagged(&mut route.attributes, (origin, wanted));
                        route
                    })
                    .collect(),
                withdrawn: (gone.iter())
                    .map(|n| (unicast(addr, v6, *n, 1).prefix, 0))
                    .collect(),
                flowspec_announced: vec![],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            }
        } else {
            RibUpdate::VpnRoutesReceived {
                peer,
                session_id,
                announced: (new.iter())
                    .map(|&(n, (origin, pref, wanted))| {
                        let mut route = vpn(addr, v6, n, pref);
                        tagged(&mut route.attributes, (origin, wanted));
                        route
                    })
                    .collect(),
                withdrawn: gone.iter().map(|n| vpn(addr, v6, *n, 1).key()).collect(),
            }
        };
        self.m.handle_update(update);
        drain_route_chunks(&mut self.m);
    }

    fn read(&mut self, at: usize) {
        let mut reader = self.readers.remove(at);
        self.read_one(&mut reader, at);
        self.check_counts(&reader, at);
        self.readers.insert(at, reader);
    }

    fn read_one(&mut self, reader: &mut Reader, at: usize) {
        while let Ok(update) = reader.rx.try_recv() {
            let update = delivered(update);
            let gone = (update.unicast_withdrawals())
                .map(|(prefix, _)| unicast_name(prefix))
                .chain((update.vpn_withdraw.iter()).map(|key| vpn_name(&key.nlri_key)))
                .chain(update.rtc_withdraw.iter().map(target_name));
            for key in gone {
                self.seen.needless += usize::from(reader.table.remove(&key).is_none());
                reader.stale.remove(&key);
            }
            let unicast = (update.announce.iter().enumerate())
                .filter(|(place, _)| update.announces(*place))
                .map(|(_, r)| (unicast_name(&r.prefix), r.peer, &r.attributes));
            let vpn = (update.vpn_announce.iter())
                .map(|r| (vpn_name(&r.key().nlri_key), r.peer, &r.attributes));
            let targets = (update.rtc_announce.iter())
                .map(|r| (target_name(&r.key()), r.peer, &r.attributes));
            for (key, peer, attributes) in unicast.chain(vpn).chain(targets) {
                if peer == peer_v4(reader.addr) {
                    self.wrong
                        .push(format!("client {at} step {}: its own {key:?}", self.now));
                }
                reader.stale.remove(&key);
                (reader.table).insert(key, (peer, format!("{attributes:?}")));
            }
            for pair in &update.end_of_rib {
                let family = ALL.iter().position(|f| f == pair).unwrap();
                let count = reader.ended.entry(family).or_default();
                *count += 1;
                if *count > 1 {
                    if *count <= 1 + reader.asked.get(&family).unwrap_or(&0) {
                        continue;
                    }
                    self.wrong.push(format!(
                        "client {at} step {}: End-of-RIB {family} again",
                        self.now
                    ));
                    continue;
                }
                let table = &mut reader.table;
                reader.stale.retain(|key| {
                    if key.0 == family {
                        table.remove(key);
                    }
                    key.0 != family
                });
                self.seen.ends += 1;
                self.seen.ends_in_pages +=
                    usize::from(self.m.is_initial_member_replay(peer_v4(reader.addr)));
                self.check_end(reader, at, family);
            }
        }
    }

    /// What the RIB counts as sent is what the client got. The writer is empty.
    fn check_counts(&mut self, reader: &Reader, at: usize) {
        let peer = peer_v4(reader.addr);
        let proof = self.m.initial_group_admitted_counts(peer);
        let behind = self.m.dirty_peers.contains(&peer)
            || self.m.force_outbound_peers.contains(&peer)
            || self.m.pending_extra_withdraws.contains_key(&peer);
        // Such a pass moves the group before it reaches each member.
        let moving = self.m.source_departure.is_some() || self.m.unicast_release_runnable();
        // A reconcile in pages counts the wanted table, as before.
        let reconciles = self.m.is_member_reconcile(peer);
        if proof.is_none() && (behind || moving || reconciles) {
            return;
        }
        let Some([a, b]) = self.m.grouped_advertised_unicast_lens(peer) else {
            return;
        };
        let [c, d] = (self.m.grouped_vpn_advertised_lens(peer)).unwrap_or([0; 2]);
        let counts = [a, b, c, d];
        let mut wire = [0; 4];
        let sent = reader.table.keys().filter(|k| !reader.stale.contains(*k));
        for key in sent.filter(|k| k.0 != TARGETS) {
            wire[key.0] += 1;
        }
        self.seen.counts += 1;
        self.seen.counts_in_pages += usize::from(self.m.is_initial_member_replay(peer));
        if counts != wire {
            self.wrong.push(format!(
                "client {at} step {}: counts {counts:?} but sent {wire:?} (proof {} replay {})",
                self.now,
                proof.is_some(),
                self.m.is_initial_member_replay(peer),
            ));
        }
        for family in 0..2 {
            if let Some(limit) = reader.limits[family]
                && wire[family] > limit as usize
            {
                self.wrong.push(format!(
                    "client {at} step {}: {} rows over the limit {limit}",
                    self.now, wire[family]
                ));
            }
        }
    }

    /// At the first End-of-RIB the client has every row that it may have and
    /// that no event touched since it connected.
    fn check_end(&mut self, reader: &Reader, at: usize, family: usize) {
        if family < 2 && reader.limited {
            return;
        }
        if family == TARGETS {
            let all = target_name(&target(SOURCE, 0).key());
            if !reader.table.contains_key(&all) && !reader.interest.contains(&0) {
                self.wrong.push(format!(
                    "client {at} step {}: RT-Constrain End-of-RIB before the default",
                    self.now
                ));
            }
            return;
        }
        let filters = family >= 2 && reader.filters();
        let calm = reader.joined;
        for n in 0..self.keys {
            let n = u8::try_from(n).unwrap();
            let rows: Vec<_> = (0..2 + READERS)
                .filter_map(|s| Some((s, self.rows.get(&(s, family, n))?)))
                .collect();
            let may = !rows.is_empty()
                && !reader.refused.contains(&(family, n))
                && (rows.iter()).all(|(s, (origin, _, wanted))| {
                    *s != at + 2
                        && (!reader.strict || *origin != 65_001)
                        && (!filters || reader.early.contains(wanted) || reader.early.contains(&0))
                });
            let still = (0..2 + READERS)
                .all(|s| (self.touched.get(&(s, family, n))).is_none_or(|t| *t < calm));
            if may && still && !reader.table.contains_key(&row_name(family, n)) {
                self.wrong.push(format!(
                    "client {at} step {}: End-of-RIB {family} before row {n}",
                    self.now
                ));
            }
        }
    }

    /// The actor finishes a departure and a release's delivery before the
    /// next message.
    fn before_message(&mut self) {
        drain_source_departure(&mut self.m);
        while self.m.release_delivery_pending() {
            self.m.advance_unicast_release();
        }
        for _ in 0..1_000 {
            if self.m.first_group_pending_writer().is_none()
                && self.m.first_group_deferred_intents.is_empty()
            {
                break;
            }
            self.turn(false);
        }
        for mut reply in std::mem::take(&mut self.replies) {
            applied(reply.try_recv().unwrap());
        }
        self.m.settle_eor_after_pass();
    }

    fn step(&mut self) {
        self.before_message();
        self.now += 1;
        let at = self.rng.next(READERS);
        let peer = peer_v4(self.readers[at].addr);
        let mut event = self.rng.next(28);
        if self.quiet {
            event = [0, 0, 0, 0, 10, 23, 24, 25][self.rng.next(8)];
        }
        self.log
            .push(format!("{} client {at} event {event}", self.now));
        match event {
            0..=6 => self.routes(None),
            7 | 8 => {
                let policy = self.rng.next(3);
                let (reply, mut result) = oneshot::channel();
                self.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                    peer,
                    expected_registration: None,
                    export_policy: Some(self.policies[policy].clone()),
                    reply,
                });
                if let Ok(result) = result.try_recv() {
                    self.log.push(format!("  policy {policy} {result:?}"));
                    applied(result);
                } else {
                    self.replies.push(result);
                }
                self.readers[at].policy = policy;
                self.readers[at].strict |= policy != 0;
            }
            9 => {
                let policy = self.rng.next(3);
                let peers: Vec<_> = self.readers.iter().map(|r| peer_v4(r.addr)).collect();
                let chain = self.policies[policy].clone();
                self.log.push(format!(
                    "  policy {policy}, waiting {:?}",
                    self.m.pending_initial_registrations
                ));
                // First, since a waiting client can get its table in the reload.
                for reader in &mut self.readers {
                    reader.policy = policy;
                    reader.strict |= policy != 0;
                }
                self.reload(&peers, &chain);
            }
            10..=13 => self.reconnect(at),
            14 if !self.waiting.is_empty() && self.rng.next(2) == 0 => self.start_hold(),
            15 if !self.started.is_empty() => self.end_hold(),
            16 | 17 => {
                let families = SHAPES[self.readers[at].shape];
                let family = families[self.rng.next(families.len())];
                *self.readers[at].asked.entry(family).or_default() += 1;
                let (afi, safi) = ALL[family];
                self.m.handle_update(RibUpdate::RouteRefreshRequest {
                    peer,
                    session_id: self.readers[at].session,
                    afi,
                    safi,
                    queued: Arc::default(),
                });
            }
            18 => {
                let (reply, _) = oneshot::channel();
                self.m.handle_update(RibUpdate::RefreshPeerOutbound {
                    peer,
                    reply,
                    done: None,
                });
            }
            19 if self.rng.next(2) == 0 => self.source_restarts(),
            20 => {
                let slow = !self.m.slow_isolated_peers.contains(&peer);
                self.m.handle_update(RibUpdate::PeerSlowState {
                    peer,
                    session_id: self.readers[at].session,
                    slow,
                });
            }
            21 => self.change_set(),
            22 => self.change_limits(at),
            23 => self.encoder_gone(at),
            24 | 26 | 27 => self.interest(at),
            25 => self.end_targets(at),
            _ => {}
        }
        self.pages();
    }

    /// The client asks for some route targets and gives up others.
    fn interest(&mut self, at: usize) {
        if !self.readers[at].filters() {
            return;
        }
        let addr = self.readers[at].addr;
        let (mut new, mut gone) = (vec![], vec![]);
        for n in 0..4 {
            if self.rng.next(if n == 0 { 6 } else { 2 }) != 0 {
                continue;
            }
            if self.readers[at].interest.remove(&n) {
                self.readers[at].early.remove(&n);
                gone.push(target(addr, n).key());
            } else {
                self.readers[at].interest.insert(n);
                if !self.readers[at].ended_targets {
                    self.readers[at].early.insert(n);
                }
                new.push(target(addr, n));
            }
        }
        self.log.push(format!(
            "  client {at} wants {:?}",
            self.readers[at].interest
        ));
        self.m.handle_update(RibUpdate::RtcRoutesReceived {
            peer: peer_v4(addr),
            session_id: self.readers[at].session,
            announced: new,
            withdrawn: gone,
        });
    }

    /// The client's own RT-Constrain End-of-RIB, or the end of the wait for it.
    fn end_targets(&mut self, at: usize) {
        if !self.readers[at].filters() {
            return;
        }
        self.readers[at].ended_targets = true;
        let peer = peer_v4(self.readers[at].addr);
        if self.rng.next(4) == 0 {
            self.log.push(format!("  client {at} too late"));
            if self.m.selection_deferred(RTC) {
                // What it asked for in the hold is not applied before the
                // release, and this End-of-RIB does not wait for that.
                let applied = &self.m.peer_rt_membership[&peer].0;
                let addr = self.readers[at].addr;
                self.readers[at].early.retain(|&n| match n {
                    0 => applied.has_default,
                    _ => (applied.exact).contains(&target(addr, n).nlri.route_target_bits),
                });
            }
            self.m.release_eor_hold(
                peer,
                crate::manager::eor_hold::EorHold::RtMembership,
                crate::manager::eor_hold::EorTrigger::Release,
            );
        } else {
            self.log
                .push(format!("  client {at} asked for all it wants"));
            self.m.handle_update(RibUpdate::EndOfRib {
                peer,
                session_id: self.readers[at].session,
                afi: RTC.0,
                safi: RTC.1,
            });
        }
    }

    /// One reload of several clients, as the peer manager sends it.
    fn reload(&mut self, peers: &[PeerId], policy: &PolicyChain) {
        let replacements: Vec<_> = (peers.iter())
            .map(|peer| crate::update::PeerExportPolicyReplacement {
                peer: *peer,
                export_policy: Some(policy.clone()),
                original_registration: None,
            })
            .collect();
        let (reply, mut outcome) = oneshot::channel();
        self.m.handle_update(RibUpdate::ReplacePeerExportPolicies {
            preparation: None,
            replacements: replacements.clone(),
            reply,
        });
        let outcome = self.answer(&mut outcome).unwrap();
        self.log.push(format!("  reload {outcome:?}"));
        let mut left = match outcome {
            // The test helper does not name the ones that were handed back.
            crate::update::ExportPolicyCohortOutcome::Committed => (peers.iter().copied())
                .filter(|peer| self.m.export_policy_for(*peer) != Some(policy))
                .collect(),
            crate::update::ExportPolicyCohortOutcome::CommittedExcept { peers, .. } => peers,
            _ => {
                let (reply, mut rest) = oneshot::channel();
                self.m
                    .handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
                        replacements,
                        reply,
                    });
                let rest = self.answer(&mut rest);
                self.log.push(format!("  one by one {rest:?}"));
                match rest {
                    Ok(left) => left,
                    // One of them still waits for its turn.
                    Err(_) => peers.to_vec(),
                }
            }
        };
        for peer in left.drain(..) {
            let (reply, mut result) = oneshot::channel();
            self.m.handle_update(RibUpdate::ReplacePeerExportPolicy {
                peer,
                expected_registration: None,
                export_policy: Some(policy.clone()),
                reply,
            });
            applied(self.answer(&mut result));
        }
    }

    fn answer<T>(&mut self, reply: &mut oneshot::Receiver<T>) -> T {
        for _ in 0..2_000 {
            super::super::lifecycle::finish_clean_transition(&mut self.m);
            if let Ok(answer) = reply.try_recv() {
                return answer;
            }
            self.turn(false);
            for at in 0..READERS {
                self.read(at);
            }
        }
        panic!("no answer at step {}", self.now);
    }

    fn change_set(&mut self) {
        let prior = self.set.pin();
        let denied = if self.rng.next(2) == 0 {
            65_001
        } else {
            65_009
        };
        let data = DatasetData::Asn(AsnSet::new([denied]));
        self.log.push(format!("  set denies {denied}"));
        if self.set.refresh(data).is_none() {
            return;
        }
        let peers: Vec<_> = (self.readers.iter())
            .filter(|r| r.policy == 2)
            .map(|r| peer_v4(r.addr))
            .filter(|peer| self.m.outbound_peers.contains_key(peer))
            .collect();
        let swaps = (self.rng.next(2) == 0).then(|| {
            vec![DatasetSwap {
                handle: Arc::clone(&self.set),
                prior,
            }]
        });
        let (reply, mut result) = oneshot::channel();
        self.m
            .handle_update(RibUpdate::ReevaluatePeerExportPolicies {
                peers,
                swaps,
                reply,
            });
        if let Ok(result) = result.try_recv() {
            applied(result);
        } else {
            self.replies.push(result);
        }
    }

    fn change_limits(&mut self, at: usize) {
        let mut pair = [None; 2];
        if self.rng.next(3) != 0 {
            for limit in &mut pair {
                if self.rng.next(2) == 0 {
                    *limit = Some(1 + u32::try_from(self.rng.next(self.keys)).unwrap());
                }
            }
        }
        let limits: Vec<_> = (self.readers.iter().enumerate())
            .map(|(place, r)| {
                let [v4, v6] = if place == at { pair } else { r.limits };
                (peer_v4(r.addr), v4, v6)
            })
            .collect();
        self.txn += 1;
        if prepare(&mut self.m, self.txn, limit_config(&limits, &[])).is_ok() {
            apply(&mut self.m, self.txn, true).unwrap();
            self.log.push(format!("  limits {pair:?}"));
            self.readers[at].limits = pair;
            self.readers[at].limited |= pair != [None; 2];
            self.seen.limits += 1;
        }
    }

    /// The session's encoder is missing for some pages, which refuses them.
    fn encoder_gone(&mut self, at: usize) {
        let peer = peer_v4(self.readers[at].addr);
        self.m.peer_export_encoders.remove(&peer);
        self.readers[at].encoder = false;
    }

    fn encoder_back(&mut self, at: usize) {
        let reader = &mut self.readers[at];
        if !reader.encoder {
            reader.encoder = true;
            let encoder = encoder(&reader.refused);
            (self.m.peer_export_encoders).insert(peer_v4(reader.addr), encoder);
        }
    }

    fn source_restarts(&mut self) {
        let at = self.rng.next(2);
        self.m.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(SOURCES[at]),
            session_id: self.source_sessions[at],
        });
        self.forget(at);
        self.pages();
        self.before_message();
        self.source_up(at);
    }

    fn forget(&mut self, source: usize) {
        let gone: Vec<_> = (self.rows.keys())
            .filter(|k| k.0 == source)
            .copied()
            .collect();
        for key in gone {
            self.rows.remove(&key);
            self.touched.insert(key, self.now);
        }
    }

    fn turn(&mut self, tick: bool) {
        if self.m.source_departure.is_some() {
            self.m.advance_source_departure();
        } else if let Some(intent) = self.m.take_first_group_deferred_intent() {
            self.m.handle_update(intent);
        } else if self.m.unicast_release_runnable() {
            self.m.advance_unicast_release();
        } else {
            let _ = self.m.wake_initial_member_replay();
            if self.m.optional_destination_retirement_active() {
                self.m.advance_optional_destination_retirement();
            }
            self.m.advance_pending_initial_registration();
        }
        self.m.advance_denial_scans();
        if tick {
            self.m.resync_dirty_peers_bounded();
        }
        self.m.settle_eor_after_pass();
        for reader in &self.readers {
            if self.m.is_initial_member_replay(peer_v4(reader.addr)) {
                self.seen.paged += 1;
                self.seen.mixed_paged += usize::from(reader.shape != 3);
                self.seen.filtered_paged += usize::from(reader.filters());
            }
        }
    }

    /// Some pages, with and without a reader, and some ticks.
    fn pages(&mut self) {
        for _ in 0..self.rng.next(10) {
            let tick = self.rng.next(4) == 0;
            self.turn(tick);
            if self.rng.next(2) == 0 {
                let at = self.rng.next(READERS);
                self.read(at);
            }
        }
        for at in 0..READERS {
            if self.rng.next(2) == 0 {
                self.encoder_back(at);
            }
        }
        if self.rng.next(12) == 0 {
            self.settle();
        }
    }

    fn reconnect(&mut self, at: usize) {
        let peer = peer_v4(self.readers[at].addr);
        let (session_id, shape) = (self.readers[at].session, self.readers[at].shape);
        let kind = self.rng.next(3);
        self.log.push(format!("  kind {kind}"));
        if kind != 0 {
            self.m.handle_update(if kind == 1 {
                RibUpdate::PeerDown { peer, session_id }
            } else {
                RibUpdate::PeerGracefulRestart {
                    peer,
                    session_id,
                    restart_time: 120,
                    stale_routes_time: 360,
                    gr_families: SHAPES[shape].iter().map(|f| ALL[*f]).collect(),
                    peer_notification_gr: false,
                    peer_llgr_capable: false,
                    peer_llgr_families: vec![],
                    llgr_stale_time: 0,
                }
            });
        }
        self.forget(at + 2);
        self.before_message();
        let mut reader = self.connect(at, session_id + 1, kind == 2);
        let mut old = self.readers.remove(at);
        if kind == 2 {
            reader.table = std::mem::take(&mut old.table);
            (reader.table).retain(|key, _| SHAPES[reader.shape].contains(&key.0));
            reader.stale = reader.table.keys().cloned().collect();
        }
        self.readers.insert(at, reader);
        let (old_shape, old_interest) = (old.shape, old.interest.clone());
        // The queue of the session before goes with its writer.
        drop(old);
        let filters = |shape: usize| SHAPES[shape].contains(&TARGETS);
        if kind == 2 && filters(old_shape) && filters(self.readers[at].shape) {
            // What it asked for before stays until its End-of-RIB.
            let kept: Vec<_> = (old_interest.iter().copied())
                .filter(|_| self.rng.next(2) == 0)
                .collect();
            self.log
                .push(format!("  had {old_interest:?} keeps {kept:?}"));
            if self.rng.next(2) == 0 {
                self.pages();
                self.before_message();
            }
            self.m.handle_update(RibUpdate::RtcRoutesReceived {
                peer,
                session_id: session_id + 1,
                announced: kept.iter().map(|n| target(client(at), *n)).collect(),
                withdrawn: vec![],
            });
            self.readers[at].interest = kept.into_iter().collect();
            if self.rng.next(2) == 0 {
                self.pages();
            }
        }
        if kind == 2 {
            self.readers[at].ended_targets = true;
            // The client's own rows of the session before go here.
            for (afi, safi) in ALL {
                self.before_message();
                self.m.handle_update(RibUpdate::EndOfRib {
                    peer,
                    session_id: session_id + 1,
                    afi,
                    safi,
                });
            }
        }
        self.before_message();
        if self.rng.next(2) == 0 {
            self.routes(Some(at + 2));
        }
    }

    fn start_hold(&mut self) {
        let at = self.waiting.swap_remove(self.rng.next(self.waiting.len()));
        let none = BTreeSet::new();
        self.log.push(format!("  hold {at}"));
        let rx = self.up(waiter(at), 1, vec![ALL[at]], None, false, 4096, &none);
        self.others.push(rx);
        assert!(self.m.selection_deferred(ALL[at]));
        self.started.push(at);
    }

    fn end_hold(&mut self) {
        let at = self.started.swap_remove(self.rng.next(self.started.len()));
        self.log.push(format!("  release {at}"));
        if at == TARGETS {
            // This release sends the End-of-RIB again, also without paging.
            for reader in &mut self.readers {
                *reader.asked.entry(at).or_default() += 1;
            }
        }
        self.m.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(waiter(at)),
            session_id: 1,
            afi: ALL[at].0,
            safi: ALL[at].1,
        });
    }

    fn settle(&mut self) {
        for at in 0..READERS {
            self.encoder_back(at);
        }
        for turn in 0..3_000 {
            for at in 0..READERS {
                self.read(at);
                // Its VPN End-of-RIB and an answer behind it wait for this.
                if turn == 200 && !self.readers[at].ended_targets {
                    self.end_targets(at);
                }
            }
            for rx in &mut self.others {
                while rx.try_recv().is_ok() {}
            }
            let m = &self.m;
            if !m.resync_tick_pending()
                && m.source_departure.is_none()
                && !m.unicast_release_runnable()
                && !m.denial_scans_runnable()
                && m.first_group_build.is_none()
                && m.pending_initial_registrations.is_empty()
                && (self.readers.iter()).all(|r| !m.is_initial_member_replay(peer_v4(r.addr)))
            {
                return;
            }
            self.turn(turn % 3 == 0);
        }
        // An answer waits for its End-of-RIB, and that for the route targets
        // that a wait of RT-Constrain keeps back.
        if self.started.contains(&TARGETS) {
            return;
        }
        let m = &self.m;
        self.wrong.push(format!(
            "step {}: does not finish: dirty {:?} forced {:?} build {} waiting {:?}",
            self.now,
            m.dirty_peers,
            m.force_outbound_peers,
            m.first_group_build.is_some(),
            m.pending_initial_registrations,
        ));
    }

    fn finish(&mut self) {
        while !self.waiting.is_empty() {
            self.before_message();
            self.start_hold();
        }
        while !self.started.is_empty() {
            self.before_message();
            self.end_hold();
            self.pages();
        }
        for at in 0..READERS {
            if self.readers[at].filters() {
                self.before_message();
                self.m.handle_update(RibUpdate::EndOfRib {
                    peer: peer_v4(self.readers[at].addr),
                    session_id: self.readers[at].session,
                    afi: RTC.0,
                    safi: RTC.1,
                });
            }
        }
        self.settle();
        self.txn += 1;
        prepare(&mut self.m, self.txn, limit_config(&[], &[])).unwrap();
        apply(&mut self.m, self.txn, true).unwrap();
        for reader in &mut self.readers {
            reader.limits = [None; 2];
        }
        self.settle();
        // A fresh private client gets its table in one turn.
        self.m.initial_member_replays.min_routes = Some(usize::MAX);
        self.m.first_group_build_min_routes = usize::MAX;
        self.m.test_force_ungrouped = true;
        for at in 0..READERS {
            self.compare(at);
        }
    }

    fn compare(&mut self, at: usize) {
        let has = &self.readers[at];
        let (shape, policy, refused) = (has.shape, has.policy, has.refused.clone());
        let addr = Ipv4Addr::new(10, 0, 3, u8::try_from(at).unwrap());
        let families = SHAPES[shape].iter().map(|f| ALL[*f]).collect();
        let chain = Some(self.policies[policy].clone());
        let rx = self.up(addr, 1, families, chain, false, 4096, &refused);
        let mut fresh = Reader {
            addr,
            rx,
            shape,
            table: BTreeMap::new(),
            stale: BTreeSet::new(),
            ended: BTreeMap::new(),
            asked: BTreeMap::new(),
            joined: self.now,
            session: 1,
            policy,
            strict: true,
            refused,
            limits: [None; 2],
            limited: false,
            encoder: true,
            interest: BTreeSet::new(),
            early: BTreeSet::new(),
            ended_targets: false,
        };
        if fresh.filters() {
            let wants = self.readers[at].interest.clone();
            fresh.interest.clone_from(&wants);
            self.m.handle_update(RibUpdate::RtcRoutesReceived {
                peer: peer_v4(addr),
                session_id: 1,
                announced: wants.iter().map(|n| target(addr, *n)).collect(),
                withdrawn: vec![],
            });
            self.m.handle_update(RibUpdate::EndOfRib {
                peer: peer_v4(addr),
                session_id: 1,
                afi: RTC.0,
                safi: RTC.1,
            });
        }
        for _ in 0..40 {
            self.read_one(&mut fresh, 90 + at);
            self.turn(true);
        }
        let has = &self.readers[at];
        let own = peer_v4(has.addr);
        if self.m.export_policy_for(own) != Some(&self.policies[policy]) {
            self.wrong
                .push(format!("client {at}: another policy than {policy}"));
        }
        fresh.table.retain(|_, row| row.0 != own);
        for family in SHAPES[shape] {
            if !has.ended.contains_key(family) || fresh.ended.get(family) != Some(&1) {
                self.wrong.push(format!(
                    "client {at}: End-of-RIB {family}: {:?} fresh {:?}",
                    has.ended, fresh.ended
                ));
            }
        }
        let keys: BTreeSet<_> = has.table.keys().chain(fresh.table.keys()).collect();
        let both: BTreeSet<_> = (has.interest.iter())
            .map(|n| target_name(&target(SOURCE, *n).key()))
            .collect();
        for key in keys {
            // Each of the two is a source of these.
            if both.contains(key) {
                continue;
            }
            let (a, b) = (has.table.get(key), fresh.table.get(key));
            if a != b {
                let (a, b) = (a.map(|r| r.0), b.map(|r| r.0));
                self.wrong
                    .push(format!("client {at}: {key:?} has {a:?} wants {b:?}"));
            }
        }
        self.m.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(addr),
            session_id: 1,
        });
        self.before_message();
    }
}

fn fallbacks(m: &RibManager, into: &mut BTreeMap<String, u64>) {
    for family in m.metrics.registry().gather() {
        if family.name() != "bgp_rib_paced_fallback_total" {
            continue;
        }
        for metric in family.get_metric() {
            let labels: Vec<_> = metric
                .get_label()
                .iter()
                .map(|label| label.value().to_owned())
                .collect();
            #[expect(
                clippy::cast_possible_truncation,
                clippy::cast_sign_loss,
                reason = "a counter is a small whole number"
            )]
            let count = metric.get_counter().get_value() as u64;
            if count != 0 {
                *into.entry(labels.join("/")).or_default() += count;
            }
        }
    }
}

/// A long run chooses the histories itself: `MIXED_FIRST=1000 MIXED_SEEDS=3000`.
/// `MIXED_LOG=1` prints the events, `MIXED_MIN=0` sends every table in one turn.
#[test]
fn mixed_first_tables_with_every_event_between_pages() {
    let first = setting("MIXED_FIRST", 0);
    let min = usize::try_from(setting("MIXED_MIN", 1)).unwrap();
    let min = if min == 0 { usize::MAX } else { min };
    let page_rows = TEST_PAGE_ROWS.get();
    let mut wrong = vec![];
    let mut all = Seen::default();
    for seed in first..first + setting("MIXED_SEEDS", 20) {
        TEST_PAGE_ROWS.set([2, 5, 9, 40][usize::try_from(seed % 4).unwrap()]);
        let mut history = History::new(seed, min);
        for _ in 0..setting("MIXED_STEPS", 40) {
            history.step();
        }
        history.finish();
        if setting("MIXED_LOG", 0) == 1 {
            eprintln!("{}", history.log.join("\n"));
        }
        let seen = &history.seen;
        all.paged += seen.paged;
        all.mixed_paged += seen.mixed_paged;
        all.filtered_paged += seen.filtered_paged;
        all.counts += seen.counts;
        all.counts_in_pages += seen.counts_in_pages;
        all.ends += seen.ends;
        all.ends_in_pages += seen.ends_in_pages;
        all.limits += seen.limits;
        all.needless += seen.needless;
        fallbacks(&history.m, &mut all.fallbacks);
        wrong.extend((history.wrong.iter()).map(|text| format!("seed {seed} {text}")));
    }
    TEST_PAGE_ROWS.set(page_rows);
    eprintln!("{all:?}");
    let shown = wrong.len().min(60);
    assert!(
        wrong.is_empty(),
        "{} wrong\n{}",
        wrong.len(),
        wrong[..shown].join("\n")
    );
    assert!(all.mixed_paged > 0 || min == usize::MAX);
}
