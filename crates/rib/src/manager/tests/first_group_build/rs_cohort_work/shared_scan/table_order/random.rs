//! Random joins, flaps, restarts, full writers, policy, dataset and route
//! changes on a small table in small pages. Each client ends with the table and the
//! denials that a one-turn join of the same client gives.
use super::*;
use crate::manager::initial_member_replay::PacedFallbackCause::ChangeOutsideScan;

/// Dual-stack rows per family. A page holds a few of them.
const KEYS: u16 = 48;
const CLIENTS: u8 = 6;
/// Keys that [`World::wave`] adds and takes away together.
const WAVE: u16 = 40;
const STEPS: usize = 100;
const SEEDS: u64 = 160;
/// The first of the communities that the clients' own policies add.
const OWN_TAG: u32 = 0xfde9_0100;

#[derive(Clone, Copy, Debug)]
struct Shape {
    rs: bool,
    pcb: bool,
}

type Row = (PeerId, IpAddr, Arc<AttrSet>);

struct Client {
    n: u8,
    rx: mpsc::Receiver<OutboundRouteUpdate>,
    table: BTreeMap<Prefix, Row>,
    markers: Vec<(Afi, Safi)>,
    // Its writer is full: nobody reads it.
    parked: bool,
    policy: PolicyChain,
}

impl Client {
    fn read(&mut self) {
        while let Ok(update) = self.rx.try_recv() {
            for (prefix, _) in update.unicast_withdrawals() {
                self.table.remove(prefix);
            }
            for row in update
                .announce
                .iter()
                .filter(|row| update.announce_source_exclusion != Some(row.peer))
            {
                let value = (row.peer, row.next_hop, Arc::clone(&row.attributes));
                self.table.insert(row.prefix, value);
            }
            self.markers.extend(&update.end_of_rib);
            self.markers
                .sort_unstable_by_key(|(afi, _)| *afi == Afi::Ipv6);
        }
    }
}

struct World {
    manager: RibManager,
    _tx: mpsc::Sender<RibUpdate>,
    shape: Shape,
    clients: Vec<Client>,
    sessions: u64,
    dataset: Arc<DatasetHandle>,
    policy: PolicyChain,
    // The first key of the current wave.
    wave: Option<u16>,
    rng: u64,
}

impl World {
    fn start(seed: u64) -> Self {
        let (mut manager, tx, _) = fixture(0);
        manager.initial_dump_defer_min_routes = 0;
        let (dataset, policy) = blocked_policy();
        let mut world = Self {
            manager,
            _tx: tx,
            shape: Shape {
                rs: seed & 1 != 0,
                pcb: seed & 2 != 0,
            },
            clients: Vec::new(),
            sessions: 0,
            dataset,
            policy,
            wave: None,
            rng: seed.wrapping_mul(0x9e37_79b9_7f4a_7c15),
        };
        // A few rows, or enough that a page can hold every denied key.
        let page = [2 + world.next(8), 8 + world.next(40)][world.next(2)];
        TEST_PAGE_ROWS.set(page);
        for index in 0..KEYS {
            for key in prefixes(index) {
                world.change(SOURCE, key);
            }
        }
        // The group is published before anyone joins it.
        let policy = world.policy.clone();
        world.join(200, policy);
        settle(&mut world.manager);
        world.manager.initial_member_replays.min_routes = Some(1);
        world
    }

    fn next(&mut self, bound: usize) -> usize {
        self.rng = self
            .rng
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.rng >> 33).unwrap() % bound
    }

    fn key(&mut self) -> Prefix {
        let index = self.next(usize::from(KEYS) + 8);
        prefixes(u16::try_from(index).unwrap())[self.next(2)]
    }

    /// Announce `key` from `source`, sometimes kept back from everyone or
    /// from one client.
    fn change(&mut self, source: Ipv4Addr, key: Prefix) {
        let pref = 50 + 50 * u32::try_from(self.next(4)).unwrap();
        let tag = match self.next(8) {
            0 => Some(COMMUNITY_NO_ADVERTISE),
            1 | 2 => Some(64_601 + u32::try_from(self.next(CLIENTS.into())).unwrap()),
            _ => None,
        };
        let mut row = route(key, source, pref);
        AttrSet::edit(&mut row.attributes, |attrs| {
            attrs.extend(tag.map(|tag| PathAttribute::Communities(vec![tag])));
        });
        announce(&mut self.manager, source, vec![row]);
    }

    fn withdraw(&mut self, source: Ipv4Addr, key: Prefix) {
        let mut update = test_routes_received(peer_v4(source), Vec::new());
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
            unreachable!()
        };
        withdrawn.push((key, 0));
        self.manager.handle_update(update);
        drain_route_chunks(&mut self.manager);
    }

    /// Take the last wave of keys away and add the next, above it, so that a
    /// scan can find more rows than its table had.
    fn wave(&mut self) {
        let keys = |first: u16| (first..first + WAVE).flat_map(prefixes);
        let last = self.wave;
        let first = last.map_or(1_000, |first| first + WAVE);
        let rows = keys(first).map(|key| route(key, SOURCE, 100)).collect();
        let mut update = test_routes_received(peer_v4(SOURCE), rows);
        let RibUpdate::RoutesReceived { withdrawn, .. } = &mut update else {
            unreachable!()
        };
        withdrawn.extend(last.into_iter().flat_map(keys).map(|key| (key, 0)));
        self.manager.handle_update(update);
        drain_route_chunks(&mut self.manager);
        self.wave = Some(first);
    }

    /// Register a new session of client `n`, which holds nothing yet.
    fn join(&mut self, n: u8, policy: PolicyChain) {
        self.sessions += 1;
        let (peer, session_id) = (receiver(n), self.sessions);
        self.manager.handle_update(RibUpdate::SetPeerRsControl {
            peer,
            session_id,
            rs_control_asn: self.shape.rs.then_some(RS_ASN),
        });
        let (out, rx) = mpsc::channel(4);
        let mut up = test_peer_up(peer, session_id, out);
        let RibUpdate::PeerUp {
            peer_asn,
            sendable_families,
            export_policy,
            per_client_best,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *peer_asn = 64_600 + u32::from(n);
        *sendable_families = DUAL.to_vec();
        *per_client_best = self.shape.pcb;
        // A per-client-best group with a policy is not paged.
        *export_policy = (!self.shape.pcb).then(|| policy.clone());
        self.manager.handle_update(up);
        self.clients.push(Client {
            n,
            rx,
            table: BTreeMap::new(),
            markers: Vec::new(),
            parked: false,
            policy,
        });
    }

    /// End the session at `index` of `clients`.
    fn leave(&mut self, index: usize) -> Client {
        let client = self.clients.remove(index);
        let peer = receiver(client.n);
        let session_id = self.manager.outbound_session_ids.get(&peer).copied();
        self.manager.handle_update(RibUpdate::PeerDown {
            peer,
            session_id: session_id.unwrap_or(self.sessions),
        });
        drain_source_departure(&mut self.manager);
        client
    }

    fn read(&mut self) {
        for client in self.clients.iter_mut().filter(|client| !client.parked) {
            client.read();
        }
    }

    fn turn(&mut self) {
        self.read();
        turn(&mut self.manager);
        self.read();
    }

    /// One random event. `replace` lets clients get a policy of their own, and
    /// `restart` makes some start over on a scan of their own.
    fn step(&mut self, replace: bool, restart: bool) {
        let n = 1 + u8::try_from(self.next(CLIENTS.into())).unwrap();
        let index = self.clients.iter().position(|client| client.n == n);
        let source = [SOURCE, OTHER][self.next(2)];
        let registered =
            |world: &Self, n: u8| world.manager.outbound_peers.contains_key(&receiver(n));
        if restart && self.manager.is_initial_member_replay(receiver(n)) && self.next(8) == 0 {
            self.manager
                .recover_initial_member_replay(receiver(n), ChangeOutsideScan);
        }
        match self.next(17) {
            0..=7 => self.turn(),
            8 | 9 => {
                for _ in 0..=self.next(6) {
                    let key = self.key();
                    self.change(source, key);
                }
            }
            10 => {
                let key = self.key();
                self.withdraw(source, key);
            }
            11 if !self.shape.pcb => {
                let blocked: Vec<_> = (0..self.next(20)).map(|_| self.key()).collect();
                let members: Vec<_> = self
                    .clients
                    .iter()
                    .map(|client| client.n)
                    .filter(|n| registered(self, *n))
                    .collect();
                block(&mut self.manager, &self.dataset, blocked, &members);
            }
            12 | 13 => {
                let policy = match index {
                    Some(index) => self.leave(index).policy,
                    None => self.policy.clone(),
                };
                self.join(n, policy);
            }
            14 => {
                if let Some(index) = index {
                    self.clients[index].parked ^= true;
                }
            }
            15 if replace && !self.shape.pcb && registered(self, n) => {
                let policy = community_chain(OWN_TAG + u32::from(n));
                self.clients[index.unwrap()].policy = policy.clone();
                let (reply, _result) = oneshot::channel();
                self.manager
                    .handle_update(RibUpdate::ReplacePeerExportPolicy {
                        expected_registration: None,
                        peer: receiver(n),
                        export_policy: Some(policy),
                        reply,
                    });
            }
            16 if self.next(3) == 0 => self.wave(),
            _ => {}
        }
        self.read();
    }

    fn finish(&mut self) {
        for client in &mut self.clients {
            client.parked = false;
        }
        for _ in 0..10_000 {
            self.turn();
            self.manager.resync_dirty_peers_bounded();
            self.read();
            if self.manager.dirty_peers.is_empty()
                && self.clients.iter().all(|client| {
                    client.markers.len() >= DUAL.len()
                        && !self.manager.is_initial_member_replay(receiver(client.n))
                })
            {
                return;
            }
        }
        panic!("the clients never finished");
    }
}

#[test]
fn random_joins_and_changes_end_with_the_table_of_a_one_turn_join() {
    let mut compared = 0;
    let start = [
        buckets(),
        work("cohort_shared_rows"),
        work("cohort_scan_pages"),
        work("cohort_scan_cuts"),
        work("initial_replay_reconciles"),
        work("initial_replay_catch_ups"),
    ];
    for seed in 0..crate::manager::tests::orr_and_held_first_table::setting("JOIN_HISTORIES", SEEDS)
    {
        let mut world = World::start(seed);
        let context = format!("seed={seed} {:?}", world.shape);
        let replace = seed % 5 == 4;
        let restart = seed & 4 != 0;
        for _ in 0..STEPS {
            world.step(replace, restart);
        }
        world.finish();
        // Only another policy or a restart takes a client off its group's scan.
        if !replace && !restart {
            crate::manager::tests::assert_paced_fallbacks_where(
                &world.manager.metrics,
                |job| job == "initial_replay",
                &[],
            );
        }
        // Each client again, in one turn, on the state it ended with.
        world.manager.initial_member_replays.min_routes = Some(usize::MAX);
        world.manager.first_group_build_min_routes = usize::MAX;
        TEST_PAGE_ROWS.set(REGISTRATION_PAGE_SIZE);
        for _ in 0..world.clients.len() {
            let n = world.clients[0].n;
            let denied = denials(&mut world.manager, n);
            let paced = world.leave(0);
            world.join(n, paced.policy);
            settle(&mut world.manager);
            assert!(!world.manager.is_initial_member_replay(receiver(n)));
            world.read();
            let reference = world.clients.last().unwrap();
            assert_eq!(reference.markers.len(), DUAL.len(), "{context}: client {n}");
            assert_eq!(paced.markers, reference.markers, "{context}: client {n}");
            assert!(
                paced.table == reference.table,
                "{context}: client {n} has {} rows, not {}",
                paced.table.len(),
                reference.table.len()
            );
            assert_eq!(
                denied,
                denials(&mut world.manager, n),
                "{context}: the denials of client {n}"
            );
            compared += 1;
        }
    }
    let end = [
        buckets(),
        work("cohort_shared_rows"),
        work("cohort_scan_pages"),
        work("cohort_scan_cuts"),
        work("initial_replay_reconciles"),
        work("initial_replay_catch_ups"),
    ];
    eprintln!(
        "{compared} tables compared; buckets, shared rows, pages, cuts, restarts, catch-ups: {start:?} to {end:?}"
    );
    assert!(start.iter().zip(&end).all(|(start, end)| start < end));
}
