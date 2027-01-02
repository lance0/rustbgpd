//! Seeded random walk of one real session through catalog and neighbor edits
//! and config transactions, committed, refused and rolled back, while routes
//! keep arriving. No route may leave that neither configuration sends, and
//! every step ends on the table and the configuration a fresh start gives.
use super::transactions::{Daemon, persist, run};
use super::*;
use rustbgpd_api::peer_types::ConfigEvent;
use rustbgpd_api::proto;
use rustbgpd_wire::{RouteRefreshMessage, RouteRefreshSubtype};
use std::fmt::Write as _;
use std::net::SocketAddr;

const STEPS: usize = 60;
const CLASSES: [u8; 3] = [1, 2, 3];
const OFFERS: u8 = 200;
const CHAINS: [&[&str]; 4] = [&["permit-all"], &["out"], &["two"], &["out", "two"]];

/// Routes come in classes, the second octet of their prefix. `out` denies the
/// class `denied` and `two` denies class 2; a gate withholds its own class.
#[derive(Clone, Copy, Debug, PartialEq)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "each flag is one independent setting of the generated configuration"
)]
struct Shape {
    denied: u8,
    group_chain: usize,
    own_chain: Option<usize>,
    member: bool,
    gate: u8,
    hold: bool,
    strip: bool,
    /// The client is accepted from a range and always inherits the group.
    range: bool,
}

impl Shape {
    /// Whether a session that runs `self` takes the policies of `next`. A
    /// range member keeps its own, and the export setting that belongs with
    /// them, while the group's hold time waits for a reconnect.
    fn follows(self, running: Self, next: Self, change: Change) -> bool {
        // A group edit of `strip` alone installs it with the policies.
        let hot =
            change == Change::Group && next.hold == running.hold && next.strip != running.strip;
        let settled = self.hold == next.hold && (hot || self.strip == next.strip);
        !self.range || (next != running && settled)
    }

    /// Whether a transaction to `next` resets the group's range members: any
    /// group edit does unless it moves their policies and nothing else.
    fn reset_by(self, next: Self) -> bool {
        let chain = CHAINS[next.group_chain];
        let moved = self.group_chain != next.group_chain
            || (self.denied != next.denied && chain.contains(&"out"));
        self.hold != next.hold || (self.gate != next.gate && !moved)
    }

    fn allows(self, class: u8) -> bool {
        let chain = match self.own_chain {
            Some(own) if !self.range => CHAINS[own],
            _ if self.range || self.member => CHAINS[self.group_chain],
            _ => &[],
        };
        let withheld = (self.member && !self.range && self.gate == class)
            || (chain.contains(&"out") && self.denied == class)
            || (chain.contains(&"two") && class == 2);
        !withheld
    }

    fn config(self) -> Config {
        let mut toml = format!(
            r#"{BASE}
[policy.definitions.out]
default_action = "permit"
[[policy.definitions.out.statements]]
action = "deny"
prefix = "10.{}.0.0/16"
le = 32
[policy.definitions.two]
default_action = "permit"
[[policy.definitions.two.statements]]
action = "deny"
prefix = "10.2.0.0/16"
le = 32
"#,
            self.denied
        );
        for class in CLASSES {
            write!(
                toml,
                r#"
[policy.definitions.class-{class}]
default_action = "deny"
[[policy.definitions.class-{class}.statements]]
action = "permit"
prefix = "10.{class}.0.0/16"
le = 32
[policy.conditional_advertisements.hold-{class}]
advertise_policy = "class-{class}"
advertise_if = "present"
condition_prefixes = ["172.20.0.0/16"]
settle_time = 0
"#
            )
            .unwrap();
        }
        write!(
            toml,
            "[peer_groups.edge]\nfamilies = [\"ipv4_unicast\", \"ipv6_unicast\"]\n\
             export_policy_chain = {:?}\n",
            CHAINS[self.group_chain]
        )
        .unwrap();
        if self.gate > 0 {
            writeln!(
                toml,
                "conditional_advertisements = [\"hold-{}\"]",
                self.gate
            )
            .unwrap();
        }
        if self.hold {
            toml.push_str("hold_time = 45\n");
        }
        if self.strip {
            toml.push_str("remove_private_as = \"all\"\n");
        }
        if self.range {
            write!(
                toml,
                "[[dynamic_neighbors]]\nprefix = \"127.0.0.0/24\"\n\
                 remote_asn = {SOURCE_ASN}\npeer_group = \"edge\"\n"
            )
            .unwrap();
        } else {
            write!(
                toml,
                "[[neighbors]]\naddress = \"{SOURCE}\"\nremote_asn = {SOURCE_ASN}\n\
                 families = [\"ipv4_unicast\", \"ipv6_unicast\"]\n"
            )
            .unwrap();
            if self.member {
                toml.push_str("peer_group = \"edge\"\n");
            }
            if let Some(own) = self.own_chain {
                writeln!(toml, "export_policy_chain = {:?}", CHAINS[own]).unwrap();
            }
        }
        load_test_config(&toml)
    }
}

pub(super) struct Random(pub(super) u64);

impl Random {
    pub(super) fn below(&mut self, n: usize) -> usize {
        self.0 = (self.0)
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        usize::try_from(self.0 >> 33).unwrap() % n
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Change {
    Policy,
    Group,
    Chain,
    Membership,
    Commit,
    /// The candidate file cannot be staged, or cannot be published.
    RefusedStage,
    RefusedPublish,
    /// Committed with a confirmation timer, then aborted or confirmed.
    Aborted,
    Confirmed,
}

pub(super) struct Client {
    socket: TcpStream,
    buf: BytesMut,
    announced: BTreeSet<Ipv4Prefix>,
}

fn open() -> OpenMessage {
    let mut open = dual_stack_open();
    open.capabilities
        .extend([Capability::RouteRefresh, Capability::EnhancedRouteRefresh]);
    open
}

impl Client {
    pub(super) async fn expect_deconfigured(&mut self) {
        crate::peer_manager::tests::collision::expect_cease(
            &mut self.socket,
            &mut self.buf,
            9,
            &[6, 3],
        )
        .await;
    }

    /// The next message, or `None` once the session has ended.
    pub(super) async fn next(&mut self) -> Option<Message> {
        use tokio::io::AsyncReadExt as _;
        loop {
            let max = rustbgpd_wire::MAX_MESSAGE_LEN;
            if let Ok(Some(len)) = peek_message_length(&self.buf, max)
                && self.buf.len() >= usize::from(len)
            {
                let mut frame = self.buf.split_to(usize::from(len)).freeze();
                return match decode_message(&mut frame, max).unwrap() {
                    Message::Notification(_) => None,
                    message => Some(message),
                };
            }
            if !matches!(self.socket.read_buf(&mut self.buf).await, Ok(1..)) {
                return None;
            }
        }
    }

    async fn read(&mut self) -> Option<Message> {
        let message = tokio::time::timeout(Duration::from_secs(5), self.next()).await;
        message.ok()?
    }

    pub(super) async fn send(&mut self, message: &Message) -> bool {
        use tokio::io::AsyncWriteExt as _;
        let encoded = encode_message(message).unwrap();
        self.socket.write_all(&encoded).await.is_ok()
    }

    pub(super) async fn connect(peers: &mpsc::Sender<PeerManagerCommand>) -> Option<Self> {
        let (client, _) = Self::dial(peers, (SOURCE, 40000).into(), open(), || ()).await?;
        Some(client)
    }

    /// Connect as `address`. Also the daemon's OPEN. `opened` runs when that
    /// has arrived and nothing is sent yet.
    pub(super) async fn dial(
        peers: &mpsc::Sender<PeerManagerCommand>,
        address: SocketAddr,
        open: OpenMessage,
        opened: impl FnOnce(),
    ) -> Option<(Self, OpenMessage)> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let socket = TcpStream::connect(listener.local_addr().unwrap());
        let (socket, accepted) = tokio::join!(socket, listener.accept());
        let command = PeerManagerCommand::AcceptInbound {
            stream: accepted.unwrap().0,
            peer_addr: address,
            tcp_ao_info: None,
            tcp_ao_generation: None,
            vrf: None,
        };
        peers.send(command).await.unwrap();
        let mut client = Self {
            socket: socket.unwrap(),
            buf: BytesMut::new(),
            announced: BTreeSet::new(),
        };
        let Some(Message::Open(theirs)) = client.read().await else {
            return None;
        };
        opened();
        let end_of_rib = UpdateMessage::build(&[], &[], &[], true, false, Ipv4UnicastMode::Body);
        let up = client.send(&Message::Open(open)).await
            && client.send(&Message::Keepalive).await
            && matches!(client.read().await, Some(Message::Keepalive))
            && client.send(&Message::Update(end_of_rib)).await;
        up.then_some((client, theirs))
    }

    /// The whole table, or `None` once the session has ended.
    pub(super) async fn table(&mut self) -> Option<BTreeSet<Ipv4Prefix>> {
        let request = RouteRefreshMessage::new(Afi::Ipv4, Safi::Unicast);
        if !self.send(&Message::RouteRefresh(request)).await {
            return None;
        }
        let (mut table, mut replaying) = (BTreeSet::new(), false);
        loop {
            match self.read().await? {
                Message::RouteRefresh(marker) => match marker.subtype() {
                    RouteRefreshSubtype::BoRR => replaying = true,
                    RouteRefreshSubtype::EoRR => return Some(table),
                    _ => {}
                },
                Message::Update(update) => {
                    let parsed = update.parse(true, false, &[]).unwrap();
                    let announced: Vec<_> = (parsed.announced.iter())
                        .map(|route| route.prefix)
                        .filter(|prefix| prefix.addr.octets()[0] == 10)
                        .collect();
                    self.announced.extend(&announced);
                    if replaying {
                        for route in &parsed.withdrawn {
                            table.remove(&route.prefix);
                        }
                        table.extend(announced);
                    }
                }
                _ => {}
            }
        }
    }
}

fn offer(i: u8) -> [Ipv4Prefix; 3] {
    CLASSES.map(|class| Ipv4Prefix::new(Ipv4Addr::new(10, class, i, 0), 24))
}

fn class(prefix: Ipv4Prefix) -> u8 {
    prefix.addr.octets()[1]
}

fn routes(announce: &[Ipv4Prefix], withdraw: &[Ipv4Prefix]) -> RibUpdate {
    let mut update = from_observer(barrier());
    if let RibUpdate::RoutesReceived {
        announced,
        withdrawn,
        ..
    } = &mut update
    {
        let template = announced.remove(0);
        announced.extend(announce.iter().map(|prefix| {
            let mut route = template.clone();
            route.prefix = Prefix::V4(*prefix);
            route
        }));
        withdrawn.extend(withdraw.iter().map(|prefix| (Prefix::V4(*prefix), 0)));
    }
    update
}

struct Walk {
    daemon: Daemon,
    client: Option<Client>,
    /// Sessions the client has opened.
    sessions: usize,
    random: Random,
    refused_plans: usize,
}

impl Walk {
    async fn reset(peers: mpsc::Sender<PeerManagerCommand>) {
        let (reply, done) = oneshot::channel();
        let command = PeerManagerCommand::ResetPeer {
            peer: key(SOURCE),
            reason: None,
            reply,
        };
        peers.send(command).await.unwrap();
        let _ = done.await.unwrap();
    }

    /// Whether the transaction was committed. With `resets`, committing it or
    /// taking it back ends the client's session.
    async fn transaction(&mut self, next: &Config, change: Change, resets: bool) -> bool {
        let sessions = self.sessions;
        let candidate_toml = crate::config::persisted_config_document(next).unwrap();
        let confirm = matches!(change, Change::Aborted | Change::Confirmed);
        let confirm_id = if confirm { "walk" } else { "" }.to_owned();
        let request = proto::ApplyConfigTransactionRequest {
            expected_runtime_snapshot_token: self.daemon.token(&candidate_toml).await,
            candidate_toml,
            confirm_id: confirm_id.clone(),
            confirm_timeout_seconds: if confirm { 60 } else { 0 },
            ..Default::default()
        };
        let bounce = self.random.below(4) == 0;
        let bounced = std::sync::atomic::AtomicBool::new(false);
        let peers = self.daemon.peers.clone();
        let events = &mut self.daemon.persist;
        let save = async {
            if change == Change::RefusedStage {
                let Some(ConfigEvent::ConfigTransactionCommitted { ack: Some(ack), .. }) =
                    events.recv().await
                else {
                    panic!("a transaction stages its candidate file");
                };
                ack.fail_write("refused by the test");
            } else {
                let publish = async {
                    if bounce {
                        Self::reset(peers).await;
                        bounced.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    change != Change::RefusedPublish
                };
                persist(events, publish).await;
            }
            std::future::pending::<()>().await;
        };
        // A rejected or empty plan ends the apply without staging a file.
        let result = tokio::select! {
            biased;
            () = save => unreachable!(),
            result = self.daemon.controller.clone().apply(request) => result,
        };
        if bounced.load(std::sync::atomic::Ordering::SeqCst) {
            self.reconnected(sessions).await;
        }
        let status = match result {
            Ok(response) => proto::ConfigTransactionPlanStatus::try_from(response.status).unwrap(),
            Err(error) => {
                assert!(
                    matches!(change, Change::RefusedStage | Change::RefusedPublish),
                    "{error:?}"
                );
                return false;
            }
        };
        match status {
            proto::ConfigTransactionPlanStatus::Committable => {}
            proto::ConfigTransactionPlanStatus::Noop => return true,
            _ => {
                self.refused_plans += 1;
                return false;
            }
        }
        if resets {
            self.reconnected(sessions).await;
        }
        if !confirm {
            return true;
        }
        if self.random.below(2) == 0 {
            // Live again under the candidate before the decision.
            self.connected().await;
        }
        if change == Change::Confirmed {
            let request = proto::ConfirmConfigTransactionRequest { confirm_id };
            let controller = self.daemon.controller.clone();
            controller.confirm(request).await.unwrap();
            return true;
        }
        let sessions = self.sessions;
        self.daemon.abort(&confirm_id).await.unwrap();
        if resets {
            self.reconnected(sessions).await;
        }
        false
    }

    async fn edit(&self, next: &Config, change: Change) {
        let mutation = match change {
            Change::Policy => OwnedCatalogMutation::SetPolicy {
                name: "out".into(),
                definition: Box::new(policy_definition(next, "out")),
            },
            Change::Group => OwnedCatalogMutation::SetPeerGroup {
                name: "edge".into(),
                definition: Box::new(crate::policy_admin::config_peer_group_to_api(
                    &next.peer_groups["edge"],
                )),
            },
            Change::Chain if next.neighbors[0].export_policy_chain.is_empty() => {
                OwnedCatalogMutation::ClearNeighborExportChain {
                    address: SOURCE,
                    interface: None,
                }
            }
            Change::Chain => OwnedCatalogMutation::SetNeighborExportChain {
                address: SOURCE,
                interface: None,
                policy_names: next.neighbors[0].export_policy_chain.clone(),
            },
            _ => match next.neighbors[0].peer_group.clone() {
                Some(peer_group) => OwnedCatalogMutation::SetNeighborPeerGroup {
                    address: SOURCE,
                    interface: None,
                    peer_group,
                },
                None => OwnedCatalogMutation::ClearNeighborPeerGroup {
                    address: SOURCE,
                    interface: None,
                },
            },
        };
        let (reply, response) = oneshot::channel();
        let command = PeerManagerCommand::OwnedCatalogMutation { mutation, reply };
        self.daemon.peers.send(command).await.unwrap();
        let outcome = response.await.unwrap();
        assert!(
            matches!(outcome, OwnedCatalogMutationOutcome::Success),
            "{outcome:?}"
        );
    }

    /// The client's table, over a new session if the last one has ended.
    async fn connected(&mut self) -> BTreeSet<Ipv4Prefix> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(20);
        loop {
            if let Some(client) = &mut self.client
                && let Some(table) = client.table().await
            {
                return table;
            }
            let old = self.client.take();
            self.client = Client::connect(&self.daemon.peers).await;
            if let Some(new) = &mut self.client {
                self.sessions += 1;
                new.announced
                    .extend(old.into_iter().flat_map(|old| old.announced));
            }
            assert!(tokio::time::Instant::now() < deadline, "no session");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// Connected again after `sessions` earlier sessions.
    async fn reconnected(&mut self, sessions: usize) {
        while self.sessions == sessions {
            self.connected().await;
        }
    }

    fn announced(&mut self) -> BTreeSet<Ipv4Prefix> {
        std::mem::take(&mut self.client.as_mut().unwrap().announced)
    }

    fn next(&mut self, running: Shape) -> (Shape, Change) {
        let mut next = running;
        let denied = u8::try_from(self.random.below(4)).unwrap();
        let chain = self.random.below(CHAINS.len());
        let own = (self.random.below(2) == 0).then_some(chain);
        match self.random.below(if running.range { 4 } else { 8 }) {
            0 => {
                next.denied = denied;
                return (next, Change::Policy);
            }
            1 => {
                next.group_chain = chain;
                next.strip = self.random.below(2) == 0;
                next.hold ^= self.random.below(if running.range { 2 } else { 3 }) == 0;
                return (next, Change::Group);
            }
            6 => {
                next.own_chain = own;
                return (next, Change::Chain);
            }
            7 => {
                next.member = !running.member;
                return (next, Change::Membership);
            }
            _ => {}
        }
        match self.random.below(3) {
            0 => {
                next.denied = denied;
                next.group_chain = chain;
                next.gate = u8::try_from(self.random.below(4)).unwrap();
            }
            1 => next.hold = !running.hold,
            _ if !running.range => {
                next.member = !running.member;
                next.own_chain = own;
            }
            _ => next.gate = denied,
        }
        let change = [
            Change::Commit,
            Change::RefusedStage,
            Change::RefusedPublish,
            Change::Aborted,
            Change::Confirmed,
        ][self.random.below(5)];
        (next, change)
    }
}

async fn start(shape: Shape, seed: u64) -> Walk {
    let initial = shape.config();
    let (mut mgr, rib_tx, rib_task) = manager_with_rib_for(initial.clone());
    let updates = register_observer(&rib_tx).await;
    if !shape.range {
        let resolved = initial.resolve_neighbor(&initial.neighbors[0]).unwrap();
        let config = PeerManager::peer_manager_config_from_resolved(resolved, false);
        mgr.add_peer(config).await.unwrap();
    }
    mgr.reconcile_conditional_advertisements().await;
    let daemon = run(Retained {
        mgr,
        rib_tx,
        rib_task,
        observer: Observer {
            updates,
            routes: BTreeSet::new(),
            withdrawn: BTreeSet::new(),
        },
        source_peer: observer_peer(),
    });
    Walk {
        daemon,
        client: None,
        sessions: 0,
        random: Random(seed),
        refused_plans: 0,
    }
}

async fn walk(seed: u64, range: bool) {
    let mut running = Shape {
        denied: 1,
        group_chain: 1,
        own_chain: None,
        member: true,
        gate: 0,
        hold: false,
        strip: false,
        range,
    };
    let mut walk = start(running, seed).await;
    walk.connected().await;
    let mut installed = running;
    let rib = walk.daemon.rib_tx.clone();
    let all: Vec<_> = (0..=OFFERS).flat_map(offer).collect();
    for step in 0..STEPS {
        let (next, change) = walk.next(running);
        let label = format!("seed {seed} step {step} {change:?}: {running:?} -> {next:?}");
        rib.send(routes(&offer(OFFERS), &[])).await.unwrap();
        let offers = rib.clone();
        let offering = tokio::spawn(async move {
            for i in 0..OFFERS {
                offers.send(routes(&offer(i), &[])).await.unwrap();
                tokio::time::sleep(Duration::from_micros(300)).await;
            }
        });
        let config = next.config();
        let sessions = walk.sessions;
        let committed = match change {
            Change::Policy | Change::Group | Change::Chain | Change::Membership => {
                walk.edit(&config, change).await;
                true
            }
            _ => {
                let resets = range && running.reset_by(next);
                walk.transaction(&config, change, resets).await
            }
        };
        let settled = if committed { next } else { running };
        let before = installed;
        if walk.sessions != sessions || installed.follows(running, settled, change) {
            installed = settled;
        }
        offering.await.unwrap();

        let want = all.iter().copied();
        let want: BTreeSet<_> = want.filter(|p| installed.allows(class(*p))).collect();
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        while walk.connected().await != want {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{label}: the table is not what {installed:?} sends"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        let mixed: BTreeSet<_> = (walk.announced().into_iter().map(class))
            .filter(|class| [before, running, next].iter().all(|s| !s.allows(*class)))
            .collect();
        assert_eq!(
            mixed,
            BTreeSet::new(),
            "{label}: neither sends these classes"
        );
        let runtime = crate::reload::runtime_config_snapshot(&walk.daemon.peers)
            .await
            .unwrap();
        let document = |config| crate::config::persisted_config_document(config).unwrap();
        assert_eq!(document(&runtime), document(&settled.config()), "{label}");

        rib.send(routes(&[], &all)).await.unwrap();
        while !walk.connected().await.is_empty() {}
        walk.announced();
        running = settled;
    }
    println!(
        "seed {seed} range {range}: {} refused plans",
        walk.refused_plans
    );
    walk.daemon.rib_task.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn random_edits_of_a_static_neighbor_never_mix_two_configurations() {
    for seed in 1..=2 {
        Box::pin(walk(seed, false)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn random_edits_of_a_range_member_never_mix_two_configurations() {
    for seed in 1..=2 {
        Box::pin(walk(seed, true)).await;
    }
}
