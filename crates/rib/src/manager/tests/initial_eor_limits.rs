//! Each family's first table uses the session's exact Add-Path limit, and
//! its initial End-of-RIB follows that table once.
//!
//! Every case runs the real actor over real messages and a real receiver
//! channel, except the departure one, which steps the manager. `RESULT`
//! lines and panics report what the receiver was sent; `FIXTURE` ones report
//! a setup that did not do what the case needs. The clock is paused, so a
//! quiet wait ends only once every task is idle.

use super::*;
use crate::{EorGraceConfig, EorGracePeerConfig};

type Family = (Afi, Safi);

const V4: Family = (Afi::Ipv4, Safi::Unicast);
const V6: Family = (Afi::Ipv6, Safi::Unicast);
const VPN: Family = (Afi::Ipv4, Safi::MplsVpn);
const LABELED: Family = (Afi::Ipv4, Safi::LabeledUnicast);
const EVPN: Family = (Afi::L2Vpn, Safi::Evpn);
const RTC: Family = (Afi::Ipv4, Safi::RtConstrain);
const FAMILIES: [Family; 5] = [V4, V6, VPN, LABELED, EVPN];
const TARGET: PeerId = peer_v4(Ipv4Addr::new(192, 0, 2, 70));
const SESSION: u64 = 7;
const PREFIXES: u8 = 4;
const SOURCES: u8 = 3;
/// Well past the 1 s resync tick and the 10 ms backlog retry.
const QUIET: Duration = Duration::from_secs(10);
const GRACE: Duration = Duration::from_mins(1);

fn label(family: Family) -> &'static str {
    match family {
        V4 => "v4",
        V6 => "v6",
        VPN => "vpn",
        LABELED => "labeled",
        EVPN => "evpn",
        _ => "rtc",
    }
}

fn family_of(prefix: &Prefix) -> Family {
    match prefix {
        Prefix::V4(_) => V4,
        Prefix::V6(_) => V6,
    }
}

#[derive(Clone)]
struct Case {
    name: &'static str,
    sendable: Vec<Family>,
    limits: Vec<(Family, u32)>,
    /// Families that must get a marker, with the paths per prefix the
    /// receiver must hold (0 for a withheld family).
    expect: Vec<(Family, usize)>,
}

impl Case {
    fn dual(name: &'static str, v4: u32, v6: u32) -> Self {
        Self {
            name,
            sendable: dual_stack_sendable(),
            limits: vec![(V4, v4), (V6, v6)],
            expect: vec![(V4, v4 as usize), (V6, v6 as usize)],
        }
    }

    /// IPv4 sendable at `v4`; IPv6 withheld, so it gets only a marker.
    fn v6_withheld(name: &'static str, v4: u32) -> Self {
        Self {
            sendable: vec![V4],
            limits: vec![(V4, v4)],
            expect: vec![(V4, v4 as usize), (V6, 0)],
            ..Self::dual(name, v4, 0)
        }
    }

    fn peer_up(&self, outbound_tx: mpsc::Sender<OutboundRouteUpdate>) -> RibUpdate {
        self.session_up(SESSION, None, outbound_tx)
    }

    fn session_up(
        &self,
        session_id: u64,
        supersedes: Option<u64>,
        outbound_tx: mpsc::Sender<OutboundRouteUpdate>,
    ) -> RibUpdate {
        RibUpdate::PeerUp {
            supersedes: supersedes.and_then(std::num::NonZeroU64::new),
            peer: TARGET,
            session_id,
            peer_asn: 65100,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: self.sendable.clone(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            per_client_best: false,
            interpret_rfc1997: true,
            add_path_send_families: self.limits.clone(),
            negotiated_orf_recv: vec![],
            negotiated_llgr_families: vec![],
        }
    }
}

fn withheld_v6(session_id: u64) -> RibUpdate {
    RibUpdate::SetPeerWithheldFamilies {
        peer: TARGET,
        session_id,
        families: vec![(V6, crate::update::ExactExportErrorCode::MissingIpv6NextHop)],
    }
}

/// The unlock of IPv6 a session sends when a reload supplies its next hop.
fn unlock_v6(session_id: u64, limit: u32) -> RibUpdate {
    RibUpdate::PeerFamilySendable {
        peer: TARGET,
        session_id,
        family: V6,
        add_path_send_limit: Some(limit),
    }
}

fn down(peer: PeerId, session_id: u64) -> RibUpdate {
    RibUpdate::PeerDown { peer, session_id }
}

fn gr_helper(peer: PeerId, session_id: u64, families: Vec<Family>) -> RibUpdate {
    RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved(families),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    }
}

/// Initial-table turns run on this thread, where the actor also runs.
fn table_turns() -> usize {
    crate::manager::slice_timing::group_work()
        .get("initial_table_turns")
        .copied()
        .unwrap_or(0)
}

/// Every announced (family, key, path ID, source host) of one message.
fn announced(update: &OutboundRouteUpdate) -> Vec<(Family, String, u32, u8)> {
    let host = |peer: PeerId| match peer.addr() {
        IpAddr::V4(address) => address.octets()[3],
        IpAddr::V6(address) => address.octets()[15],
    };
    let mut rows: Vec<_> = update
        .announce
        .iter()
        .map(|r| {
            let source = host(r.peer);
            (
                family_of(&r.prefix),
                r.prefix.to_string(),
                r.path_id,
                source,
            )
        })
        .collect();
    rows.extend(update.vpn_announce.iter().map(|r| {
        let key = format!("{:?}", r.nlri.key());
        (VPN, key, r.path_id, host(r.peer))
    }));
    rows.extend(update.labeled_announce.iter().map(|r| {
        let key = format!("{:?}", r.nlri.key());
        (LABELED, key, r.path_id, host(r.peer))
    }));
    rows.extend(
        update
            .evpn_announce
            .iter()
            .map(|r| (EVPN, format!("{:?}", r.key()), 0, host(r.peer))),
    );
    rows
}

/// What the receiver was sent, applied message by message.
#[derive(Default)]
struct Stream {
    name: &'static str,
    messages: usize,
    /// Every path of this connection, by (family, key), with its source.
    table: HashMap<(Family, String), BTreeMap<u32, u8>>,
    /// Only the paths sent since the last [`Stream::begin_phase`].
    sent: HashMap<(Family, String), BTreeMap<u32, u8>>,
    /// (family, message number, fewest paths on any of its prefixes then).
    markers: Vec<(Family, usize, usize)>,
    most_paths: HashMap<Family, usize>,
}

impl Stream {
    fn new(case: &Case) -> Self {
        Self {
            name: case.name,
            ..Self::default()
        }
    }

    /// Judge what follows on its own: its rows, and its markers against
    /// them. The connection's most paths per prefix keeps counting.
    fn begin_phase(&mut self) {
        self.sent.clear();
        self.markers.clear();
    }

    fn paths(&self, family: Family) -> Vec<usize> {
        let mut counts: Vec<_> = self
            .sent
            .iter()
            .filter(|((of, _), _)| *of == family)
            .map(|(_, ids)| ids.len())
            .collect();
        counts.resize(usize::from(PREFIXES).max(counts.len()), 0);
        counts
    }

    /// The live IPv4 table includes withdrawals received after registration.
    fn assert_retained_ipv4(&self, paths: u8) {
        let expected: BTreeMap<u32, u8> = (1..=paths).map(|host| (u32::from(host), host)).collect();
        let live_prefixes = self
            .table
            .iter()
            .filter(|((family, _), ids)| *family == V4 && !ids.is_empty())
            .count();
        assert_eq!(
            live_prefixes,
            usize::from(PREFIXES),
            "RESULT [{}]: retained IPv4 prefix count",
            self.name
        );
        for n in 0..PREFIXES {
            let prefix = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, n), 32).to_string();
            assert_eq!(
                self.table.get(&(V4, prefix.clone())),
                Some(&expected),
                "RESULT [{}]: retained IPv4 path IDs and sources for {prefix}",
                self.name
            );
        }
    }

    fn record(&mut self, update: &OutboundRouteUpdate) {
        self.messages += 1;
        let mut rows: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
        let mut withdrawn = BTreeSet::new();
        assert!(
            update.vpn_withdraw.is_empty()
                && update.labeled_withdraw.is_empty()
                && update.evpn_withdraw.is_empty(),
            "FIXTURE [{}]: no case withdraws these families",
            self.name
        );
        for (prefix, path_id) in update.unicast_withdrawals() {
            withdrawn.insert(format!("{prefix}#{path_id}"));
            let key = (family_of(prefix), prefix.to_string());
            for table in [&mut self.table, &mut self.sent] {
                if let Some(ids) = table.get_mut(&key) {
                    ids.remove(path_id);
                }
            }
        }
        for (family, key, path_id, host) in announced(update) {
            rows.entry(label(family))
                .or_default()
                .insert(format!("{key}#{path_id}"));
            for table in [&mut self.table, &mut self.sent] {
                table
                    .entry((family, key.clone()))
                    .or_default()
                    .insert(path_id, host);
            }
        }
        for ((family, _), ids) in &self.table {
            let most = self.most_paths.entry(*family).or_default();
            *most = ids.len().max(*most);
        }
        for &family in &update.end_of_rib {
            let fewest = self.paths(family).into_iter().min().unwrap_or(0);
            self.markers.push((family, self.messages, fewest));
        }
        let markers: Vec<_> = update.end_of_rib.iter().map(|f| label(*f)).collect();
        println!(
            "RESULT: [{}] message {}: announce={rows:?} withdraw={withdrawn:?} end_of_rib={markers:?}",
            self.name, self.messages
        );
    }

    fn markers_of(&self, family: Family) -> usize {
        self.markers.iter().filter(|m| m.0 == family).count()
    }

    /// Print the facts and return every way they differ from the correct
    /// result, or panic when the case never reached a marker.
    fn judge(&self, case: &Case) -> Vec<String> {
        let mut wrong = Vec::new();
        for &(family, want) in &case.expect {
            let of: Vec<_> = self.markers.iter().filter(|m| m.0 == family).collect();
            assert!(
                !of.is_empty(),
                "FIXTURE [{}]: no {} End-of-RIB was sent",
                case.name,
                label(family)
            );
            let (_, at, fewest) = *of[0];
            let finals = self.paths(family);
            let most = self.most_paths.get(&family).copied().unwrap_or(0);
            let complete = finals.iter().all(|&paths| paths == want);
            // Every source ties, so the best paths are the lowest hosts'.
            let best: Vec<u8> = (1..).take(want).collect();
            let content = !complete
                || self
                    .sent
                    .iter()
                    .filter(|((of, _), ids)| *of == family && !ids.is_empty())
                    .all(|(_, ids)| ids.values().copied().eq(best.iter().copied()));
            let early = fewest < want && complete;
            let repeat = of.len() > 1;
            let over = most > want;
            println!(
                "RESULT: [{}] {}: allowed={want} end_of_rib_count={} first_at_message={at} \
                 fewest_paths_at_first={fewest} final_paths={finals:?} most_paths_ever={most} \
                 early={early} repeat={repeat} over_limit={over}",
                case.name,
                label(family),
                of.len()
            );
            for (bad, what) in [
                (early, "M1-early"),
                (repeat, "M1-repeat"),
                (over, "OVER-LIMIT"),
                (!complete, "MISSING-OR-EXTRA-PATHS"),
                (!content, "WRONG-PATHS"),
            ] {
                if bad {
                    wrong.push(format!("{what} {}", label(family)));
                }
            }
        }
        for family in FAMILIES.into_iter().chain([RTC]) {
            if !case.expect.iter().any(|(of, _)| *of == family)
                && (self.markers_of(family) != 0 || self.sent.keys().any(|(of, _)| *of == family))
            {
                wrong.push(format!("UNEXPECTED {}", label(family)));
            }
        }
        wrong
    }
}

struct Rib {
    name: &'static str,
    tx: mpsc::Sender<RibUpdate>,
    metrics: BgpMetrics,
    actor: tokio::task::JoinHandle<()>,
}

/// `routes`' source registers and announces them.
fn unicast_routes(source: PeerId, announced: Vec<Route>) -> RibUpdate {
    RibUpdate::RoutesReceived {
        session_id: 0,
        peer: source,
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    }
}

impl Rib {
    fn spawn(name: &'static str, configure: impl FnOnce(RibManager) -> RibManager) -> Self {
        let (tx, rx) = mpsc::channel(64);
        let metrics = BgpMetrics::new();
        let manager = configure(RibManager::new(
            rx,
            dummy_query_rx(),
            None,
            None,
            metrics.clone(),
        ));
        Self {
            name,
            tx,
            metrics,
            actor: tokio::spawn(manager.run()),
        }
    }

    /// Start the actor and give it three sources for every prefix.
    async fn start(case: &Case, configure: impl FnOnce(RibManager) -> RibManager) -> Self {
        Self::start_with(case.name, SOURCES, configure).await
    }

    async fn start_with(
        name: &'static str,
        sources: u8,
        configure: impl FnOnce(RibManager) -> RibManager,
    ) -> Self {
        let rib = Self::spawn(name, configure);
        rib.seed(sources).await;
        let best = rib.barrier().await;
        // Deferred source registrations finish before any turn is counted.
        tokio::time::sleep(QUIET).await;
        assert_eq!(
            best,
            2 * usize::from(PREFIXES),
            "FIXTURE [{name}]: wrong Loc-RIB size"
        );
        rib
    }

    /// `sources` paths for every unicast prefix.
    async fn seed(&self, sources: u8) {
        for host in 1..=sources {
            let v4: Vec<_> = (0..PREFIXES)
                .map(|n| {
                    make_route(
                        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, n), 32),
                        Ipv4Addr::new(10, 0, 0, host),
                    )
                })
                .collect();
            let v6: Vec<_> = (0..PREFIXES)
                .map(|n| {
                    make_v6_route(
                        Ipv6Prefix::new(
                            Ipv6Addr::new(0x2001, 0xdb8, 0x700, u16::from(n), 0, 0, 0, 0),
                            64,
                        ),
                        Ipv6Addr::new(0x2001, 0xdb8, 0xffff, 0, 0, 0, 0, u16::from(host)),
                    )
                })
                .collect();
            for routes in [v4, v6] {
                let source = routes[0].peer;
                self.send(registering_peer_up(source, 0)).await;
                self.send(unicast_routes(source, routes)).await;
            }
        }
    }

    /// Three VPN and labeled paths, and three EVPN sources, for every key.
    async fn seed_other_families(&self) {
        for host in 1..=SOURCES {
            let address = Ipv4Addr::new(10, 0, 0, host);
            let source = peer_v4(address);
            self.send(RibUpdate::VpnRoutesReceived {
                session_id: 0,
                peer: source,
                announced: (0..PREFIXES)
                    .map(|n| make_vpn_rib_route(address, n, 100, 100))
                    .collect(),
                withdrawn: vec![],
            })
            .await;
            self.send(RibUpdate::LabeledRoutesReceived {
                session_id: 0,
                peer: source,
                announced: (0..PREFIXES)
                    .map(|n| make_labeled_rib_route(address, n, 100, 100))
                    .collect(),
                withdrawn: vec![],
            })
            .await;
            let mut evpn = unicast_routes(source, vec![]);
            let RibUpdate::RoutesReceived { evpn_announced, .. } = &mut evpn else {
                unreachable!()
            };
            *evpn_announced = (0..PREFIXES)
                .map(|n| EvpnRibRoute {
                    peer: source,
                    peer_router_id: address,
                    ..make_evpn_imet(Ipv4Addr::new(10, 0, 0, 1), u32::from(n))
                })
                .collect();
            self.send(evpn).await;
        }
        self.barrier().await;
    }

    async fn send(&self, update: RibUpdate) {
        assert!(
            self.tx.send(update).await.is_ok(),
            "FIXTURE [{}]: the RIB actor stopped",
            self.name
        );
    }

    fn queue(&self, update: RibUpdate) {
        assert!(
            self.tx.try_send(update).is_ok(),
            "FIXTURE [{}]: the RIB queue refused a message",
            self.name
        );
    }

    /// Everything queued before this call has been handled.
    async fn barrier(&self) -> usize {
        let (reply, count) = oneshot::channel();
        self.send(RibUpdate::QueryLocRibCount { reply }).await;
        count.await.expect("FIXTURE: the RIB actor stopped")
    }

    /// Live outbound-credit refusals toward any peer.
    fn refusals(&self) -> f64 {
        self.metrics
            .registry()
            .gather()
            .into_iter()
            .filter(|family| family.name() == "bgp_outbound_commit_refusals_total")
            .flat_map(|family| family.get_metric().to_vec())
            .filter(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|l| l.name() == "reason" && l.value() == "outbound_credit")
            })
            .map(|metric| metric.get_counter().get_value())
            .sum()
    }

    /// End the run. A panic inside the actor surfaces here.
    async fn finish(self, wrong: &[String]) {
        drop(self.tx);
        self.actor
            .await
            .unwrap_or_else(|error| panic!("FIXTURE [{}]: RIB actor: {error}", self.name));
        assert!(wrong.is_empty(), "RESULT [{}]: {wrong:?}", self.name);
    }
}

/// The query queued behind `PeerUp`: how many routes the first table had
/// sent by then. Zero means registration was deferred.
fn between() -> (RibUpdate, oneshot::Receiver<usize>) {
    let (reply, count) = oneshot::channel();
    (
        RibUpdate::QueryAdvertisedCount {
            peer: TARGET,
            reply,
        },
        count,
    )
}

/// Receive and drop messages, as a session that wrote them would, until the
/// whole runtime stays idle for `quiet`.
async fn drain(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, stream: &mut Stream, quiet: Duration) {
    while let Ok(update) = tokio::time::timeout(quiet, rx.recv()).await {
        let Some(update) = update else {
            panic!("FIXTURE [{}]: the outbound channel closed", stream.name);
        };
        stream.record(&update);
    }
}

/// Drain one complete first table through the resync ticks without a credit refusal.
async fn run_drained(rib: &Rib, case: &Case, setup: Vec<RibUpdate>) -> Stream {
    let (out_tx, mut out_rx) = mpsc::channel(32);
    let mut stream = Stream::new(case);
    for update in setup {
        rib.send(update).await;
    }
    let turns = table_turns();
    let (query, sent) = between();
    rib.send(case.peer_up(out_tx)).await;
    rib.send(query).await;
    let sent = sent.await.expect("FIXTURE: the RIB actor stopped");
    println!("RESULT: [{}] routes sent by PeerUp: {sent}", case.name);
    assert!(
        sent > 0,
        "FIXTURE [{}]: registration was deferred",
        case.name
    );
    drain(&mut out_rx, &mut stream, QUIET).await;
    println!("RESULT: [{}] refusals: {}", case.name, rib.refusals());
    assert!(
        rib.refusals() == 0.0,
        "RESULT [{}]: outbound credit refusal during the initial table",
        case.name
    );
    assert_eq!(
        table_turns() - turns,
        1,
        "RESULT [{}]: one table turn per registration",
        case.name
    );
    stream
}

/// `PeerUp`, a query, then `behind`, all queued before the actor runs, with
/// registration deferred by the existing threshold hook.
async fn run_deferred(
    rib: &Rib,
    case: &Case,
    behind: Vec<RibUpdate>,
) -> (Stream, mpsc::Receiver<OutboundRouteUpdate>) {
    let (out_tx, mut out_rx) = mpsc::channel(32);
    let mut stream = Stream::new(case);
    let turns = table_turns();
    let (query, sent) = between();
    rib.queue(case.peer_up(out_tx));
    rib.queue(query);
    for update in behind {
        rib.queue(update);
    }
    let sent = sent.await.expect("FIXTURE: the RIB actor stopped");
    println!("RESULT: [{}] routes sent by PeerUp: {sent}", case.name);
    assert_eq!(sent, 0, "FIXTURE [{}]: registration was inline", case.name);
    drain(&mut out_rx, &mut stream, QUIET).await;
    assert_eq!(
        table_turns() - turns,
        1,
        "RESULT [{}]: one table turn per registration",
        case.name
    );
    (stream, out_rx)
}

fn inline(manager: RibManager) -> RibManager {
    manager
}

fn deferring(mut manager: RibManager) -> RibManager {
    manager.initial_dump_defer_min_routes = 0;
    manager
}

#[tokio::test(start_paused = true)]
async fn main_unequal_limits_after_the_first_table_drains() {
    let case = Case::dual("MAIN", 1, 3);
    let rib = Rib::start(&case, |manager| manager).await;
    let stream = run_drained(&rib, &case, vec![]).await;
    let wrong = stream.judge(&case);
    rib.finish(&wrong).await;
}

#[tokio::test(start_paused = true)]
async fn held_unequal_limits_while_the_first_operation_is_live() {
    let case = Case::dual("HELD", 1, 3);
    let rib = Rib::start(&case, |manager| manager).await;
    let (out_tx, mut out_rx) = mpsc::channel(32);
    let mut stream = Stream::new(&case);
    let (query, sent) = between();
    rib.queue(case.peer_up(out_tx));
    rib.queue(query);
    rib.barrier().await;
    let sent = sent.await.expect("FIXTURE: the RIB actor stopped");
    println!("RESULT: [{}] routes sent by PeerUp: {sent}", case.name);
    assert!(
        sent > 0,
        "FIXTURE [{}]: registration was deferred",
        case.name
    );
    let mut held = Vec::new();
    while let Ok(update) = out_rx.try_recv() {
        stream.record(&update);
        held.push(update);
    }
    println!("RESULT: [{}] refusals: {}", case.name, rib.refusals());
    assert!(
        held.iter().any(|update| update.latch.is_some()),
        "FIXTURE [{}]: the first operation is not live",
        case.name
    );
    assert!(
        rib.refusals() == 0.0,
        "RESULT [{}]: a second table was refused",
        case.name
    );
    println!("RESULT: [{}] -- first operation released --", case.name);
    drop(held);
    drain(&mut out_rx, &mut stream, QUIET).await;
    let wrong = stream.judge(&case);
    rib.finish(&wrong).await;
}

#[tokio::test(start_paused = true)]
async fn control_equal_limits() {
    let case = Case::dual("EQUAL", 3, 3);
    let rib = Rib::start(&case, |manager| manager).await;
    let stream = run_drained(&rib, &case, vec![]).await;
    let wrong = stream.judge(&case);
    rib.finish(&wrong).await;
}

#[tokio::test(start_paused = true)]
async fn control_deferred_registration() {
    let case = Case::dual("DEFERRED", 1, 3);
    let rib = Rib::start(&case, deferring).await;
    let (reply, count) = oneshot::channel();
    let (stream, _out_rx) =
        run_deferred(&rib, &case, vec![RibUpdate::QueryLocRibCount { reply }]).await;
    assert_eq!(
        count.await.expect("FIXTURE: queued read was dropped"),
        2 * usize::from(PREFIXES)
    );
    let wrong = stream.judge(&case);
    rib.finish(&wrong).await;
}

#[tokio::test(start_paused = true)]
async fn control_withheld_v6_keeps_only_a_marker_and_v4_its_limit() {
    let case = Case::v6_withheld("NONSEND", 3);
    let rib = Rib::start(&case, |manager| manager).await;
    let stream = run_drained(&rib, &case, vec![withheld_v6(SESSION)]).await;
    let wrong = stream.judge(&case);
    rib.finish(&wrong).await;
}

#[tokio::test(start_paused = true)]
async fn control_no_add_path() {
    let case = Case {
        name: "NOADDPATH",
        sendable: dual_stack_sendable(),
        limits: vec![],
        expect: vec![(V4, 1), (V6, 1)],
    };
    let rib = Rib::start(&case, |manager| manager).await;
    let stream = run_drained(&rib, &case, vec![]).await;
    let wrong = stream.judge(&case);
    rib.finish(&wrong).await;
}

/// Equal limits: IPv6 is unlocked after registration, and its table and
/// marker follow. Uneven ones: it is unlocked before the deferred
/// registration, whose one table and marker cover it. Sending the same
/// unlock again sends nothing.
#[tokio::test(start_paused = true)]
async fn control_identical_live_update_sends_nothing() {
    let equal = Case::v6_withheld("IDENTICAL-EQUAL", 3);
    let rib = Rib::start(&equal, |manager| manager).await;
    let (out_tx, mut out_rx) = mpsc::channel(32);
    let mut stream = Stream::new(&equal);
    rib.send(withheld_v6(SESSION)).await;
    rib.send(equal.peer_up(out_tx)).await;
    drain(&mut out_rx, &mut stream, QUIET).await;
    let mut wrong = stream.judge(&equal);
    stream.begin_phase();
    rib.send(unlock_v6(SESSION, 3)).await;
    drain(&mut out_rx, &mut stream, QUIET).await;
    let before = stream.messages;
    rib.send(unlock_v6(SESSION, 3)).await;
    drain(&mut out_rx, &mut stream, QUIET).await;
    let equal_extra = stream.messages - before;
    stream.assert_retained_ipv4(3);
    wrong.extend(stream.judge(&Case {
        expect: vec![(V6, 3)],
        ..equal.clone()
    }));
    println!(
        "RESULT: [{}] messages after the resend: {equal_extra}",
        equal.name
    );
    if equal_extra != 0 {
        wrong.push("RESENT-TABLE equal".into());
    }
    rib.finish(&wrong).await;

    let uneven = Case {
        expect: vec![(V4, 1), (V6, 3)],
        ..Case::v6_withheld("IDENTICAL-UNEVEN", 1)
    };
    let rib = Rib::start(&uneven, deferring).await;
    rib.send(withheld_v6(SESSION)).await;
    rib.barrier().await;
    let (mut stream, mut out_rx) = run_deferred(&rib, &uneven, vec![unlock_v6(SESSION, 3)]).await;
    let before = stream.messages;
    rib.send(unlock_v6(SESSION, 3)).await;
    drain(&mut out_rx, &mut stream, QUIET).await;
    let uneven_extra = stream.messages - before;
    let mut wrong = stream.judge(&uneven);
    println!(
        "RESULT: [{}] messages after the resend: {uneven_extra}",
        uneven.name
    );
    if uneven_extra != 0 {
        wrong.push("RESENT-TABLE uneven".into());
    }
    rib.finish(&wrong).await;
}

/// A planned-restart grace hold covers both families toward a Graceful
/// Restart helper: both markers wait for it to end, in either order.
#[tokio::test(start_paused = true)]
async fn grace_hold_covers_the_first_table() {
    let case = Case::dual("GRACE", 1, 3);
    let rib = Rib::start(&case, |manager| {
        manager.with_eor_grace(EorGraceConfig {
            peers: vec![EorGracePeerConfig {
                peer: TARGET.into(),
                deadline: tokio::time::Instant::now() + GRACE,
                families: vec![V4, V6],
            }],
            replay_owners: vec![],
        })
    })
    .await;
    let start = tokio::time::Instant::now();
    let (out_tx, mut out_rx) = mpsc::channel(32);
    let mut stream = Stream::new(&case);
    let turns = table_turns();
    rib.send(gr_helper(TARGET, SESSION, vec![])).await;
    let (query, sent) = between();
    rib.send(case.peer_up(out_tx)).await;
    rib.send(query).await;
    assert!(
        sent.await.expect("FIXTURE: the RIB actor stopped") > 0,
        "RESULT [GRACE]: no rows sent while the marker was held"
    );
    drain(&mut out_rx, &mut stream, QUIET).await;
    assert!(
        stream.markers.is_empty() && start.elapsed() < GRACE,
        "RESULT [GRACE]: a marker left during the hold"
    );
    drain(&mut out_rx, &mut stream, 2 * GRACE).await;
    assert_eq!(
        rib.refusals(),
        0.0,
        "RESULT [GRACE]: outbound credit refused"
    );
    assert_eq!(table_turns() - turns, 1);
    let wrong = stream.judge(&case);
    rib.finish(&wrong).await;
}

/// Registration completes after the deferral witness with no further queued work.
#[tokio::test(start_paused = true)]
async fn late_deferred_registration_completes_on_a_quiet_actor() {
    let case = Case::dual("LATE", 1, 3);
    let rib = Rib::start(&case, deferring).await;
    let (stream, _out_rx) = run_deferred(&rib, &case, vec![]).await;
    let wrong = stream.judge(&case);
    rib.finish(&wrong).await;
}

/// Bring `case` up as a new connection and judge its first table, then its
/// quiet resync ticks. One table turn.
async fn connect(
    rib: &Rib,
    case: &Case,
    session_id: u64,
    supersedes: Option<u64>,
) -> (Stream, mpsc::Receiver<OutboundRouteUpdate>, Vec<String>) {
    let (out_tx, mut out_rx) = mpsc::channel(32);
    let mut stream = Stream::new(case);
    let turns = table_turns();
    rib.send(case.session_up(session_id, supersedes, out_tx))
        .await;
    drain(&mut out_rx, &mut stream, QUIET).await;
    let mut wrong = stream.judge(case);
    let messages = stream.messages;
    drain(&mut out_rx, &mut stream, QUIET).await;
    if stream.messages != messages {
        wrong.push(format!("IDLE-SEND session {session_id}"));
    }
    if table_turns() - turns != 1 {
        wrong.push(format!(
            "TABLE-TURNS {} session {session_id}",
            table_turns() - turns
        ));
    }
    (stream, out_rx, wrong)
}

fn assert_closed(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, name: &str) {
    assert!(
        matches!(rx.try_recv(), Err(mpsc::error::TryRecvError::Disconnected)),
        "RESULT [{name}]: the ended connection was sent something"
    );
}

/// Limits apply from a session's first table. They change only with a new
/// session, up or down, or with the unlock of a withheld family. Nine paths
/// exist for every prefix, and `PeerUp` carries each family's own limit; the
/// lowest is deliberately 1.
#[tokio::test(start_paused = true)]
async fn exact_limits_change_only_with_a_new_session_or_an_unlock() {
    let shape = |v4, v6| Case::dual("LIMITS", v4, v6);
    let rib = Rib::start_with("LIMITS", 9, deferring).await;
    let mut wrong = Vec::new();
    let mut previous: Option<(u64, mpsc::Receiver<OutboundRouteUpdate>)> = None;
    // Up for one family and down for the other, then the same limits again.
    for (session, case) in [(7, shape(2, 5)), (8, shape(5, 2)), (9, shape(5, 2))] {
        if let Some((ended, mut old_rx)) = previous.take() {
            rib.send(down(TARGET, ended)).await;
            rib.barrier().await;
            assert_closed(&mut old_rx, case.name);
        }
        let (_, out_rx, found) = connect(&rib, &case, session, None).await;
        wrong.extend(found);
        previous = Some((session, out_rx));
    }

    // Both queued before either registers: the superseded session's wider
    // limits never reach the winner.
    let (loser, winner) = (shape(8, 8), shape(1, 4));
    let (lost_tx, mut lost_rx) = mpsc::channel(32);
    let (won_tx, mut won_rx) = mpsc::channel(32);
    let mut stream = Stream::new(&winner);
    let turns = table_turns();
    rib.queue(loser.session_up(10, Some(9), lost_tx));
    rib.queue(winner.session_up(11, Some(10), won_tx));
    drain(&mut won_rx, &mut stream, QUIET).await;
    wrong.extend(stream.judge(&winner));
    assert_closed(&mut lost_rx, "LIMITS");
    assert_eq!(table_turns() - turns, 1, "RESULT [LIMITS]: superseded join");

    // The one real change on a live session: an unlock with its own limit.
    let case = Case::v6_withheld("LIMITS", 2);
    rib.send(withheld_v6(12)).await;
    let (mut stream, mut out_rx, found) = connect(&rib, &case, 12, Some(11)).await;
    wrong.extend(found);
    stream.begin_phase();
    let turns = table_turns();
    rib.send(unlock_v6(12, 3)).await;
    drain(&mut out_rx, &mut stream, QUIET).await;
    stream.assert_retained_ipv4(2);
    wrong.extend(stream.judge(&Case {
        expect: vec![(V6, 3)],
        ..case
    }));
    let messages = stream.messages;
    rib.send(unlock_v6(12, 3)).await;
    drain(&mut out_rx, &mut stream, QUIET).await;
    assert_eq!(
        (stream.messages - messages, table_turns() - turns),
        (0, 0),
        "RESULT [LIMITS]: a repeated unlock sent something, or an unlock took a table turn"
    );
    rib.finish(&wrong).await;
}

/// RFC 4271 section 6.8: session A (2/5) and session B (1/1) are both live,
/// then B ends and A takes over again with its own limits. A table and one
/// marker per family go to each session when it registers, and to A again
/// when it takes over after having registered before.
#[tokio::test(start_paused = true)]
async fn the_older_session_takes_over_with_its_own_limits() {
    #[derive(Clone, Copy, PartialEq)]
    enum Order {
        BothRegister,
        OnlyTheNewerRegisters,
        TheNewerNeverRegisters,
        NeitherRegistersBeforeTheEnd,
    }
    for (order, turns) in [
        (Order::BothRegister, 3),
        (Order::OnlyTheNewerRegisters, 2),
        (Order::TheNewerNeverRegisters, 2),
        (Order::NeitherRegistersBeforeTheEnd, 1),
    ] {
        let older = Case::dual("COLLISION-OLDER", 2, 5);
        let newer = Case::dual("COLLISION-NEWER", 1, 1);
        let rib = Rib::start_with("COLLISION", 9, deferring).await;
        let before = table_turns();
        let (a_tx, mut a_rx) = mpsc::channel(32);
        let (b_tx, mut b_rx) = mpsc::channel(32);
        let (mut a, mut b) = (Stream::new(&older), Stream::new(&newer));
        let mut wrong = Vec::new();
        if matches!(order, Order::BothRegister | Order::TheNewerNeverRegisters) {
            rib.send(older.session_up(7, None, a_tx)).await;
            drain(&mut a_rx, &mut a, QUIET).await;
            wrong.extend(a.judge(&older));
        } else {
            rib.queue(older.session_up(7, None, a_tx));
        }
        rib.queue(newer.session_up(8, None, b_tx));
        if matches!(order, Order::BothRegister | Order::OnlyTheNewerRegisters) {
            drain(&mut b_rx, &mut b, QUIET).await;
            wrong.extend(b.judge(&newer));
            assert!(
                a_rx.try_recv().is_err(),
                "RESULT [COLLISION]: the displaced session was sent something"
            );
        }
        rib.queue(down(TARGET, 8));
        a.begin_phase();
        drain(&mut a_rx, &mut a, QUIET).await;
        wrong.extend(a.judge(&older));
        assert_closed(&mut b_rx, "COLLISION");
        assert_eq!(table_turns() - before, turns, "RESULT [COLLISION]");
        rib.finish(&wrong).await;
    }
}

/// A replacement connection starts from its own limits, whether they are
/// higher or lower, and whether it reuses the ended session's ID, has a new
/// one, or names the session it supersedes.
#[tokio::test(start_paused = true)]
async fn a_replacement_connection_starts_from_its_own_limits() {
    for (next, supersedes) in [(SESSION, None), (8, None), (8, Some(SESSION))] {
        for (old, new) in [((1, 3), (3, 1)), ((3, 3), (1, 2)), ((1, 1), (2, 3))] {
            let rib = Rib::start_with("REPLACE", SOURCES, |manager| manager).await;
            let old = Case::dual("REPLACE-OLD", old.0, old.1);
            let new = Case::dual("REPLACE-NEW", new.0, new.1);
            let (_, mut old_rx, mut wrong) = connect(&rib, &old, SESSION, None).await;
            if supersedes.is_none() {
                rib.send(down(TARGET, SESSION)).await;
            }
            let (_, _new_rx, found) = connect(&rib, &new, next, supersedes).await;
            wrong.extend(found);
            assert_closed(&mut old_rx, "REPLACE");
            rib.finish(&wrong).await;
        }
    }
}

/// `PeerDown` right behind `PeerUp`: a session that registered was sent its
/// table and markers, and one that did not was sent nothing.
#[tokio::test(start_paused = true)]
async fn a_session_that_ends_at_once_gets_its_exact_table_or_nothing() {
    for (configure, turns) in [(inline as fn(RibManager) -> RibManager, 1), (deferring, 0)] {
        let case = Case::dual("DOWN", 1, 3);
        let rib = Rib::start(&case, configure).await;
        let (out_tx, mut out_rx) = mpsc::channel(32);
        let mut stream = Stream::new(&case);
        let before = table_turns();
        rib.queue(case.peer_up(out_tx));
        rib.queue(down(TARGET, SESSION));
        rib.barrier().await;
        while let Ok(update) = out_rx.try_recv() {
            stream.record(&update);
        }
        assert_eq!(table_turns() - before, turns, "RESULT [DOWN]");
        let wrong = if turns == 0 {
            assert_eq!(stream.messages, 0, "RESULT [DOWN]: never registered");
            vec![]
        } else {
            stream.judge(&case)
        };
        assert_closed(&mut out_rx, "DOWN");
        rib.finish(&wrong).await;
    }
}

/// IPv6 is unlocked on a registered session: its honest-empty marker went
/// out at registration, then its table at its own limit and one more marker.
#[tokio::test(start_paused = true)]
async fn a_live_unlock_uses_its_own_limit() {
    for (v4, v6) in [(3u8, 1), (1, 3)] {
        let case = Case::v6_withheld("UNLOCK", v4.into());
        let rib = Rib::start(&case, |manager| manager).await;
        rib.send(withheld_v6(SESSION)).await;
        let (mut stream, mut out_rx, mut wrong) = connect(&rib, &case, SESSION, None).await;
        stream.begin_phase();
        rib.send(unlock_v6(SESSION, v6)).await;
        drain(&mut out_rx, &mut stream, QUIET).await;
        stream.assert_retained_ipv4(v4);
        wrong.extend(stream.judge(&Case {
            expect: vec![(V6, v6 as usize)],
            ..case
        }));
        rib.finish(&wrong).await;
    }
}

/// IPv6 is unlocked on a session another one has displaced. When that
/// session takes over, its table already covers IPv6 at its limit, and no
/// empty IPv6 marker goes out.
#[tokio::test(start_paused = true)]
async fn an_unlock_on_a_displaced_session_reaches_its_next_registration() {
    let older = Case::v6_withheld("DISPLACED", 3);
    let rib = Rib::start(&older, |manager| manager).await;
    rib.send(withheld_v6(SESSION)).await;
    let (mut stream, mut out_rx, mut wrong) = connect(&rib, &older, SESSION, None).await;
    let newer = Case::dual("DISPLACER", 1, 1);
    let (_, _newer_rx, found) = connect(&rib, &newer, 8, None).await;
    wrong.extend(found);
    stream.begin_phase();
    rib.send(unlock_v6(SESSION, 2)).await;
    drain(&mut out_rx, &mut stream, QUIET).await;
    assert!(
        stream.markers.is_empty() && stream.sent.is_empty(),
        "RESULT [DISPLACED]: an unlock on a displaced session sent something"
    );
    let turns = table_turns();
    rib.send(down(TARGET, 8)).await;
    drain(&mut out_rx, &mut stream, QUIET).await;
    wrong.extend(stream.judge(&Case {
        expect: vec![(V4, 3), (V6, 2)],
        ..older
    }));
    assert_eq!(table_turns() - turns, 1, "RESULT [DISPLACED]");
    rib.finish(&wrong).await;
}

/// A startup selection gate holds both families' markers. Each family is
/// released by its own End-of-RIB, and gets its exact table and one marker
/// without waiting for the other family.
#[tokio::test(start_paused = true)]
async fn a_selection_hold_releases_each_family_at_its_own_limit() {
    let waiter = peer_v4(Ipv4Addr::new(198, 51, 100, 9));
    let case = Case::dual("SELECTION", 1, 3);
    let rib = Rib::spawn(case.name, |manager| {
        manager.with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_mins(10),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: waiter.into(),
                families: vec![V4, V6],
            }],
        })
    });
    let (waiter_tx, _waiter_rx) = mpsc::channel(64);
    let mut up = registration_with_sender(waiter, 1, waiter_tx);
    let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    else {
        unreachable!()
    };
    *sendable_families = dual_stack_sendable();
    rib.send(gr_helper(waiter, 1, vec![V4, V6])).await;
    rib.send(up).await;
    rib.seed(SOURCES).await;
    assert_eq!(
        rib.barrier().await,
        0,
        "FIXTURE [SELECTION]: the gate is open"
    );
    let (out_tx, mut out_rx) = mpsc::channel(64);
    let mut stream = Stream::new(&case);
    let turns = table_turns();
    rib.send(case.peer_up(out_tx)).await;
    drain(&mut out_rx, &mut stream, QUIET).await;
    assert!(
        stream.markers.is_empty(),
        "RESULT [SELECTION]: early marker"
    );
    let mut wrong = Vec::new();
    for family in [V6, V4] {
        rib.send(RibUpdate::EndOfRib {
            peer: waiter,
            session_id: 1,
            afi: family.0,
            safi: family.1,
        })
        .await;
        drain(&mut out_rx, &mut stream, QUIET).await;
        wrong.extend(
            stream.judge(&Case {
                expect: case
                    .expect
                    .iter()
                    .copied()
                    .filter(|(of, _)| *of == family)
                    .collect(),
                ..case.clone()
            }),
        );
        stream.begin_phase();
    }
    assert_eq!(table_turns() - turns, 1, "RESULT [SELECTION]");
    rib.finish(&wrong).await;
}

/// A source with one path for each of 250 prefixes ends while a grace window
/// holds the receiver's marker, so its paced departure takes the marker over
/// from the window. The marker follows every withdrawal once, and no prefix
/// goes over the limit on the way.
#[tokio::test(start_paused = true)]
async fn a_departure_hold_keeps_the_marker_behind_its_withdrawals() {
    use crate::manager::eor_hold::EorHold;
    let deadline = tokio::time::Instant::now() + GRACE;
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_eor_grace(EorGraceConfig {
            peers: vec![EorGracePeerConfig {
                peer: TARGET.into(),
                deadline,
                families: vec![V4, V6],
            }],
            replay_owners: vec![],
        });
    super::distribution_window::untimed_window(&mut manager);
    for host in 1..=SOURCES {
        let source = Ipv4Addr::new(10, 0, 0, host);
        register_test_peer(&mut manager, peer_v4(source), 0);
        let routes = (0..250)
            .map(|n| make_route(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 114, n), 32), source))
            .collect();
        manager.handle_update(unicast_routes(peer_v4(source), routes));
        drain_route_chunks(&mut manager);
    }
    let case = Case::dual("DEPARTURE", 3, 2);
    let (out_tx, mut out_rx) = mpsc::channel(256);
    let mut stream = Stream::new(&case);
    manager.handle_update(gr_helper(TARGET, SESSION, vec![]));
    manager.handle_update(case.peer_up(out_tx));
    while let Ok(update) = out_rx.try_recv() {
        stream.record(&update);
    }
    assert_eq!(stream.paths(V4), vec![3; 250]);
    manager.handle_update(down(peer_v4(Ipv4Addr::new(10, 0, 0, 1)), 0));
    assert!(
        manager.source_departure.is_some(),
        "FIXTURE [DEPARTURE]: the departure is not paced"
    );
    manager.expire_eor_grace(deadline);
    assert!(
        manager
            .eor_holds(TARGET, V4)
            .contains(EorHold::SourceDeparture),
        "FIXTURE [DEPARTURE]: no departure hold"
    );
    manager.settle_eor_now(TARGET);
    while manager.source_departure.is_some() {
        assert_eq!(
            (stream.markers_of(V4), manager.eor.owes(TARGET, V4)),
            (0, true),
            "RESULT [DEPARTURE]: a marker left during the departure"
        );
        manager.advance_source_departure();
        while let Ok(update) = out_rx.try_recv() {
            stream.record(&update);
        }
    }
    manager.retry_eor_markers_bounded();
    while manager.marker_release_pending() {
        manager.service_marker_release_backlog(crate::manager::RESYNC_PEERS_PER_TICK);
    }
    while let Ok(update) = out_rx.try_recv() {
        stream.record(&update);
    }
    let hosts: Vec<u8> = vec![2, 3];
    assert_eq!(stream.paths(V4), vec![2; 250]);
    assert!(stream.sent.values().all(|ids| {
        let mut left: Vec<_> = ids.values().copied().collect();
        left.sort_unstable();
        left == hosts
    }));
    assert_eq!(stream.most_paths[&V4], 3);
    assert_eq!((stream.markers_of(V4), stream.markers_of(V6)), (1, 1));
    let &(_, at, fewest) = stream.markers.iter().find(|m| m.0 == V4).unwrap();
    assert_eq!(
        (at, fewest),
        (stream.messages, 2),
        "RESULT [DEPARTURE]: the IPv4 marker is not last"
    );
}

/// RFC 4684 section 6: VPN waits for the receiver's RT-Constrain End-of-RIB,
/// or the cap, with uneven limits. Unicast and RT-Constrain do not wait.
#[tokio::test(start_paused = true)]
async fn an_rt_membership_hold_keeps_the_vpn_limit() {
    for capped in [false, true] {
        let case = Case {
            name: "RTC",
            sendable: vec![V4, VPN, RTC],
            limits: vec![(V4, 1), (VPN, 2)],
            expect: vec![(V4, 1), (RTC, 0)],
        };
        let rib = Rib::start(&case, |manager| manager).await;
        rib.seed_other_families().await;
        let (mut stream, mut out_rx, mut wrong) = connect(&rib, &case, SESSION, None).await;
        stream.begin_phase();
        if capped {
            drain(&mut out_rx, &mut stream, 2 * GRACE).await;
            wrong.extend(stream.judge(&Case {
                expect: vec![(VPN, 0)],
                ..case.clone()
            }));
            stream.begin_phase();
        }
        rib.send(RibUpdate::RtcRoutesReceived {
            session_id: SESSION,
            peer: TARGET,
            announced: vec![super::update_groups_oracle::rtc_default(Ipv4Addr::new(
                192, 0, 2, 70,
            ))],
            withdrawn: vec![],
        })
        .await;
        rib.send(RibUpdate::EndOfRib {
            peer: TARGET,
            session_id: SESSION,
            afi: RTC.0,
            safi: RTC.1,
        })
        .await;
        drain(&mut out_rx, &mut stream, QUIET).await;
        if capped {
            assert_eq!(stream.paths(VPN), vec![2; usize::from(PREFIXES)]);
            assert_eq!(stream.markers_of(VPN), 0, "RESULT [RTC]: second marker");
        } else {
            wrong.extend(stream.judge(&Case {
                expect: vec![(VPN, 2)],
                ..case
            }));
        }
        rib.finish(&wrong).await;
    }
}

/// RFC 5291 section 6: an ORF-gated IPv4 table waits for the receiver's
/// refresh, at its own limit. With nothing stale to protect, an empty marker
/// goes out at registration, and the refresh sends its own. A receiver that
/// may hold our routes stale gets one marker, behind that table, unless the
/// cap passes first. IPv6 waits for none of it.
#[tokio::test(start_paused = true)]
async fn an_orf_gated_family_gets_its_exact_table_on_refresh() {
    for (stale_helper, capped) in [(false, false), (true, false), (true, true)] {
        let case = Case::dual("ORF", 3, 2);
        let rib = Rib::start(&case, |manager| manager).await;
        if stale_helper {
            rib.send(gr_helper(TARGET, 6, vec![])).await;
            let (_, _old_rx, found) = connect(&rib, &case, 6, None).await;
            assert_eq!(found, Vec::<String>::new());
            rib.send(down(TARGET, 6)).await;
            rib.send(gr_helper(TARGET, SESSION, vec![])).await;
        }
        let (out_tx, mut out_rx) = mpsc::channel(32);
        let mut up = case.peer_up(out_tx);
        let RibUpdate::PeerUp {
            negotiated_orf_recv,
            ..
        } = &mut up
        else {
            unreachable!()
        };
        *negotiated_orf_recv = vec![V4];
        let mut stream = Stream::new(&case);
        rib.send(up).await;
        drain(&mut out_rx, &mut stream, QUIET).await;
        let mut expect = vec![(V6, 2)];
        if !stale_helper {
            expect.push((V4, 0));
        }
        let mut wrong = stream.judge(&Case {
            expect,
            ..case.clone()
        });
        stream.begin_phase();
        if capped {
            drain(&mut out_rx, &mut stream, 2 * GRACE).await;
            wrong.extend(stream.judge(&Case {
                expect: vec![(V4, 0)],
                ..case.clone()
            }));
            stream.begin_phase();
        }
        rib.send(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer: TARGET,
            session_id: SESSION,
            afi: V4.0,
            safi: V4.1,
        })
        .await;
        drain(&mut out_rx, &mut stream, QUIET).await;
        wrong.extend(stream.judge(&Case {
            expect: vec![(V4, 3)],
            ..case
        }));
        rib.finish(&wrong).await;
    }
}

/// A refresh after the initial markers sends each family again at its own
/// limit, with the refresh's own marker.
#[tokio::test(start_paused = true)]
async fn a_refresh_after_the_markers_keeps_each_limit() {
    let case = Case::dual("REFRESH", 1, 3);
    let rib = Rib::start(&case, |manager| manager).await;
    let (mut stream, mut out_rx, mut wrong) = connect(&rib, &case, SESSION, None).await;
    stream.begin_phase();
    for (afi, safi) in [V4, V6] {
        rib.send(RibUpdate::RouteRefreshRequest {
            queued: Arc::default(),
            peer: TARGET,
            session_id: SESSION,
            afi,
            safi,
        })
        .await;
    }
    drain(&mut out_rx, &mut stream, QUIET).await;
    wrong.extend(stream.judge(&case));
    rib.finish(&wrong).await;
}

/// The first table is refused twice over: by a full writer, and by the
/// ended connection's table still being written. The markers stay owed, and
/// the dirty resync sends the exact table, then one marker per family.
#[tokio::test(start_paused = true)]
async fn a_refused_first_table_recovers_at_the_exact_limits() {
    for live_operation in [false, true] {
        let mut case = Case::dual("REFUSED", 1, 3);
        case.sendable.push(EVPN);
        case.expect.push((EVPN, 1));
        let rib = Rib::start(&case, inline).await;
        rib.seed_other_families().await;
        let mut unwritten = Vec::new();
        if live_operation {
            let (old_tx, mut old_rx) = mpsc::channel(32);
            rib.send(case.session_up(6, None, old_tx)).await;
            rib.barrier().await;
            while let Ok(update) = old_rx.try_recv() {
                unwritten.push(update);
            }
            assert!(unwritten.iter().any(|update| update.latch.is_some()));
            rib.send(down(TARGET, 6)).await;
        }
        let (out_tx, mut out_rx) = mpsc::channel(4);
        let full: Vec<_> = if live_operation {
            vec![]
        } else {
            std::iter::from_fn(|| out_tx.clone().try_reserve_owned().ok()).collect()
        };
        let mut stream = Stream::new(&case);
        let turns = table_turns();
        rib.send(case.peer_up(out_tx)).await;
        rib.barrier().await;
        assert_eq!(out_rx.len(), 0, "FIXTURE [REFUSED]: the table was sent");
        assert_eq!(table_turns() - turns, 1);
        assert!(
            (rib.refusals() > 0.0) == live_operation,
            "FIXTURE [REFUSED]: {} credit refusals",
            rib.refusals()
        );
        drop((unwritten, full));
        drain(&mut out_rx, &mut stream, QUIET).await;
        let wrong = stream.judge(&case);
        assert_eq!(table_turns() - turns, 1, "RESULT [REFUSED]: a second table");
        rib.finish(&wrong).await;
    }
}

/// Unicast, VPN, labeled unicast and EVPN on one session. Every Add-Path
/// family uses its own limit, one of them unlimited, and EVPN, which never
/// negotiates Add-Path, gets one path per route key.
#[tokio::test(start_paused = true)]
async fn every_family_on_a_mixed_session_uses_its_own_limit() {
    for (v4, v6, vpn, labeled) in [(1, u32::MAX, 2, 3), (u32::MAX, 1, 3, 2), (2, 2, 2, 2)] {
        let paths = |limit: u32| limit.min(u32::from(SOURCES)) as usize;
        let case = Case {
            name: "MIXED",
            sendable: FAMILIES.to_vec(),
            limits: vec![(V4, v4), (V6, v6), (VPN, vpn), (LABELED, labeled)],
            expect: vec![
                (V4, paths(v4)),
                (V6, paths(v6)),
                (VPN, paths(vpn)),
                (LABELED, paths(labeled)),
                (EVPN, 1),
            ],
        };
        let rib = Rib::start(&case, |manager| manager).await;
        rib.seed_other_families().await;
        let (_, _out_rx, wrong) = connect(&rib, &case, SESSION, None).await;
        rib.finish(&wrong).await;
    }
}

/// One family of a pair negotiated Add-Path. The other family's received
/// paths must not enter the Add-Path inventory; both families still keep
/// their best-route baseline and receive their own path IDs.
#[test]
fn one_family_add_path_inventory_skips_the_other_afis_rows() {
    let (_tx, rx) = mpsc::channel(8);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    manager.test_force_ungrouped = true;
    let source = Ipv4Addr::new(10, 0, 0, 1);
    let source_peer = peer_v4(source);
    manager.handle_update(registering_peer_up(source_peer, 0));

    let vpn_v4 = make_vpn_rib_route(source, 1, 100, 100);
    let mut vpn_v6 = make_vpn_rib_route(source, 2, 100, 100);
    vpn_v6.nlri.prefix = VpnPrefix::v6("2001:db8:2::".parse().unwrap(), 64).unwrap();
    vpn_v6.next_hop = IpAddr::V6("2001:db8::1".parse().unwrap());
    let vpn_v4_key = vpn_v4.nlri.key();
    let vpn_v6_key = vpn_v6.nlri.key();
    manager.handle_update(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source_peer,
        announced: vec![vpn_v4, vpn_v6],
        withdrawn: Vec::new(),
    });

    let labeled_v4 = make_labeled_rib_route(source, 1, 100, 100);
    let mut labeled_v6 = make_labeled_rib_route(source, 2, 100, 100);
    labeled_v6.nlri.prefix = Prefix::V6(Ipv6Prefix::new("2001:db8:4::".parse().unwrap(), 64));
    labeled_v6.next_hop = IpAddr::V6("2001:db8::2".parse().unwrap());
    let labeled_v4_key = labeled_v4.nlri.key();
    let labeled_v6_key = labeled_v6.nlri.key();
    manager.handle_update(RibUpdate::LabeledRoutesReceived {
        session_id: 0,
        peer: source_peer,
        announced: vec![labeled_v4, labeled_v6],
        withdrawn: Vec::new(),
    });
    assert_eq!(manager.loc_rib.vpn_len(), 2);
    assert_eq!(manager.loc_rib.labeled_len(), 2);

    let target = peer_v4(Ipv4Addr::new(10, 0, 0, 2));
    let (out_tx, mut out_rx) = mpsc::channel(64);
    let before = crate::manager::slice_timing::group_work();
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: target,
        session_id: 1,
        peer_asn: 65000,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: vec![
            (Afi::Ipv4, Safi::MplsVpn),
            (Afi::Ipv6, Safi::MplsVpn),
            (Afi::Ipv4, Safi::LabeledUnicast),
            (Afi::Ipv6, Safi::LabeledUnicast),
        ],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![
            ((Afi::Ipv4, Safi::MplsVpn), 2),
            ((Afi::Ipv4, Safi::LabeledUnicast), 2),
        ],
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    let after = crate::manager::slice_timing::group_work();
    let counted =
        |name| after.get(name).copied().unwrap_or(0) - before.get(name).copied().unwrap_or(0);
    assert_eq!(counted("initial_vpn_inventory_keys"), 1);
    assert_eq!(counted("initial_labeled_inventory_keys"), 1);

    let mut vpn = Vec::new();
    let mut labeled = Vec::new();
    while let Ok(update) = out_rx.try_recv() {
        let update = delivered(update);
        vpn.extend(update.vpn_announce.iter().cloned());
        labeled.extend(update.labeled_announce.iter().cloned());
    }
    let vpn_path = |key: rustbgpd_wire::VpnRouteKey| {
        vpn.iter()
            .find(|route| route.nlri.key() == key)
            .map(|route| route.path_id)
    };
    assert_eq!(vpn_path(vpn_v4_key), Some(1));
    assert_eq!(vpn_path(vpn_v6_key), Some(0));
    let labeled_path = |key: Prefix| {
        labeled
            .iter()
            .find(|route| route.nlri.key() == key)
            .map(|route| route.path_id)
    };
    assert_eq!(labeled_path(labeled_v4_key), Some(1));
    assert_eq!(labeled_path(labeled_v6_key), Some(0));
}

/// A page read between `PeerUp` and its deferred registration is empty. The
/// first table, at the exact limits, invalidates that walk.
#[tokio::test(start_paused = true)]
async fn a_deferred_first_table_invalidates_an_advertised_page_walk() {
    let case = Case::dual("PAGE", 1, 3);
    let rib = Rib::start(&case, deferring).await;
    let page = |expected_version| {
        let (reply, page) = oneshot::channel();
        let query = RibUpdate::QueryRoutesPage {
            accept_releasing: false,
            live: false,
            scope: RouteQueryScope::Advertised { peer: TARGET },
            filter: None,
            after: None,
            expected_version,
            page_size: 100,
            reply,
        };
        (query, page)
    };
    let (query, first) = page(None);
    let (out_tx, mut out_rx) = mpsc::channel(32);
    let mut stream = Stream::new(&case);
    rib.queue(case.peer_up(out_tx));
    rib.queue(query);
    drain(&mut out_rx, &mut stream, QUIET).await;
    let first = first.await.unwrap().unwrap();
    assert_eq!(first.total, 0, "FIXTURE [PAGE]: registration was inline");
    let (query, resumed) = page(Some(first.version));
    rib.send(query).await;
    assert!(
        matches!(resumed.await.unwrap(), Err(RoutePageError::Invalidated)),
        "RESULT [PAGE]: the walk continued across the first table"
    );
    let (query, fresh) = page(None);
    rib.send(query).await;
    assert_eq!(fresh.await.unwrap().unwrap().total, 4 + 12);
    let wrong = stream.judge(&case);
    rib.finish(&wrong).await;
}

/// The first table still applies the outbound prefix limit: two of the four
/// IPv4 prefixes go out, each at its own path limit.
#[tokio::test(start_paused = true)]
async fn an_outbound_prefix_limit_caps_an_uneven_first_table() {
    let mut case = Case::dual("PREFIX-LIMIT", 2, 3);
    case.sendable.push(EVPN);
    let rib = Rib::start(&case, inline).await;
    rib.seed_other_families().await;
    let (reply, prepared) = oneshot::channel();
    rib.send(RibUpdate::PrepareOutboundPrefixLimits {
        txn: 1,
        config: super::outbound_prefix_limits::limit_config(&[(TARGET, Some(2), None)], &[]),
        reply,
    })
    .await;
    prepared.await.unwrap().unwrap();
    let (reply, applied) = oneshot::channel();
    rib.send(RibUpdate::ApplyOutboundPrefixLimits {
        txn: 1,
        activate: true,
        reply,
    })
    .await;
    applied.await.unwrap().unwrap();
    let (out_tx, mut out_rx) = mpsc::channel(32);
    let mut stream = Stream::new(&case);
    rib.send(case.peer_up(out_tx)).await;
    drain(&mut out_rx, &mut stream, QUIET).await;
    let mut v4 = stream.paths(V4);
    v4.sort_unstable();
    assert_eq!(v4, [0, 0, 2, 2], "RESULT [PREFIX-LIMIT]");
    assert_eq!(stream.paths(V6), [3; 4], "RESULT [PREFIX-LIMIT]");
    assert_eq!(stream.paths(EVPN), [1; 4], "IPv4 cannot cap EVPN");
    assert_eq!(stream.markers_of(EVPN), 1);
    assert_eq!(
        (stream.markers_of(V4), stream.markers_of(V6)),
        (1, 1),
        "RESULT [PREFIX-LIMIT]"
    );
    rib.finish(&[]).await;
}

/// One table turn per registration, and no other, for K joining sessions:
/// with equal, unequal and empty tables.
#[tokio::test(start_paused = true)]
async fn each_join_takes_one_table_turn() {
    for (shape, v4, v6, sources) in [
        ("equal", 3, 3, SOURCES),
        ("unequal", 1, 3, SOURCES),
        ("empty", 1, 3, 0),
    ] {
        let mut counts = Vec::new();
        for members in [8_u8, 32] {
            let mut case = Case::dual("TURNS", v4, v6);
            if sources == 0 {
                case.expect = vec![(V4, 0), (V6, 0)];
            }
            let rib = Rib::spawn(case.name, |manager| manager);
            rib.seed(sources).await;
            rib.barrier().await;
            let before = table_turns();
            let mut wrong = Vec::new();
            for member in 0..members {
                let (out_tx, mut out_rx) = mpsc::channel(32);
                let mut up = case.peer_up(out_tx);
                let RibUpdate::PeerUp { peer, .. } = &mut up else {
                    unreachable!()
                };
                *peer = peer_v4(Ipv4Addr::new(192, 0, 2, 100 + member));
                let mut stream = Stream::new(&case);
                rib.send(up).await;
                drain(&mut out_rx, &mut stream, QUIET).await;
                wrong.extend(stream.judge(&case));
            }
            println!(
                "RESULT: [TURNS] {shape} K={members}: {} table turns",
                table_turns() - before
            );
            counts.push(table_turns() - before);
            rib.finish(&wrong).await;
        }
        assert_eq!(counts, [8, 32], "RESULT [TURNS]: {shape}");
    }
}
