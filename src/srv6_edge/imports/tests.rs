use super::super::{
    CancellationToken,
    live::{Active, with_owned_locators},
    receipt::Receipts,
    tests::{EDGE, Lab, NETNS_RED, directory, forwarding, in_netns, ip, plan, step},
};
use super::*;
use rustbgpd_rib::{AttrSet, PeerId, RibUpdate, RouteOrigin, VpnRibRoute};
use rustbgpd_wire::{PathAttribute, Srv6SidStructure, VpnNlri};
use std::sync::{Arc, Mutex};
use tokio::sync::{broadcast, mpsc};

fn prefix(n: u8) -> VpnPrefix {
    VpnPrefix::v4([10, 0, n, 0].into(), 24).unwrap()
}
fn service() -> Ipv6Addr {
    "fd00:2:2:1::".parse().unwrap()
}
fn fixture() -> ResolvedSrv6 {
    fixture_at(1)
}
fn fixture_at(site: u8) -> ResolvedSrv6 {
    let edge = EDGE.replace("fd00:1:1::", &format!("fd00:1:{site}::"));
    plan(&edge.replace(
        "export_route_targets = [\"65001:10\"]",
        "export_route_targets = [\"65001:10\"]\nimport_route_targets = [\"65001:11\"]",
    ))
}
fn row(n: u8) -> VpnRibRoute {
    let (attr, label) = PathAttribute::srv6_l3_service(
        service(),
        20,
        Srv6SidStructure::with_transposition(32, 16, 16, 0, 16, 48),
    )
    .unwrap();
    let peer = "fd00:222::2".parse().unwrap();
    VpnRibRoute {
        nlri: VpnNlri {
            labels: vec![label],
            route_distinguisher: "65001:100".parse().unwrap(),
            prefix: prefix(n),
        },
        peer: PeerId::from_addr(peer),
        next_hop: peer,
        peer_router_id: [192, 0, 2, 2].into(),
        link_local_next_hop: None,
        next_hop_scope: None,
        attributes: AttrSet::new(vec![
            PathAttribute::ExtendedCommunities(vec![
                "65001:11"
                    .parse::<rustbgpd_evpn::RouteTarget>()
                    .unwrap()
                    .to_extended_community(),
            ]),
            attr,
        ]),
        received_at: std::time::Instant::now(),
        origin_type: RouteOrigin::Ibgp,
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
    }
}

#[tokio::test]
async fn overrun_replays_pages_and_retires_old_keys_then_queries_only_one_change() {
    let (rib, mut requests) = mpsc::channel(4);
    let (events, rx) = broadcast::channel(2);
    let responder = tokio::spawn(async move {
        let Some(RibUpdate::SubscribeVpnChanges { reply }) = requests.recv().await else {
            panic!()
        };
        reply.send(rx).unwrap();
        for n in [1, 2] {
            let Some(RibUpdate::QueryVpnBestPage { after, reply }) = requests.recv().await else {
                panic!()
            };
            assert_eq!(after, None);
            reply.send((vec![row(n)], None)).unwrap();
            let Some(RibUpdate::QueryVpnBest { keys, reply }) = requests.recv().await else {
                panic!()
            };
            assert_eq!(keys.len(), usize::from(n));
            reply.send(vec![row(n)]).unwrap();
        }
        let Some(RibUpdate::QueryVpnBest { keys, reply }) = requests.recv().await else {
            panic!()
        };
        assert_eq!(keys, [row(3).nlri.key()]);
        reply.send(vec![row(3)]).unwrap();
    });
    let mut feed = feed::Feed::subscribe(&rib, ImportPolicy::new(fixture()))
        .await
        .unwrap();
    let mut tables = BTreeMap::from([(10, Table::new(0, 10, Mode::EncapRed))]);
    for phase in 1..=2 {
        if phase == 2 {
            for n in 2..=5 {
                events.send(row(n).nlri.key()).unwrap();
            }
        }
        for _ in 0..2 {
            let keys = feed.next().await.unwrap();
            feed.apply(&rib, keys, &mut tables).await.unwrap();
        }
        assert_eq!(tables[&10].counts.imported_routes, 1);
        assert_eq!(tables[&10].entries[&prefix(phase)].sid, Some(service()));
    }
    assert_eq!(tables[&10].entries[&prefix(1)].sid, None);
    events.send(row(3).nlri.key()).unwrap();
    let keys = feed.next().await.unwrap();
    feed.apply(&rib, keys, &mut tables).await.unwrap();
    assert_eq!(tables[&10].counts.imported_routes, 2);
    responder.await.unwrap();
}

#[test]
fn connected_route_and_unreachable_sid_suppress_both_encap_modes() {
    let mut vrf = Vrf::resolve(fixture()).remove(0);
    let p = prefix(1);
    for mode in [Mode::EncapRed, Mode::Encap] {
        let mut table = Table::new(0, 10, mode);
        table.set_binding(Some((2, 3)), Some(true));
        table.select(p, Some(service()), vec![]);
        table.endpoints.get_mut(&service()).unwrap().path = Some(SidPath::Missing);
        assert_eq!(table.desired(&vrf, p), Err("sid_unreachable"));
        table.endpoints.get_mut(&service()).unwrap().path = Some(SidPath::Underlay);
        vrf.announced.insert(local(p));
        assert_eq!(table.desired(&vrf, p), Err("local_route"));
        vrf.announced.clear();
        assert_eq!(
            table.desired(&vrf, p),
            Ok(Some((
                Route::encap([10, 0, 1, 0].into(), 24, 10, service(), mode, 2, SID_METRIC),
                3
            )))
        );
        table.set_binding(Some((2, 3)), Some(false));
        assert_eq!(table.desired(&vrf, p), Err("source_unavailable"));
    }
}

#[tokio::test]
async fn restart_requires_whole_shape_and_receipt_and_preserves_survivors_until_replay() {
    let dir = tempfile::tempdir().unwrap();
    let receipts = Receipts::new(directory(&dir)).unwrap();
    let encap =
        |n, mode| Route::encap([10, 0, n, 0].into(), 24, 10, service(), mode, 2, SID_METRIC);
    let mut book = EncapBook::open(&receipts, 10, 3).unwrap();
    for n in 1..=2 {
        book.reserve(encap(n, Mode::EncapRed), 3).unwrap();
    }
    book.sync().unwrap();
    assert!(EncapBook::open(&receipts, 10, 3).is_err());
    drop(book);
    let mut book = EncapBook::open(&receipts, 10, 3).unwrap();
    let exact = encap(1, Mode::EncapRed);
    let owned = book
        .recover(
            [exact, encap(2, Mode::Encap), encap(3, Mode::EncapRed)],
            false,
            &mut MockHost::new(&dir),
        )
        .await
        .unwrap();
    assert_eq!(owned, [(exact, 0)]);
    let vrf = Vrf::resolve(fixture()).remove(0);
    let mut table = Table::new(0, 10, Mode::EncapRed);
    table.adopt(exact, 0, 3);
    table.set_binding(Some((2, 3)), Some(true));
    table.replay = Some(Instant::now() + REPLAY);
    assert_eq!(table.desired(&vrf, prefix(1)), Ok(Some((exact, 3))));
    table.replay = None;
    assert_eq!(table.desired(&vrf, prefix(1)), Ok(None));
    book.release(0).unwrap();
    book.sync().unwrap();
    drop(book);
    assert!(!EncapBook::open(&receipts, 10, 3).unwrap().has_slots());
}

#[test]
fn replay_grace_requires_current_binding_and_source_but_not_reachability() {
    let vrf = Vrf::resolve(fixture()).remove(0);
    let p = prefix(1);
    let row = Route::encap(
        [10, 0, 1, 0].into(),
        24,
        10,
        service(),
        Mode::EncapRed,
        2,
        SID_METRIC,
    );
    let mut table = Table::new(0, 10, Mode::EncapRed);
    table.adopt(row, 0, 3);
    table.replay = Some(Instant::now() + REPLAY);
    assert_eq!(table.desired(&vrf, p), Err("vrf_unavailable"));
    table.set_binding(Some((2, 3)), Some(false));
    assert_eq!(table.desired(&vrf, p), Err("source_unavailable"));
    table.set_binding(Some((2, 3)), Some(true));
    assert_eq!(table.desired(&vrf, p), Ok(Some((row, 3))));
    // Same table, new underlay ifindex.
    table.set_binding(Some((4, 3)), Some(true));
    assert_eq!(table.desired(&vrf, p), Ok(None));
    // Same table, new VRF ifindex.
    table.set_binding(Some((2, 4)), Some(true));
    assert_eq!(table.desired(&vrf, p), Ok(None));
    table.set_binding(Some((2, 3)), Some(true));
    assert_eq!(table.desired(&vrf, p), Ok(Some((row, 3))));
    table.replay = None;
    assert_eq!(table.desired(&vrf, p), Ok(None));
    table.replay = Some(Instant::now() + REPLAY);
    table.select(p, Some(service()), vec![]);
    table.endpoints.get_mut(&service()).unwrap().path = Some(SidPath::Missing);
    assert_eq!(table.desired(&vrf, p), Err("sid_unreachable"));
}

#[test]
fn encap_echo_is_quiet_but_deletion_invalidates_only_the_matching_receipt() {
    use rustbgpd_evpn_linux::linux::srv6::EncapChange;
    let mut table = Table::new(0, 10, Mode::EncapRed);
    let row = Route::encap(
        [10, 0, 1, 0].into(),
        24,
        10,
        service(),
        Mode::EncapRed,
        2,
        SID_METRIC,
    );
    table.adopt(row, 0, 3);
    let mut change = EncapChange {
        table: 10,
        prefix: [10, 0, 1, 0].into(),
        len: 24,
        current: Some(row),
    };
    table.entries.get_mut(&prefix(1)).unwrap().echo_expected = true;
    table.invalidate(change);
    assert!(!table.busy());
    change.current = None;
    table.invalidate(change);
    assert!(table.entries[&prefix(1)].verify);
    assert_eq!(table.pending, BTreeSet::from([prefix(1)]));
    assert!(table.scan.is_none());
}

#[tokio::test]
async fn ambiguous_recovery_neither_adopts_nor_frees_an_unproven_slot() {
    let dir = tempfile::tempdir().unwrap();
    let receipts = Receipts::new(directory(&dir)).unwrap();
    let route = |n| {
        Route::encap(
            [10, 0, n, 0].into(),
            24,
            10,
            service(),
            Mode::EncapRed,
            2,
            SID_METRIC,
        )
    };
    let mut book = EncapBook::open(&receipts, 10, 3).unwrap();
    let slot = book.reserve(route(1), 3).unwrap();
    book.sync().unwrap();
    drop(book);
    let mut book = EncapBook::open(&receipts, 10, 3).unwrap();
    assert_eq!(
        book.recover([], true, &mut MockHost::new(&dir))
            .await
            .unwrap(),
        []
    );
    assert_ne!(book.reserve(route(2), 3).unwrap(), slot);
    book.check(slot, route(1), 3).unwrap();
    drop(book);
    let mut book = EncapBook::open(&receipts, 10, 3).unwrap();
    assert_eq!(
        book.recover([route(1)], false, &mut MockHost::new(&dir))
            .await
            .unwrap(),
        [(route(1), slot)]
    );
}
fn make_plan(red_imports: &str, blue_imports: &str, swapped: bool, full: bool) -> ResolvedSrv6 {
    let mut header = EDGE
        .split("[[vrfs]]")
        .next()
        .expect("header before vrfs")
        .to_string();
    if full {
        header = header.replace(
            "underlay_device = \"uplink\"",
            "underlay_device = \"uplink\"\nencapsulation = \"full\"",
        );
    }
    let red_imports = if red_imports.is_empty() {
        String::new()
    } else {
        format!("import_route_targets = [{red_imports}]\n")
    };
    let blue_imports = if blue_imports.is_empty() {
        String::new()
    } else {
        format!("import_route_targets = [{blue_imports}]\n")
    };
    let red = format!(
        "[[vrfs]]\nname = \"red\"\ndevice = \"red\"\ntable_id = 10\nrd = \"65001:10\"\nexport_route_targets = [\"65001:10\"]\n{red_imports}locator = \"site\"\n\n"
    );
    let blue = format!(
        "[[vrfs]]\nname = \"blue\"\ndevice = \"blue\"\ntable_id = 11\nrd = \"65001:11\"\nexport_route_targets = [\"65001:11\"]\n{blue_imports}locator = \"site\"\nsid_behavior = \"per_family\"\n"
    );
    if swapped {
        plan(&format!("{header}{blue}{red}"))
    } else {
        plan(&format!("{header}{red}{blue}"))
    }
}

fn row_with(n: u8, rd: &str, target: &str) -> VpnRibRoute {
    let (attr, label) = PathAttribute::srv6_l3_service(
        service(),
        20,
        Srv6SidStructure::with_transposition(32, 16, 16, 0, 16, 48),
    )
    .unwrap();
    let peer = "fd00:222::2".parse().unwrap();
    VpnRibRoute {
        nlri: VpnNlri {
            labels: vec![label],
            route_distinguisher: rd.parse().unwrap(),
            prefix: prefix(n),
        },
        peer: PeerId::from_addr(peer),
        next_hop: peer,
        peer_router_id: [192, 0, 2, 2].into(),
        link_local_next_hop: None,
        next_hop_scope: None,
        attributes: AttrSet::new(vec![
            PathAttribute::ExtendedCommunities(vec![
                target
                    .parse::<rustbgpd_evpn::RouteTarget>()
                    .unwrap()
                    .to_extended_community(),
            ]),
            attr,
        ]),
        received_at: std::time::Instant::now(),
        origin_type: RouteOrigin::Ibgp,
        is_stale: false,
        status: rustbgpd_rib::route::PathStatus::default(),
        path_id: 0,
    }
}

struct MockIo {
    receipts: Receipts,
    rows: Vec<Route>,
    path: SidPath,
    lookup_fails: bool,
    lookups: usize,
    read_time: Duration,
    fail_delete: Option<(u32, IpAddr)>,
    // The next write gets no answer. The value says whether it landed.
    silent: Option<bool>,
    unreadable: bool,
    log: Vec<&'static str>,
    // Answer SID lookups from these routes and rules, not from `path`.
    world: Option<World>,
}

type V6Range = std::ops::RangeInclusive<Ipv6Addr>;

// What decides the SID lookup of a forwarded packet, next to our own rows.
#[derive(Clone, Debug, Default)]
struct World {
    main: BTreeSet<Ipv6Addr>,
    rules: Vec<V6Range>,
    // The rules that the daemon read last.
    known_rules: Vec<V6Range>,
    vrf: Vec<V6Range>,
}

fn holds(ranges: &[V6Range], sid: Ipv6Addr) -> bool {
    ranges.iter().any(|range| range.contains(&sid))
}

fn hides(prefix: IpAddr, len: u8, sid: Ipv6Addr) -> bool {
    matches!(prefix, IpAddr::V6(addr) if v6_range(addr, len).contains(&sid))
}

impl World {
    fn path(&self, rows: &[Route], sid: Ipv6Addr) -> SidPath {
        let in_vrf = holds(&self.vrf, sid)
            || rows.iter().any(
                |row| matches!(row, Route::Encap { prefix, len, .. } if hides(*prefix, *len, sid)),
            );
        if !self.main.contains(&sid) {
            SidPath::Missing
        } else if holds(&self.rules, sid) || !in_vrf {
            SidPath::Underlay
        } else {
            SidPath::Vrf
        }
    }
    // No write may hide the SID of a route, its own or an installed one.
    fn check_write(&self, route: &Route, rows: &[Route]) {
        let Route::Encap { prefix, len, .. } = *route else {
            return;
        };
        let others = rows.iter().filter(
            |row| matches!(row, Route::Encap { prefix: p, len: l, .. } if (*p, *l) != (prefix, len)),
        );
        for row in others.chain([route]) {
            if let Route::Encap { sid, .. } = *row {
                assert!(
                    !hides(prefix, len, sid) || holds(&self.known_rules, sid),
                    "{route:?} would hide the SID of {row:?}"
                );
            }
        }
    }
}

impl MockIo {
    fn new(dir: &tempfile::TempDir) -> Self {
        Self {
            receipts: Receipts::new(directory(dir)).unwrap(),
            rows: Vec::new(),
            path: SidPath::Underlay,
            lookup_fails: false,
            lookups: 0,
            read_time: Duration::ZERO,
            fail_delete: None,
            silent: None,
            unreadable: false,
            log: Vec::new(),
            world: None,
        }
    }
    fn answer(&mut self, landed: impl FnOnce(&mut Self)) -> Result<(), DataplaneError> {
        let silent = self.silent.take();
        if silent != Some(false) {
            landed(self);
        }
        match silent {
            None => Ok(()),
            Some(_) => Err(DataplaneError::Unconfirmed("no ACK".into())),
        }
    }
    fn ops(&self, op: &str) -> usize {
        self.log.iter().filter(|&&entry| entry == op).count()
    }
}

impl write::KernelIo for MockIo {
    fn receipts(&self) -> &Receipts {
        &self.receipts
    }
    async fn encap_state(&mut self, route: &Route) -> Result<EncapState, DataplaneError> {
        tokio::task::yield_now().await;
        if !self.read_time.is_zero() {
            tokio::time::sleep(self.read_time).await;
        }
        if self.unreadable {
            return Err(DataplaneError::Unconfirmed("dump interrupted".into()));
        }
        Ok(if self.rows.contains(route) {
            EncapState::Exact
        } else {
            EncapState::Shadowed
        })
    }
    async fn encap_snapshot(
        &mut self,
        _table: u32,
    ) -> Result<rustbgpd_evpn_linux::linux::srv6::EncapSnapshot, DataplaneError> {
        tokio::task::yield_now().await;
        Ok(rustbgpd_evpn_linux::linux::srv6::EncapSnapshot::default())
    }
    async fn encap_add(&mut self, route: &Route) -> Result<(), DataplaneError> {
        tokio::task::yield_now().await;
        self.log.push("add");
        if let Some(world) = &self.world {
            world.check_write(route, &self.rows);
        }
        self.answer(|io| io.rows.push(*route))
    }
    async fn encap_replace_confirmed(
        &mut self,
        old: &Route,
        new: &Route,
    ) -> Result<(), DataplaneError> {
        tokio::task::yield_now().await;
        self.log.push("replace");
        if let Some(world) = &self.world {
            world.check_write(new, &self.rows);
        }
        self.answer(|io| {
            io.rows.retain(|row| row != old);
            io.rows.push(*new);
        })
    }
    async fn encap_delete_confirmed(&mut self, route: &Route) -> Result<(), DataplaneError> {
        tokio::task::yield_now().await;
        if let Route::Encap { table, prefix, .. } = route
            && self.fail_delete == Some((*table, *prefix))
        {
            self.fail_delete = None;
            return Err(DataplaneError::Other("delete failed".into()));
        }
        self.log.push("delete");
        self.answer(|io| io.rows.retain(|row| row != route))
    }
    async fn sid_path(
        &mut self,
        sid: Ipv6Addr,
        source: Ipv6Addr,
        vrf_index: u32,
    ) -> Result<SidPath, DataplaneError> {
        assert_eq!(source, Vrf::resolve(fixture()).remove(0).next_hop);
        assert_ne!(vrf_index, 0);
        tokio::task::yield_now().await;
        self.lookups += 1;
        if self.lookup_fails {
            return Err(DataplaneError::Unanswered("timeout".into()));
        }
        Ok(match &self.world {
            Some(world) => world.path(&self.rows, sid),
            None => self.path,
        })
    }
}

struct MockHost {
    kernel: MockIo,
    watch_calls: Vec<Vec<u32>>,
    event_txs: Vec<broadcast::Sender<Option<EncapChange>>>,
    links: BTreeMap<u32, BTreeSet<u32>>,
    snapshot_error: bool,
}

impl MockHost {
    fn new(dir: &tempfile::TempDir) -> Self {
        Self {
            kernel: MockIo::new(dir),
            watch_calls: Vec::new(),
            event_txs: Vec::new(),
            links: BTreeMap::new(),
            snapshot_error: false,
        }
    }
}

impl Host for MockHost {
    async fn flush(
        &mut self,
        table: &mut Table,
        stop: Option<&crate::srv6_edge::CancellationToken>,
    ) {
        table.flush(&mut self.kernel, None, stop).await;
    }
    fn encap_events(&mut self, tables: Vec<u32>) -> broadcast::Receiver<Option<EncapChange>> {
        self.watch_calls.push(tables);
        let (tx, rx) = broadcast::channel(2048);
        self.event_txs.push(tx);
        debug_assert!(!self.event_txs.is_empty());
        rx
    }
}

impl super::super::receipt::EncapCleanup for MockHost {
    async fn encap_state(&mut self, route: &Route) -> Result<EncapState, String> {
        write::KernelIo::encap_state(&mut self.kernel, route)
            .await
            .map_err(|error| error.to_string())
    }
    fn receipts(&self) -> &Receipts {
        &self.kernel.receipts
    }
    fn vrf_links(
        &mut self,
    ) -> impl std::future::Future<Output = Result<BTreeMap<u32, BTreeSet<u32>>, String>> {
        std::future::ready(Ok(self.links.clone()))
    }
    async fn encap_snapshot(&mut self, table: u32) -> Result<Vec<Route>, String> {
        tokio::task::yield_now().await;
        if self.snapshot_error || self.kernel.unreadable {
            return Err("snapshot failed".into());
        }
        Ok(self
            .kernel
            .rows
            .iter()
            .filter(|row| matches!(row, Route::Encap { table: t, .. } if *t == table))
            .copied()
            .collect())
    }
    async fn encap_delete_confirmed(&mut self, route: &Route) -> Result<(), String> {
        write::KernelIo::encap_delete_confirmed(&mut self.kernel, route)
            .await
            .map_err(|error| error.to_string())
    }
}

type FakeRib = (
    Rib,
    Arc<Mutex<Vec<VpnRibRoute>>>,
    Arc<Mutex<usize>>,
    broadcast::Sender<rustbgpd_wire::VpnRouteKey>,
);
fn fake_rib() -> FakeRib {
    let (tx, mut rx) = mpsc::channel(64);
    let routes = Arc::new(Mutex::new(Vec::new()));
    let pages = Arc::new(Mutex::new(0));
    let (changes, _) = broadcast::channel(64);
    let route_state = Arc::clone(&routes);
    let page_count = Arc::clone(&pages);
    let change_tx = changes.clone();
    tokio::spawn(async move {
        while let Some(op) = rx.recv().await {
            match op {
                RibUpdate::SubscribeVpnChanges { reply } => {
                    let _ = reply.send(change_tx.subscribe());
                }
                RibUpdate::QueryVpnBestPage { after, reply } => {
                    *page_count.lock().unwrap() += 1;
                    let rows = if after.is_none() {
                        route_state.lock().unwrap().clone()
                    } else {
                        Vec::new()
                    };
                    let _ = reply.send((rows, None));
                }
                RibUpdate::QueryVpnBest { keys, reply } => {
                    let state = route_state.lock().unwrap();
                    let rows = keys
                        .iter()
                        .filter_map(|key| state.iter().find(|row| row.nlri.key() == *key).cloned())
                        .collect();
                    let _ = reply.send(rows);
                }
                _ => panic!("unexpected RIB command"),
            }
        }
    });
    (tx, routes, pages, changes)
}

async fn settle(imports: &mut Imports, rib: &Rib) {
    for _ in 0..2 {
        imports
            .feed
            .apply(rib, Vec::new(), &mut imports.tables)
            .await
            .unwrap();
    }
}

fn bind(table: &mut Table, receipts: &Receipts, vrf_index: u32) {
    table.book = Some(EncapBook::open(receipts, table.id, vrf_index).unwrap());
    table.set_binding(Some((2, vrf_index)), Some(true));
}

async fn flush_table(table: &mut Table, io: &mut MockIo, vrf: &Vrf) {
    loop {
        table.queue_page();
        if table.pending.is_empty() {
            break;
        }
        table.flush(io, Some(vrf), None).await;
    }
}

#[tokio::test]
async fn retarget_walk_preserves_installed_rows_until_selection_and_only_differs() {
    let dir = tempfile::tempdir().unwrap();
    let (rib, routes, pages, _changes) = fake_rib();
    let old_plan = make_plan("\"65001:11\", \"65001:13\"", "", false, false);
    let new_plan = make_plan("\"65001:12\", \"65001:13\"", "", false, false);
    *routes.lock().unwrap() = vec![
        row_with(1, "65001:100", "65001:11"),
        row_with(2, "65001:100", "65001:12"),
        row_with(3, "65001:100", "65001:13"),
    ];
    let mut host = MockHost::new(&dir);
    let old_vrfs = Vrf::resolve(old_plan.clone());
    let mut current = Imports::start_with(&old_plan, &rib, &mut host)
        .await
        .unwrap();
    {
        let table = current.as_mut().unwrap().tables.get_mut(&10).unwrap();
        bind(table, &host.kernel.receipts, 3);
    }
    settle(current.as_mut().unwrap(), &rib).await;
    {
        let table = current.as_mut().unwrap().tables.get_mut(&10).unwrap();
        flush_table(table, &mut host.kernel, &old_vrfs[0]).await;
    }
    assert_eq!(host.kernel.rows.len(), 2);
    let before = host.kernel.rows.clone();
    host.kernel.log.clear();
    {
        let table = current.as_mut().unwrap().tables.get_mut(&10).unwrap();
        table.retry.insert(prefix(3));
        table.retry_state = RetryState::Waiting;
    }
    let watches = host.watch_calls.len();
    let page_before = *pages.lock().unwrap();
    Imports::reconfigure_with(&mut current, &new_plan, &rib, &mut host, None, &[])
        .await
        .unwrap();
    {
        let table = &current.as_ref().unwrap().tables[&10];
        assert!(table.entries[&prefix(1)].installed.is_some());
        assert!(table.entries[&prefix(3)].installed.is_some());
        assert!(table.retry.contains(&prefix(3)));
        assert_eq!(table.retry_state, RetryState::Waiting);
        assert_eq!(table.mode, Mode::EncapRed);
    }
    assert_eq!(host.watch_calls.len(), watches);
    assert_eq!(host.kernel.rows, before);
    settle(current.as_mut().unwrap(), &rib).await;
    assert!(*pages.lock().unwrap() > page_before);
    {
        let table = &current.as_ref().unwrap().tables[&10];
        assert!(table.entries[&prefix(1)].sid.is_none());
        assert!(table.entries[&prefix(2)].sid.is_some());
        assert!(table.entries[&prefix(3)].sid.is_some());
    }
    {
        let table = current.as_mut().unwrap().tables.get_mut(&10).unwrap();
        flush_table(table, &mut host.kernel, &old_vrfs[0]).await;
    }
    assert_eq!(host.kernel.rows.len(), 2);
    assert_eq!(host.kernel.ops("delete"), 1);
    assert_eq!(host.kernel.ops("add"), 1);
    assert_eq!(host.kernel.ops("replace"), 0);
    host.kernel.log.clear();
    let page_settled = *pages.lock().unwrap();
    Imports::reconfigure_with(&mut current, &new_plan, &rib, &mut host, None, &[])
        .await
        .unwrap();
    {
        let imports = current.as_mut().unwrap();
        imports
            .feed
            .apply(&rib, Vec::new(), &mut imports.tables)
            .await
            .unwrap();
    }
    assert_eq!(*pages.lock().unwrap(), page_settled);
    assert_eq!(host.kernel.log, [] as [&str; 0]);
}

#[tokio::test]
async fn removing_a_table_drains_only_it_updates_indices_and_drops_silently() {
    let dir = tempfile::tempdir().unwrap();
    let (rib, routes, pages, _changes) = fake_rib();
    let old_plan = make_plan("\"65001:11\"", "\"65001:12\"", false, false);
    let new_plan = make_plan("", "\"65001:12\"", true, false);
    *routes.lock().unwrap() = vec![
        row_with(1, "65001:100", "65001:11"),
        row_with(2, "65001:100", "65001:12"),
    ];
    let mut host = MockHost::new(&dir);
    let old_vrfs = Vrf::resolve(old_plan.clone());
    let mut current = Imports::start_with(&old_plan, &rib, &mut host)
        .await
        .unwrap();
    {
        let imports = current.as_mut().unwrap();
        let red = imports.tables.get_mut(&10).unwrap();
        bind(red, &host.kernel.receipts, 3);
        let blue = imports.tables.get_mut(&11).unwrap();
        bind(blue, &host.kernel.receipts, 4);
    }
    settle(current.as_mut().unwrap(), &rib).await;
    {
        let imports = current.as_mut().unwrap();
        let red = imports.tables.get_mut(&10).unwrap();
        flush_table(red, &mut host.kernel, &old_vrfs[0]).await;
        let blue = imports.tables.get_mut(&11).unwrap();
        flush_table(blue, &mut host.kernel, &old_vrfs[1]).await;
    }
    assert_eq!(host.kernel.rows.len(), 2);
    host.kernel.log.clear();
    let page_before = *pages.lock().unwrap();
    assert_eq!(host.watch_calls.len(), 1);
    Imports::reconfigure_with(&mut current, &new_plan, &rib, &mut host, None, &[])
        .await
        .unwrap();
    assert_eq!(host.kernel.ops("delete"), 1);
    assert_eq!(host.kernel.ops("add") + host.kernel.ops("replace"), 0);
    assert_eq!(host.kernel.rows.len(), 1);
    assert_eq!(host.watch_calls.last().unwrap().as_slice(), &[11u32][..]);
    {
        let imports = current.as_ref().unwrap();
        let table = &imports.tables[&11];
        assert_eq!(table.index, 0);
        assert!(table.entries[&prefix(2)].installed.is_some());
        assert!(table.book.is_some());
        assert!(!imports.tables.contains_key(&10));
    }
    {
        let imports = current.as_mut().unwrap();
        imports
            .feed
            .apply(&rib, Vec::new(), &mut imports.tables)
            .await
            .unwrap();
    }
    assert_eq!(*pages.lock().unwrap(), page_before);
    let empty = plan("");
    Imports::reconfigure_with(&mut current, &empty, &rib, &mut host, None, &[])
        .await
        .unwrap();
    assert!(current.is_none());
    assert_eq!(host.kernel.rows, []);
    assert_eq!(host.watch_calls.last().unwrap().as_slice(), [] as [u32; 0]);
    assert!(
        !EncapBook::open(&host.kernel.receipts, 10, 3)
            .unwrap()
            .has_slots()
    );
    assert!(
        !EncapBook::open(&host.kernel.receipts, 11, 4)
            .unwrap()
            .has_slots()
    );
    let watches = host.watch_calls.len();
    Imports::reconfigure_with(&mut current, &empty, &rib, &mut host, None, &[])
        .await
        .unwrap();
    assert!(current.is_none());
    assert_eq!(host.watch_calls.len(), watches);
    Imports::reconfigure_with(&mut current, &new_plan, &rib, &mut host, None, &[])
        .await
        .unwrap();
    settle(current.as_mut().unwrap(), &rib).await;
    let table = &current.as_ref().unwrap().tables[&11];
    assert_eq!(table.index, 0);
    assert!(table.entries[&prefix(2)].sid.is_some());
    assert!(!table.entries.contains_key(&prefix(1)));
    assert_eq!(host.watch_calls.last().unwrap().as_slice(), &[11u32][..]);
}

#[tokio::test]
async fn failed_drain_keeps_remaining_table_and_retry_finishes_without_walk() {
    let dir = tempfile::tempdir().unwrap();
    let (rib, routes, pages, _changes) = fake_rib();
    let old_plan = make_plan("\"65001:11\"", "\"65001:12\"", false, false);
    *routes.lock().unwrap() = vec![
        row_with(1, "65001:100", "65001:11"),
        row_with(2, "65001:100", "65001:12"),
    ];
    let mut host = MockHost::new(&dir);
    let old_vrfs = Vrf::resolve(old_plan.clone());
    let mut current = Imports::start_with(&old_plan, &rib, &mut host)
        .await
        .unwrap();
    {
        let imports = current.as_mut().unwrap();
        let red = imports.tables.get_mut(&10).unwrap();
        bind(red, &host.kernel.receipts, 3);
        let blue = imports.tables.get_mut(&11).unwrap();
        bind(blue, &host.kernel.receipts, 4);
    }
    settle(current.as_mut().unwrap(), &rib).await;
    {
        let imports = current.as_mut().unwrap();
        let red = imports.tables.get_mut(&10).unwrap();
        flush_table(red, &mut host.kernel, &old_vrfs[0]).await;
        let blue = imports.tables.get_mut(&11).unwrap();
        flush_table(blue, &mut host.kernel, &old_vrfs[1]).await;
    }
    host.kernel.log.clear();
    host.kernel.fail_delete = Some((11, [10, 0, 2, 0].into()));
    let empty = plan("");
    let error = Imports::reconfigure_with(&mut current, &empty, &rib, &mut host, None, &[])
        .await
        .unwrap_err();
    assert!(error.contains("table 11"), "{error}");
    assert_eq!(host.kernel.ops("delete"), 1);
    assert_eq!(host.kernel.rows.len(), 1);
    {
        let imports = current.as_ref().unwrap();
        assert!(!imports.tables.contains_key(&10));
        let table = &imports.tables[&11];
        assert_eq!(table.counts.installed_routes, 1);
        assert!(table.entries[&prefix(2)].installed.is_some());
        assert!(table.book.is_some());
        let mut kept = old_plan.clone();
        kept.vrfs.clear();
        let mut ids = BTreeSet::new();
        current
            .as_mut()
            .unwrap()
            .retain_pending(&mut ids, &old_plan, &mut kept);
        assert_eq!(ids, BTreeSet::from([11]));
        assert_eq!(kept.vrfs[0].table_id, 11);
        assert_eq!(current.as_ref().unwrap().tables[&11].index, 0);
    }
    {
        let imports = current.as_mut().unwrap();
        drain_with(&mut imports.tables, &mut host, &[])
            .await
            .unwrap();
    }
    assert_eq!(host.kernel.ops("delete"), 2);
    assert_eq!(host.kernel.rows, []);
    assert_eq!(
        current.as_ref().unwrap().tables[&11]
            .counts
            .installed_routes,
        0
    );
    let pages_before = *pages.lock().unwrap();
    Imports::reconfigure_with(&mut current, &empty, &rib, &mut host, None, &[])
        .await
        .unwrap();
    assert!(current.is_none());
    assert_eq!(host.kernel.rows, []);
    assert_eq!(*pages.lock().unwrap(), pages_before);
    assert!(
        !EncapBook::open(&host.kernel.receipts, 10, 3)
            .unwrap()
            .has_slots()
    );
    assert!(
        !EncapBook::open(&host.kernel.receipts, 11, 4)
            .unwrap()
            .has_slots()
    );
}

#[tokio::test]
async fn full_mode_change_replaces_rows_only_after_sweep_without_a_walk() {
    let dir = tempfile::tempdir().unwrap();
    let (rib, routes, pages, _changes) = fake_rib();
    let old_plan = make_plan("\"65001:11\"", "", false, false);
    let new_plan = make_plan("\"65001:11\"", "", false, true);
    *routes.lock().unwrap() = vec![row_with(1, "65001:100", "65001:11")];
    let mut host = MockHost::new(&dir);
    let old_vrfs = Vrf::resolve(old_plan.clone());
    let mut current = Imports::start_with(&old_plan, &rib, &mut host)
        .await
        .unwrap();
    {
        let table = current.as_mut().unwrap().tables.get_mut(&10).unwrap();
        bind(table, &host.kernel.receipts, 3);
    }
    settle(current.as_mut().unwrap(), &rib).await;
    {
        let table = current.as_mut().unwrap().tables.get_mut(&10).unwrap();
        flush_table(table, &mut host.kernel, &old_vrfs[0]).await;
    }
    assert_eq!(host.kernel.rows.len(), 1);
    assert!(matches!(
        host.kernel.rows[0],
        Route::Encap {
            mode: Mode::EncapRed,
            ..
        }
    ));
    host.kernel.log.clear();
    let page_before = *pages.lock().unwrap();
    let watches = host.watch_calls.len();
    Imports::reconfigure_with(&mut current, &new_plan, &rib, &mut host, None, &[])
        .await
        .unwrap();
    {
        let imports = current.as_mut().unwrap();
        let table = &imports.tables[&10];
        assert_eq!(table.mode, Mode::Encap);
        assert!(table.scan.is_some());
        assert_eq!(table.counts.installed_routes, 1);
    }
    assert_eq!(host.kernel.log, [] as [&str; 0]);
    assert_eq!(host.watch_calls.len(), watches);
    {
        let imports = current.as_mut().unwrap();
        imports
            .feed
            .apply(&rib, Vec::new(), &mut imports.tables)
            .await
            .unwrap();
    }
    assert_eq!(*pages.lock().unwrap(), page_before);
    {
        let table = current.as_mut().unwrap().tables.get_mut(&10).unwrap();
        flush_table(table, &mut host.kernel, &old_vrfs[0]).await;
    }
    assert_eq!(host.kernel.rows.len(), 1);
    assert!(matches!(
        host.kernel.rows[0],
        Route::Encap {
            mode: Mode::Encap,
            ..
        }
    ));
    assert_eq!(host.kernel.ops("replace"), 1);
    assert_eq!(host.kernel.ops("delete") + host.kernel.ops("add"), 0);
    host.kernel.log.clear();
    Imports::reconfigure_with(&mut current, &new_plan, &rib, &mut host, None, &[])
        .await
        .unwrap();
    {
        let table = current.as_mut().unwrap().tables.get_mut(&10).unwrap();
        assert!(table.scan.is_none());
        assert!(table.pending.is_empty());
    }
    assert_eq!(host.kernel.log, [] as [&str; 0]);
}

#[tokio::test]
async fn partial_drain_undo_reinstalls_missing_import_without_a_walk() {
    let dir = tempfile::tempdir().unwrap();
    let (rib, routes, pages, _changes) = fake_rib();
    let old_plan = make_plan("\"65001:11\"", "", false, false);
    let removing_plan = make_plan("", "", false, false);
    *routes.lock().unwrap() = vec![
        row_with(1, "65001:100", "65001:11"),
        row_with(2, "65001:100", "65001:11"),
    ];
    let mut host = MockHost::new(&dir);
    let old_vrfs = Vrf::resolve(old_plan.clone());
    let mut current = Imports::start_with(&old_plan, &rib, &mut host)
        .await
        .unwrap();
    {
        let table = current.as_mut().unwrap().tables.get_mut(&10).unwrap();
        bind(table, &host.kernel.receipts, 3);
    }
    settle(current.as_mut().unwrap(), &rib).await;
    {
        let table = current.as_mut().unwrap().tables.get_mut(&10).unwrap();
        flush_table(table, &mut host.kernel, &old_vrfs[0]).await;
    }
    assert_eq!(host.kernel.rows.len(), 2);
    host.kernel.log.clear();
    host.kernel.fail_delete = Some((10, [10, 0, 2, 0].into()));
    let error = Imports::reconfigure_with(&mut current, &removing_plan, &rib, &mut host, None, &[])
        .await
        .unwrap_err();
    assert!(error.contains("table 10"), "{error}");
    assert_eq!(host.kernel.ops("delete"), 1);
    assert_eq!(host.kernel.rows.len(), 1);
    {
        let table = &current.as_ref().unwrap().tables[&10];
        assert_eq!(table.counts.installed_routes, 1);
        assert!(table.entries[&prefix(1)].installed.is_none());
        assert!(table.entries[&prefix(2)].installed.is_some());
        assert!(table.scan.is_some());
    }
    let page_before = *pages.lock().unwrap();
    Imports::reconfigure_with(&mut current, &old_plan, &rib, &mut host, None, &[])
        .await
        .unwrap();
    {
        let imports = current.as_mut().unwrap();
        imports
            .feed
            .apply(&rib, Vec::new(), &mut imports.tables)
            .await
            .unwrap();
    }
    assert_eq!(*pages.lock().unwrap(), page_before);
    assert_eq!(host.kernel.rows.len(), 1);
    {
        let table = current.as_mut().unwrap().tables.get_mut(&10).unwrap();
        assert!(table.scan.is_some());
        table.pending.append(&mut table.retry);
        flush_table(table, &mut host.kernel, &old_vrfs[0]).await;
    }
    assert_eq!(host.kernel.rows.len(), 2);
    assert_eq!(host.kernel.ops("add"), 1);
    {
        let table = &current.as_ref().unwrap().tables[&10];
        assert_eq!(table.counts.installed_routes, 2);
        assert!(table.entries[&prefix(1)].installed.is_some());
        assert!(table.entries[&prefix(2)].installed.is_some());
    }
}

#[tokio::test]
async fn removing_unready_import_tables_drains_receipted_rows_with_identity_proof() {
    let dir = tempfile::tempdir().unwrap();
    let (rib, _routes, _pages, _changes) = fake_rib();
    let imported = make_plan("\"65001:11\"", "\"65001:12\"", false, false);
    let mut host = MockHost::new(&dir);
    let red = Route::encap(
        [10, 0, 1, 0].into(),
        24,
        10,
        service(),
        Mode::EncapRed,
        2,
        SID_METRIC,
    );
    let blue = Route::encap(
        [10, 0, 2, 0].into(),
        24,
        11,
        service(),
        Mode::EncapRed,
        4,
        SID_METRIC,
    );
    {
        let mut red_book = EncapBook::open(&host.kernel.receipts, 10, 3).unwrap();
        red_book.reserve(red, 3).unwrap();
        red_book.sync().unwrap();
        let mut blue_book = EncapBook::open(&host.kernel.receipts, 11, 4).unwrap();
        blue_book.reserve(blue, 4).unwrap();
        blue_book.sync().unwrap();
    }
    let sid: Ipv6Addr = "fd00:1:1::1".parse().unwrap();
    drop(
        host.kernel
            .receipts
            .open(
                sid,
                rustbgpd_evpn_linux::linux::srv6::Behavior::Dt46,
                10,
                Some((7, 3)),
            )
            .unwrap(),
    );
    host.links.entry(11).or_default().insert(4);
    host.kernel.rows = vec![red, blue];
    let mut current = Imports::start_with(&imported, &rib, &mut host)
        .await
        .unwrap();
    {
        let imports = current.as_ref().unwrap();
        assert!(imports.tables[&10].book.is_none());
        assert!(imports.tables[&11].book.is_none());
    }
    host.snapshot_error = true;
    Imports::reconfigure_with(&mut current, &plan(""), &rib, &mut host, None, &[])
        .await
        .unwrap_err();
    assert_eq!(host.kernel.rows, [red, blue]);
    host.snapshot_error = false;
    // Two interfaces in one table, and a book without a recorded identity.
    host.links.insert(10, BTreeSet::from([3, 99]));
    host.links.insert(11, BTreeSet::from([98]));
    Imports::reconfigure_with(&mut current, &plan(""), &rib, &mut host, None, &[])
        .await
        .unwrap_err();
    assert_eq!(host.kernel.rows, [red, blue]);
    host.links.remove(&10);
    host.links.insert(11, BTreeSet::from([4]));
    host.kernel.fail_delete = Some((10, [10, 0, 1, 0].into()));
    let empty = plan("");
    let error = Imports::reconfigure_with(&mut current, &empty, &rib, &mut host, None, &[])
        .await
        .unwrap_err();
    assert!(error.contains("table 10"), "{error}");
    {
        let imports = current.as_ref().unwrap();
        assert!(imports.tables.contains_key(&10));
        assert!(!imports.tables.contains_key(&11));
    }
    assert_eq!(host.kernel.rows, [red]);
    assert!(
        EncapBook::open(&host.kernel.receipts, 10, 3)
            .unwrap()
            .has_slots()
    );
    Imports::reconfigure_with(&mut current, &empty, &rib, &mut host, None, &[])
        .await
        .unwrap();
    assert!(current.is_none());
    assert_eq!(host.kernel.rows, []);
    assert!(
        !EncapBook::open(&host.kernel.receipts, 10, 3)
            .unwrap()
            .has_slots()
    );
    assert!(
        !EncapBook::open(&host.kernel.receipts, 11, 4)
            .unwrap()
            .has_slots()
    );
}

#[tokio::test]
async fn replacing_the_drift_receiver_audits_retained_tables_for_lost_invalidations() {
    let dir = tempfile::tempdir().unwrap();
    let (rib, routes, _pages, _changes) = fake_rib();
    let old_plan = make_plan("\"65001:11\"", "\"65001:12\"", false, false);
    let new_plan = make_plan("", "\"65001:12\"", false, false);
    *routes.lock().unwrap() = vec![
        row_with(1, "65001:100", "65001:11"),
        row_with(2, "65001:100", "65001:12"),
    ];
    let mut host = MockHost::new(&dir);
    let old_vrfs = Vrf::resolve(old_plan.clone());
    let mut current = Imports::start_with(&old_plan, &rib, &mut host)
        .await
        .unwrap();
    {
        let imports = current.as_mut().unwrap();
        let red = imports.tables.get_mut(&10).unwrap();
        bind(red, &host.kernel.receipts, 3);
        let blue = imports.tables.get_mut(&11).unwrap();
        bind(blue, &host.kernel.receipts, 4);
    }
    settle(current.as_mut().unwrap(), &rib).await;
    {
        let imports = current.as_mut().unwrap();
        let red = imports.tables.get_mut(&10).unwrap();
        flush_table(red, &mut host.kernel, &old_vrfs[0]).await;
        let blue = imports.tables.get_mut(&11).unwrap();
        flush_table(blue, &mut host.kernel, &old_vrfs[1]).await;
    }
    assert_eq!(host.kernel.rows.len(), 2);
    let lost = host
        .kernel
        .rows
        .iter()
        .find(|row| matches!(row, Route::Encap { table: 11, .. }))
        .copied()
        .unwrap();
    host.kernel.rows.retain(|row| *row != lost);
    let sender = host.event_txs[0].clone();
    let dummy = EncapChange {
        table: 11,
        prefix: [10, 9, 0, 1].into(),
        len: 32,
        current: None,
    };
    for _ in 0..2047 {
        sender.send(Some(dummy)).unwrap();
    }
    let target = EncapChange {
        table: 11,
        prefix: [10, 0, 2, 0].into(),
        len: 24,
        current: None,
    };
    sender.send(Some(target)).unwrap();
    Imports::reconfigure_with(&mut current, &new_plan, &rib, &mut host, None, &[])
        .await
        .unwrap();

    host.kernel.log.clear();
    let new_vrfs = Vrf::resolve(new_plan);
    {
        let table = current.as_mut().unwrap().tables.get_mut(&11).unwrap();
        flush_table(table, &mut host.kernel, &new_vrfs[1]).await;
    }
    assert!(
        host.kernel.rows.contains(&lost),
        "ownership audit must repair the lost row"
    );
    assert_eq!(host.kernel.rows.len(), 1);
    assert_eq!(host.kernel.ops("add"), 1);
}

#[tokio::test]
async fn failed_import_removal_does_not_block_a_retained_withdrawal() {
    let dir = tempfile::tempdir().unwrap();
    let (rib, routes, _, changes) = fake_rib();
    let old = make_plan("\"65001:11\"", "\"65001:12\"", false, false);
    let mut next = old.clone();
    next.vrfs.pop();
    let red = row_with(1, "65001:100", "65001:11");
    let key = red.nlri.key();
    *routes.lock().unwrap() = vec![red, row_with(2, "65001:100", "65001:12")];
    let mut host = MockHost::new(&dir);
    let vrfs = Vrf::resolve(old.clone());
    let mut current = Imports::start_with(&old, &rib, &mut host).await.unwrap();
    let imports = current.as_mut().unwrap();
    settle(imports, &rib).await;
    for table in imports.tables.values_mut() {
        bind(table, &host.kernel.receipts, 3);
        flush_table(table, &mut host.kernel, &vrfs[table.index]).await;
    }
    assert_eq!(host.kernel.rows.len(), 2);
    host.kernel.fail_delete = Some((11, [10, 0, 2, 0].into()));
    Imports::reconfigure_with(&mut current, &next, &rib, &mut host, None, &[])
        .await
        .unwrap_err();
    let imports = current.as_mut().unwrap();
    let kept = super::super::live::retained_tables(&old, &next, |v| v.sids);
    for table in imports.tables.values_mut() {
        table.draining = !kept.contains_key(&table.id);
    }
    routes.lock().unwrap().remove(0);
    changes.send(key).unwrap();
    let page = imports
        .wait()
        .await
        .unwrap()
        .expect("withdrawal must not wait for blue cleanup");
    assert_eq!(page, [key]);
    imports
        .feed
        .apply(&rib, page, &mut imports.tables)
        .await
        .unwrap();
    for table in imports.tables.values_mut().filter(|t| t.busy()) {
        flush_table(table, &mut host.kernel, &vrfs[table.index]).await;
    }
    assert_eq!(host.kernel.rows.len(), 1);
    assert_eq!(imports.tables[&10].counts.installed_routes, 0);
    assert_eq!(imports.tables[&11].counts.installed_routes, 1);
}

#[tokio::test]
async fn link_churn_checks_the_tail_and_admits_a_withdrawal_between_audit_pages() {
    let dir = tempfile::tempdir().unwrap();
    let mut io = MockIo::new(&dir);
    let vrf = Vrf::resolve(fixture()).remove(0);
    let mut table = Table::new(0, 10, Mode::EncapRed);
    bind(&mut table, &io.receipts, 3);
    for n in 0..=u8::MAX {
        table.select(prefix(n), Some(service()), vec![]);
    }
    let tail = VpnPrefix::v4([10, 1, 0, 0].into(), 24).unwrap();
    table.select(tail, Some(service()), vec![]);
    flush_table(&mut table, &mut io, &vrf).await;
    assert_eq!(io.rows.len(), PAGE + 1);
    let mut tables = BTreeMap::from([(10, table)]);
    let (tx, rx) = broadcast::channel(4);
    let mut drift = drift::Drift::new(rx);
    let mut withdrew = false;
    let mut checked_tail = false;
    for _ in 0..3 {
        tx.send(None).unwrap();
        drift.poll(&mut tables);
        let feed = async {
            if withdrew {
                std::future::pending().await
            } else {
                Ok(prefix(1))
            }
        };
        let ready = next_page(&tables, feed).await.unwrap();
        let table = tables.get_mut(&10).unwrap();
        if let Some(p) = ready {
            table.select(p, None, vec![]);
            withdrew = true;
        }
        table.queue_page();
        checked_tail |= table.pending.contains(&tail) && table.entries[&tail].verify;
        table.flush(&mut io, Some(&vrf), None).await;
    }
    assert_eq!(io.ops("delete"), 1, "ready withdrawal starved");
    assert!(checked_tail, "link notification restarted the audit");
}

#[tokio::test]
async fn echo_overflow_settles_without_rewriting_unchanged_rows() {
    let dir = tempfile::tempdir().unwrap();
    let vrf = Vrf::resolve(fixture()).remove(0);
    let (tx, rx) = broadcast::channel(4096);
    let mut drift = drift::Drift::new(rx);
    let mut tables = BTreeMap::new();
    let mut kernels = BTreeMap::new();
    for id in 10..60 {
        let mut io = MockIo::new(&dir);
        let mut table = Table::new(0, id, Mode::EncapRed);
        bind(&mut table, &io.receipts, 3);
        for n in 0..=u8::MAX {
            table.select(prefix(n), Some(service()), vec![]);
        }
        flush_table(&mut table, &mut io, &vrf).await;
        assert_eq!(io.ops("add"), PAGE);
        for &row in &io.rows {
            let Route::Encap {
                table, prefix, len, ..
            } = row
            else {
                unreachable!()
            };
            tx.send(Some(EncapChange {
                table,
                prefix,
                len,
                current: Some(row),
            }))
            .unwrap();
        }
        io.log.clear();
        kernels.insert(id, io);
        tables.insert(id, table);
    }
    drift.poll(&mut tables);
    assert!(
        tables
            .values()
            .all(|t| t.scan.as_ref().is_some_and(|s| s.verify))
    );
    // Overflow followed by 4096 buffered echoes, 512 notifications per turn.
    for _ in 0..12 {
        for (&id, table) in &mut tables {
            table.queue_page();
            table
                .flush(kernels.get_mut(&id).unwrap(), Some(&vrf), None)
                .await;
        }
        drift.poll(&mut tables);
    }
    assert!(
        tables
            .values()
            .all(|t| !t.busy() && t.entries.values().all(|e| !e.verify && !e.echo_expected))
    );
    assert!(kernels.values().all(|io| io.log.is_empty()));
}

async fn retry_table(table: &mut Table, io: &mut MockIo, vrf: &Vrf) {
    table.schedule_retry();
    table.promote_retries();
    flush_table(table, io, vrf).await;
}

#[tokio::test]
async fn unanswered_write_keeps_both_receipts_until_a_read_decides() {
    let other: Ipv6Addr = "fd00:3:3:1::".parse().unwrap();
    for landed in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut io = MockIo::new(&dir);
        let vrf = Vrf::resolve(fixture()).remove(0);
        let mut t = Table::new(0, 10, Mode::EncapRed);
        bind(&mut t, &io.receipts, 3);
        flush_table(&mut t, &mut io, &vrf).await;
        for (sid, op) in [
            (Some(service()), "add"),
            (Some(other), "replace"),
            (None, "delete"),
        ] {
            let before = io.rows.clone();
            io.log.clear();
            io.silent = Some(landed);
            t.select(prefix(1), sid, vec![]);
            t.select(prefix(2), sid, vec![]);
            flush_table(&mut t, &mut io, &vrf).await;
            assert_eq!(t.retry.len(), 1, "{op}: only the silent write waits");
            assert_eq!(t.counts.waiting_reasons.get("kernel_error"), Some(&1));
            assert_eq!(io.ops(op), 2);

            // A failed read decides nothing and sends nothing.
            io.unreadable = true;
            retry_table(&mut t, &mut io, &vrf).await;
            assert_eq!(io.ops(op), 2);
            assert_eq!(t.retry.len(), 1);
            io.unreadable = false;

            retry_table(&mut t, &mut io, &vrf).await;
            assert!(t.retry.is_empty() && t.unanswered.is_empty());
            assert_eq!(io.ops(op), if landed { 2 } else { 3 });
            assert!(io.rows.iter().all(|row| !before.contains(row)));
            let rows = if sid.is_some() { 2 } else { 0 };
            assert_eq!(io.rows.len(), rows);
            assert_eq!(t.counts.installed_routes, rows as u64);
            assert_eq!(t.counts.waiting_routes, 0);
        }
        // No slot is left behind: an idle receipt is empty.
        assert!(!t.book.as_ref().unwrap().has_slots());
        assert!(t.entries.is_empty());
    }
}

#[tokio::test]
async fn unwritable_receipt_stops_additions_but_not_removals() {
    for full_disk in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let mut io = MockIo::new(&dir);
        let vrf = Vrf::resolve(fixture()).remove(0);
        let mut t = Table::new(0, 10, Mode::EncapRed);
        bind(&mut t, &io.receipts, 3);
        for n in 1..=3 {
            t.select(prefix(n), Some(service()), vec![]);
        }
        flush_table(&mut t, &mut io, &vrf).await;
        assert_eq!(io.rows.len(), 3);

        let receipt = walk(dir.path())
            .into_iter()
            .find(|path| path.to_string_lossy().contains("encap"))
            .unwrap();
        let copy = dir.path().join("backup");
        if full_disk {
            t.book.as_mut().unwrap().fail_writes();
        } else {
            std::fs::hard_link(&receipt, &copy).unwrap();
        }
        // One withdrawal, one new SID and one new prefix.
        t.select(prefix(1), None, vec![]);
        t.select(prefix(2), Some("fd00:3:3:1::".parse().unwrap()), vec![]);
        t.select(prefix(4), Some(service()), vec![]);
        for _ in 0..2 {
            retry_table(&mut t, &mut io, &vrf).await;
            assert_eq!(io.rows.len(), 1, "only the unchanged row stays");
            assert_eq!((io.ops("add"), io.ops("delete")), (3, 2));
            assert_eq!(
                t.counts.waiting_reasons.get("receipt_unavailable"),
                Some(&2)
            );
            assert_eq!(t.counts.installed_routes, 1);
        }
        if full_disk {
            continue;
        }
        std::fs::remove_file(&copy).unwrap();
        retry_table(&mut t, &mut io, &vrf).await;
        assert_eq!(io.rows.len(), 3);
        assert_eq!(t.counts.waiting_routes, 0);
    }
}

fn walk(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    std::fs::read_dir(dir)
        .unwrap()
        .flat_map(|entry| {
            let path = entry.unwrap().path();
            if path.is_dir() {
                walk(&path)
            } else {
                vec![path]
            }
        })
        .collect()
}

#[tokio::test]
async fn withdrawal_reports_kernel_error_until_delete_succeeds() {
    let dir = tempfile::tempdir().unwrap();
    let mut io = MockIo::new(&dir);
    let vrf = Vrf::resolve(fixture()).remove(0);
    let mut t = Table::new(0, 10, Mode::EncapRed);
    bind(&mut t, &io.receipts, 3);
    t.select(prefix(1), Some(service()), vec![]);
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!(io.rows.len(), 1);
    io.fail_delete = Some((10, IpAddr::from([10, 0, 1, 0])));
    t.select(prefix(1), None, vec![]);
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!(t.retry.len(), 1);
    let mut status = VrfState::default();
    t.publish(&mut status);
    assert_eq!((status.installed_routes, status.imported_routes), (1, 0));
    assert_eq!(status.waiting_reasons.get("kernel_error"), Some(&1));
    io.fail_delete = None;
    t.schedule_retry();
    t.promote_retries();
    flush_table(&mut t, &mut io, &vrf).await;
    t.publish(&mut status);
    assert_eq!((status.installed_routes, status.waiting_routes), (0, 0));
    assert_eq!(status.waiting_reasons, BTreeMap::new());
}

#[tokio::test]
async fn failed_sid_lookups_keep_installed_rows_and_hold_new_ones() {
    let dir = tempfile::tempdir().unwrap();
    let mut io = MockIo::new(&dir);
    let stop = tokio_util::sync::CancellationToken::new();
    let vrf = Vrf::resolve(fixture()).remove(0);
    let mut t = Table::new(0, 10, Mode::EncapRed);
    bind(&mut t, &io.receipts, 3);
    t.select(prefix(1), Some(service()), vec![]);
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!((io.rows.len(), io.lookups), (1, 1));

    // The SID was up. Failed probes keep that answer and its rows.
    io.lookup_fails = true;
    t.probe = Some(Unbounded);
    t.probe_page(&mut io, vrf.next_hop, &stop).await;
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!(io.rows.len(), 1);

    // A new SID has no answer yet. Ask once per probe, not once per route.
    let new: Ipv6Addr = "fd00:3:3:1::".parse().unwrap();
    io.lookups = 0;
    for n in 2..=4 {
        t.select(prefix(n), Some(new), vec![]);
    }
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!((io.rows.len(), io.lookups), (1, 1));
    assert_eq!(t.counts.waiting_reasons.get("sid_check_pending"), Some(&3));
    // A row that recovery found for the same SID stays as well.
    t.endpoints.get_mut(&service()).unwrap().path = None;
    t.sweep();
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!(io.rows.len(), 1);

    io.lookup_fails = false;
    t.probe = Some(Unbounded);
    t.probe_page(&mut io, vrf.next_hop, &stop).await;
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!((io.rows.len(), t.counts.waiting_routes), (4, 0));
    io.path = SidPath::Missing;
    t.probe = Some(Unbounded);
    t.probe_page(&mut io, vrf.next_hop, &stop).await;
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!(io.rows, []);
    assert_eq!(t.counts.waiting_reasons.get("sid_unreachable"), Some(&4));
}

/// The answer of a SID lookup belongs to the VRF interface that asked.
#[tokio::test]
async fn a_replaced_vrf_asks_again_for_the_path_of_each_sid() {
    for gap in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut io = MockIo::new(&dir);
        let stop = tokio_util::sync::CancellationToken::new();
        let vrf = Vrf::resolve(fixture()).remove(0);
        let mut t = Table::new(0, 10, Mode::EncapRed);
        bind(&mut t, &io.receipts, 3);
        t.select(prefix(1), Some(service()), vec![]);
        flush_table(&mut t, &mut io, &vrf).await;
        assert_eq!(io.rows.len(), 1);

        // Linux removes the routes of the old interface with it.
        io.rows.clear();
        io.lookup_fails = true;
        if gap {
            t.set_binding(None, None);
            flush_table(&mut t, &mut io, &vrf).await;
        }
        t.check_source((2, 9), Ok(()));
        for _ in 0..2 {
            t.probe = Some(Unbounded);
            t.probe_page(&mut io, vrf.next_hop, &stop).await;
            retry_table(&mut t, &mut io, &vrf).await;
            assert_eq!(io.rows, [], "gap={gap}: an old answer installs nothing");
        }
        assert_eq!(t.entries[&prefix(1)].waiting, Some("sid_check_pending"));

        io.lookup_fails = false;
        t.probe = Some(Unbounded);
        t.probe_page(&mut io, vrf.next_hop, &stop).await;
        flush_table(&mut t, &mut io, &vrf).await;
        assert_eq!((io.rows.len(), t.counts.waiting_routes), (1, 0));
    }
}

/// A route can use a SID that no selected import uses any more: one that
/// recovery found, or one whose removal or replacement has not worked yet.
/// A covering import waits until that route is gone.
#[tokio::test]
async fn a_covering_import_waits_for_every_route_to_a_sid() {
    let other: Ipv6Addr = "fd00:3:3:1::".parse().unwrap();
    let covering = VpnPrefix::v6("fd00:2::".parse().unwrap(), 32).unwrap();
    for case in ["recovered", "failed removal", "unanswered", "failed change"] {
        let dir = tempfile::tempdir().unwrap();
        let mut host = MockHost::new(&dir);
        host.kernel.world = Some(World {
            main: BTreeSet::from([service(), other]),
            ..World::default()
        });
        let vrf = Vrf::resolve(fixture()).remove(0);
        let mut t = Table::new(0, 10, Mode::EncapRed);
        bind(&mut t, &host.kernel.receipts, 3);
        t.select(prefix(1), Some(service()), vec![]);
        turn(&mut t, &mut host.kernel, &vrf).await;
        assert_eq!(host.kernel.rows.len(), 1);

        match case {
            "recovered" => {
                t = Table::new(0, 10, Mode::EncapRed);
                let mut book = EncapBook::open(&host.kernel.receipts, 10, 3).unwrap();
                let rows = host.kernel.rows.clone();
                let found = book.recover(rows.into_iter(), false, &mut host).await;
                for (row, slot) in found.unwrap() {
                    t.adopt(row, slot, 3);
                }
                t.book = Some(book);
                t.set_binding(Some((2, 3)), Some(true));
                t.replay = Some(Instant::now() + REPLAY);
            }
            "failed removal" => {
                host.kernel.unreadable = true;
                t.select(prefix(1), None, vec![]);
            }
            "unanswered" => {
                t.select(prefix(1), Some(other), vec![]);
                turn(&mut t, &mut host.kernel, &vrf).await;
                host.kernel.silent = Some(true);
                t.select(prefix(1), Some(service()), vec![]);
                t.flush(&mut host.kernel, Some(&vrf), None).await;
                assert_eq!(t.unanswered.len(), 1);
                host.kernel.unreadable = true;
                t.select(prefix(1), None, vec![]);
            }
            _ => {
                host.kernel.unreadable = true;
                t.select(prefix(1), Some(other), vec![]);
            }
        }
        // `World` checks that no add hides the SID of another route.
        t.select(covering, Some(other), vec![]);
        turn(&mut t, &mut host.kernel, &vrf).await;
        assert_eq!(host.kernel.rows.len(), 1, "{case}");
        assert_eq!(
            t.entries[&covering].waiting,
            Some("sid_hidden_by_vrf"),
            "{case}"
        );

        host.kernel.unreadable = false;
        if t.replay.take().is_some() {
            t.sweep();
        }
        turn(&mut t, &mut host.kernel, &vrf).await;
        turn(&mut t, &mut host.kernel, &vrf).await;
        assert!(t.entries[&covering].installed.is_some(), "{case}");
        assert_eq!(t.counts.waiting_routes, 0, "{case}");
        assert!(!t.endpoints.contains_key(&service()), "{case}");
    }
}

#[tokio::test]
async fn a_vrf_route_to_the_sid_withdraws_the_import_until_it_is_gone() {
    let dir = tempfile::tempdir().unwrap();
    let mut io = MockIo::new(&dir);
    let stop = tokio_util::sync::CancellationToken::new();
    let vrf = Vrf::resolve(fixture()).remove(0);
    let mut t = Table::new(0, 10, Mode::EncapRed);
    bind(&mut t, &io.receipts, 3);
    t.select(prefix(1), Some(service()), vec![]);
    for (path, waiting) in [
        (SidPath::Underlay, None),
        (SidPath::Vrf, Some("sid_hidden_by_vrf")),
        (SidPath::Underlay, None),
    ] {
        io.path = path;
        t.probe = Some(Unbounded);
        t.probe_page(&mut io, vrf.next_hop, &stop).await;
        flush_table(&mut t, &mut io, &vrf).await;
        assert_eq!(io.rows.len(), usize::from(waiting.is_none()));
        assert_eq!(t.entries[&prefix(1)].waiting, waiting);
        // No slot stays behind for a row that is gone.
        assert_eq!(
            t.book.as_ref().unwrap().has_slots(),
            waiting.is_none(),
            "{path:?}"
        );
    }
}

#[tokio::test]
async fn an_import_that_would_hide_a_sid_waits_for_a_rule() {
    let dir = tempfile::tempdir().unwrap();
    let mut io = MockIo::new(&dir);
    let vrf = Vrf::resolve(fixture()).remove(0);
    let mut t = Table::new(0, 10, Mode::EncapRed);
    bind(&mut t, &io.receipts, 3);
    let v6 = |net: &str, len| VpnPrefix::v6(net.parse().unwrap(), len).unwrap();
    let (default, block, plain) = (v6("::", 0), v6("fd00:2::", 32), v6("2001:db8:1::", 48));
    for p in [default, block, plain, prefix(1)] {
        t.select(p, Some(service()), vec![]);
    }
    flush_table(&mut t, &mut io, &vrf).await;
    // Nothing is known about the rules yet.
    assert_eq!(io.rows.len(), 2);
    assert_eq!(t.entries[&default].waiting, Some("sid_check_pending"));
    t.set_underlay(vec![]);
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!(io.rows.len(), 2);
    for p in [default, block] {
        assert_eq!(t.entries[&p].waiting, Some("sid_hidden_by_vrf"));
    }
    t.set_underlay(vec![v6_range("fd00:2::".parse().unwrap(), 32)]);
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!((io.rows.len(), t.counts.waiting_routes), (4, 0));

    // A SID outside the rule withdraws only what hides it. It may stay.
    let other: Ipv6Addr = "fd00:3:3:1::".parse().unwrap();
    t.select(prefix(2), Some(other), vec![]);
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!(t.entries[&default].waiting, Some("sid_hidden_by_vrf"));
    assert_eq!((io.rows.len(), t.counts.waiting_routes), (4, 1));
    t.select(prefix(2), None, vec![]);
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!((io.rows.len(), t.counts.waiting_routes), (4, 0));

    t.set_underlay(vec![]);
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!((io.rows.len(), t.counts.waiting_routes), (2, 2));
}

#[test]
fn a_recovered_import_that_hides_its_sid_is_not_kept_for_replay() {
    let vrf = Vrf::resolve(fixture()).remove(0);
    let row = Route::encap(
        "::".parse().unwrap(),
        0,
        10,
        service(),
        Mode::EncapRed,
        2,
        SID_METRIC,
    );
    let p = VpnPrefix::v6("::".parse().unwrap(), 0).unwrap();
    let mut t = Table::new(0, 10, Mode::EncapRed);
    t.adopt(row, 0, 3);
    t.set_binding(Some((2, 3)), Some(true));
    t.replay = Some(Instant::now() + REPLAY);
    assert_eq!(t.desired(&vrf, p), Ok(Some((row, 3))));
    t.set_underlay(vec![]);
    assert_eq!(t.desired(&vrf, p), Err("sid_hidden_by_vrf"));
    t.set_underlay(vec![v6_range(service(), 48)]);
    assert_eq!(t.desired(&vrf, p), Ok(Some((row, 3))));
}

#[test]
fn an_unanswered_source_check_keeps_the_last_answer_for_the_same_binding() {
    let unanswered = || Err(DataplaneError::Unconfirmed("dump interrupted".into()));
    let mut t = Table::new(0, 10, Mode::EncapRed);
    assert!(t.check_source((2, 3), unanswered()).is_some());
    assert_eq!(t.source_ok, None);
    assert!(t.check_source((2, 3), Ok(())).is_none());
    let reason = t.check_source((2, 3), unanswered()).unwrap();
    assert!(reason.starts_with("check pending: "), "{reason}");
    assert_eq!(t.source_ok, Some(true));
    assert!(t.check_source((4, 3), unanswered()).is_some());
    assert_eq!(t.source_ok, None, "a new device needs its own answer");
    t.check_source((4, 3), Ok(()));
    let wrong = Err(DataplaneError::InvalidArgument("another tunsrc".into()));
    assert!(t.check_source((4, 3), wrong).is_none());
    assert_eq!(t.source_ok, Some(false));
}

#[tokio::test]
async fn routes_with_our_own_sid_are_rejected_and_a_locator_change_selects_again() {
    let dir = tempfile::tempdir().unwrap();
    let (rib, routes, _pages, _changes) = fake_rib();
    let plan = make_plan("\"65001:11\"", "", false, false);
    // `service()` is remote for this plan, and local after the edit.
    let mut moved = plan.clone();
    moved.locators[0].prefix = Ipv6Prefix::new(service(), 48);
    *routes.lock().unwrap() = vec![row_with(1, "65001:100", "65001:11")];
    let mut host = MockHost::new(&dir);
    let mut current = Imports::start_with(&plan, &rib, &mut host).await.unwrap();
    for (plan, sid, rejected) in [
        (&plan, Some(service()), None),
        (&moved, None, Some(&1)),
        (&plan, Some(service()), None),
    ] {
        Imports::reconfigure_with(&mut current, plan, &rib, &mut host, None, &[])
            .await
            .unwrap();
        settle(current.as_mut().unwrap(), &rib).await;
        let table = &current.as_ref().unwrap().tables[&10];
        assert_eq!(table.entries[&prefix(1)].sid, sid);
        assert_eq!(table.counts.rejected_reasons.get("local_sid"), rejected);
    }
}

#[tokio::test]
async fn repeated_sweeps_still_reach_the_last_row() {
    let dir = tempfile::tempdir().unwrap();
    let mut io = MockIo::new(&dir);
    let vrf = Vrf::resolve(fixture()).remove(0);
    let mut t = Table::new(0, 10, Mode::EncapRed);
    bind(&mut t, &io.receipts, 3);
    for n in 0..=u8::MAX {
        t.select(prefix(n), Some(service()), vec![]);
    }
    let tail = VpnPrefix::v4([10, 1, 0, 0].into(), 24).unwrap();
    t.select(tail, Some(service()), vec![]);
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!(io.rows.len(), PAGE + 1);

    // The VRF interface changes before every page.
    let index = |t: &Table, p| t.entries[&p].installed.map(|i| i.vrf_index);
    for n in 4..8 {
        t.set_binding(Some((2, n)), Some(true));
        t.queue_page();
        t.flush(&mut io, Some(&vrf), None).await;
    }
    assert_ne!(index(&t, tail), Some(3), "every sweep restarted at the top");
    // The pass after the last change leaves no older row behind it.
    flush_table(&mut t, &mut io, &vrf).await;
    assert!(t.entries.keys().all(|&p| index(&t, p) == Some(7)));
    assert_eq!(io.rows.len(), PAGE + 1);
}

#[tokio::test]
async fn a_stop_ends_a_walk_over_many_rds_and_each_rd_is_asked_once() {
    let (tx, mut rx) = mpsc::channel(1);
    let (changes, _) = broadcast::channel(8192);
    let subscribe = changes.clone();
    let stop = tokio_util::sync::CancellationToken::new();
    let cancel = stop.clone();
    let asked = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&asked);
    tokio::spawn(async move {
        while let Some(op) = rx.recv().await {
            match op {
                RibUpdate::SubscribeVpnChanges { reply } => {
                    let _ = reply.send(subscribe.subscribe());
                }
                RibUpdate::QueryVpnBestPage { reply, .. } => {
                    let _ = reply.send((Vec::new(), None));
                }
                RibUpdate::QueryVpnBest { keys, reply } => {
                    seen.lock().unwrap().push(keys);
                    if seen.lock().unwrap().len() == 2 {
                        cancel.cancel();
                    }
                    let _ = reply.send(Vec::new());
                }
                _ => panic!("unexpected RIB command"),
            }
        }
    });
    let dir = tempfile::tempdir().unwrap();
    let mut host = MockHost::new(&dir);
    let plan = make_plan("\"65001:11\"", "", false, false);
    let mut imports = Imports::start_with(&plan, &tx, &mut host)
        .await
        .unwrap()
        .unwrap();
    for _ in 0..2 {
        assert!(imports.project_page(Vec::new(), &tx, &stop).await.unwrap());
    }
    // Newest first, and every key twice.
    let keys = (0..4000_u32)
        .rev()
        .flat_map(|n| [n; 2])
        .map(|n| rustbgpd_wire::VpnRouteKey {
            route_distinguisher: format!("65001:{n}").parse().unwrap(),
            prefix: prefix(1),
        })
        .collect();
    assert!(!imports.project_page(keys, &tx, &stop).await.unwrap());
    let asked = asked.lock().unwrap();
    assert_eq!(asked.len(), 2, "the stop waited for the whole walk");
    let keys: Vec<_> = asked.concat();
    assert_eq!(keys.len(), 2000);
    assert!(keys.is_sorted_by(|a, b| a.route_distinguisher < b.route_distinguisher));
}

// One turn that the RIB does not answer in time. Returns the open question.
async fn late_turn(
    imports: &mut Imports,
    keys: Vec<rustbgpd_wire::VpnRouteKey>,
    rib: &Rib,
    requests: &mut mpsc::Receiver<RibUpdate>,
) -> RibUpdate {
    let start = tokio::time::Instant::now();
    let stop = tokio_util::sync::CancellationToken::new();
    let turn = imports.project_page(keys, rib, &stop);
    let turn = tokio::time::timeout(Duration::from_secs(60), turn).await;
    assert_eq!(turn.expect("unbounded wait"), Ok(true));
    assert_eq!(start.elapsed(), crate::evpn_ack::RIB_ACK_TIMEOUT);
    let question = requests.try_recv().unwrap();
    assert!(requests.try_recv().is_err(), "asked twice");
    question
}

// One turn with the answer at hand. It asks nothing new.
async fn answered_turn(imports: &mut Imports, rib: &Rib) {
    let start = tokio::time::Instant::now();
    let stop = tokio_util::sync::CancellationToken::new();
    let turn = imports.project_page(Vec::new(), rib, &stop);
    assert_eq!(turn.await, Ok(true));
    assert_eq!(start.elapsed(), Duration::ZERO);
}

fn page_question(question: RibUpdate) -> (Option<usize>, PageReply) {
    let RibUpdate::QueryVpnBestPage { after, reply } = question else {
        panic!("expected a page question")
    };
    (after, reply)
}
type PageReply = tokio::sync::oneshot::Sender<(Vec<VpnRibRoute>, Option<usize>)>;

fn key_question(question: RibUpdate, n: u8) -> tokio::sync::oneshot::Sender<Vec<VpnRibRoute>> {
    let RibUpdate::QueryVpnBest { keys, reply } = question else {
        panic!("expected a key question")
    };
    assert_eq!(keys, [row(n).nlri.key()]);
    reply
}

#[tokio::test(start_paused = true)]
async fn a_late_rib_answer_keeps_the_owner_and_the_feed_position() {
    let (rib, mut requests) = mpsc::channel(1);
    let (events, rx) = broadcast::channel(4);
    let dir = tempfile::tempdir().unwrap();
    let mut host = MockHost::new(&dir);
    let plan = fixture();
    let start = Imports::start_with(&plan, &rib, &mut host);
    let mut imports = tokio::time::timeout(Duration::from_secs(60), start)
        .await
        .expect("unbounded wait")
        .unwrap()
        .unwrap();
    let Ok(RibUpdate::SubscribeVpnChanges { reply }) = requests.try_recv() else {
        panic!("expected the subscription")
    };
    reply.send(rx).unwrap();

    // Both pages late: the cursor moves once per answer.
    let (after, reply) =
        page_question(late_turn(&mut imports, Vec::new(), &rib, &mut requests).await);
    assert_eq!(after, None);
    reply.send((vec![row(1)], Some(7))).unwrap();
    answered_turn(&mut imports, &rib).await;
    let (after, reply) =
        page_question(late_turn(&mut imports, Vec::new(), &rib, &mut requests).await);
    assert_eq!(after, Some(7));
    reply.send((Vec::new(), None)).unwrap();
    answered_turn(&mut imports, &rib).await;

    // A change during the late selection read is not lost.
    let reply = key_question(
        late_turn(&mut imports, Vec::new(), &rib, &mut requests).await,
        1,
    );
    events.send(row(2).nlri.key()).unwrap();
    assert_eq!(imports.feed.next().await.unwrap(), []);
    reply.send(vec![row(1)]).unwrap();
    answered_turn(&mut imports, &rib).await;
    assert_eq!(imports.tables[&10].counts.imported_routes, 1);

    // Full queue, then a late answer: the key is asked once.
    let keys = imports.feed.next().await.unwrap();
    assert_eq!(keys, [row(2).nlri.key()]);
    let (reply, _other) = tokio::sync::oneshot::channel();
    rib.try_send(RibUpdate::SubscribeVpnChanges { reply })
        .unwrap();
    let other = late_turn(&mut imports, keys, &rib, &mut requests).await;
    assert!(matches!(other, RibUpdate::SubscribeVpnChanges { .. }));
    let reply = key_question(
        late_turn(&mut imports, Vec::new(), &rib, &mut requests).await,
        2,
    );
    reply.send(vec![row(2)]).unwrap();
    answered_turn(&mut imports, &rib).await;
    assert_eq!(imports.tables[&10].counts.imported_routes, 2);
}

#[tokio::test(start_paused = true)]
async fn a_new_walk_drops_a_late_answer_and_still_retires_its_route() {
    let (rib, routes, _, changes) = fake_rib();
    routes.lock().unwrap().push(row(1));
    let dir = tempfile::tempdir().unwrap();
    let mut imports = Imports::start_with(&fixture(), &rib, &mut MockHost::new(&dir))
        .await
        .unwrap()
        .unwrap();
    settle(&mut imports, &rib).await;
    assert_eq!(imports.tables[&10].counts.imported_routes, 1);

    let (slow, mut requests) = mpsc::channel(4);
    for walk in [false, true] {
        changes.send(row(1).nlri.key()).unwrap();
        let keys = imports.feed.next().await.unwrap();
        let reply = key_question(late_turn(&mut imports, keys, &slow, &mut requests).await, 1);
        if walk {
            // The old answer still has the route, the RIB no longer does.
            imports.feed.rewalk();
            assert!(reply.send(vec![row(1)]).is_err(), "answer still awaited");
            routes.lock().unwrap().clear();
            settle(&mut imports, &rib).await;
            assert_eq!(imports.tables[&10].counts.imported_routes, 0);
        } else {
            // The last table of the destination goes while its read is open.
            imports.feed.prune_tables(&BTreeSet::new());
            reply.send(vec![row(1)]).unwrap();
            answered_turn(&mut imports, &rib).await;
            assert_eq!(imports.tables[&10].counts.imported_routes, 1);
        }
    }
}

#[test]
fn an_incomplete_import_slot_is_free_and_keeps_the_complete_ones() {
    let dir = tempfile::tempdir().unwrap();
    let receipts = Receipts::new(crate::srv6_edge::tests::directory(&dir)).unwrap();
    let path = dir.path().join(receipts.encap_name(10));
    let row = Route::encap(
        [10, 0, 1, 0].into(),
        24,
        10,
        service(),
        Mode::EncapRed,
        2,
        SID_METRIC,
    );
    for complete in [0, 1] {
        for torn in [0, 1, 31] {
            let _ = std::fs::remove_file(&path);
            let mut book = EncapBook::open(&receipts, 10, 3).unwrap();
            if complete == 1 {
                book.reserve(row, 3).unwrap();
            }
            drop(book);
            std::fs::OpenOptions::new()
                .write(true)
                .open(&path)
                .unwrap()
                .set_len(complete * 32 + torn)
                .unwrap();
            let book = EncapBook::open_existing(&receipts, 10, 3).unwrap().unwrap();
            assert_eq!(book.has_slots(), complete == 1, "{torn}");
            assert_eq!(book.matches_any(&[row]).unwrap(), complete == 1, "{torn}");
            assert_eq!(std::fs::metadata(&path).unwrap().len(), complete * 32);
        }
    }
}

#[tokio::test]
async fn a_stuck_import_removal_stays_paused_and_lets_other_edits_through() {
    // Blue leaves the plan, or only its imports are switched off.
    for remove in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (rib, _, _, _) = fake_rib();
        let old = make_plan("\"65001:11\"", "\"65001:12\"", false, false);
        let mut next = make_plan("\"65001:99\"", "", false, false);
        next.vrfs[0].rd = old.vrfs[1].rd;
        next.vrfs[1].rd = old.vrfs[0].rd;
        if remove {
            next.vrfs.pop();
        }
        let next = std::sync::Arc::new(next);
        let kernel = Linux::connect(&directory(&dir)).await.unwrap();
        let held = dir.path().join("held");
        drop(EncapBook::open(&kernel.receipts, 11, 3).unwrap());
        std::fs::hard_link(dir.path().join(kernel.receipts.encap_name(11)), &held).unwrap();
        let vrfs = Vrf::resolve(old.clone());
        let mut active = Active::new(kernel, vrfs, std::sync::Arc::new(old.clone()), &rib)
            .await
            .unwrap();
        let stop = CancellationToken::new();
        for _ in 0..2 {
            let error = active.change(&next, &rib, &stop).await.unwrap_err();
            assert!(error.contains("table 11"), "{error}");
            active.probe(&rib, &stop, Some(&next)).await.unwrap();
            let imports = active.imports.as_ref().unwrap();
            assert!(!imports.tables[&10].draining, "remove {remove}");
            assert!(imports.tables[&11].draining, "remove {remove}");
            assert_eq!(imports.tables[&11].index, 1);
            assert_eq!(
                imports.import_key.targets[&10],
                next.vrfs[0].import_route_targets
            );
            assert_eq!(Some(active.vrfs[0].rd), next.vrfs[0].rd);
        }
        // An undo resumes the table in place.
        let old = std::sync::Arc::new(old);
        active.change(&old, &rib, &stop).await.unwrap();
        active.probe(&rib, &stop, None).await.unwrap();
        assert!(!active.imports.as_ref().unwrap().tables[&11].draining);
        active.change(&next, &rib, &stop).await.unwrap_err();
        std::fs::remove_file(held).unwrap();
        active.change(&next, &rib, &stop).await.unwrap();
        let imports = active.imports.as_ref().unwrap();
        assert_eq!(imports.tables.keys().collect::<Vec<_>>(), [&10]);
        assert_eq!(active.vrfs.len(), next.vrfs.len());
    }
}

#[test]
fn first_interrupted_source_check_preserves_only_matching_recovered_tunnels() {
    let vrf = Vrf::resolve(fixture()).remove(0);
    let mut table = Table::new(0, 10, Mode::EncapRed);
    let row = Route::encap(
        [10, 0, 1, 0].into(),
        24,
        10,
        service(),
        Mode::EncapRed,
        2,
        SID_METRIC,
    );
    table.adopt(row, 0, 3);
    table.replay = Some(Instant::now() + REPLAY);
    let interrupted = Err(DataplaneError::Unconfirmed(
        "interrupted source dump".into(),
    ));
    assert!(table.check_source((2, 3), interrupted).is_some());
    let old = prefix(1);
    assert_eq!(table.desired(&vrf, old), Ok(Some((row, 3))));
    table.select(old, Some(service()), vec![]);
    table.select(prefix(2), Some(service()), vec![]);
    table.endpoints.get_mut(&service()).unwrap().path = Some(SidPath::Underlay);
    assert_eq!(table.desired(&vrf, old), Ok(Some((row, 3))));
    assert_eq!(table.desired(&vrf, prefix(2)), Err("source_unavailable"));
    table.check_source(
        (2, 3),
        Err(DataplaneError::InvalidArgument("wrong source".into())),
    );
    assert_eq!(table.desired(&vrf, old), Err("source_unavailable"));
}

#[tokio::test]
async fn drain_fails_while_a_first_add_is_unanswered() {
    let dir = tempfile::tempdir().unwrap();
    let vrf = Vrf::resolve(fixture()).remove(0);
    let mut host = MockHost::new(&dir);
    let mut table = Table::new(0, 10, Mode::EncapRed);
    bind(&mut table, &host.kernel.receipts, 3);
    table.select(prefix(1), Some(service()), vec![]);
    host.kernel.silent = Some(true);
    table.queue_page();
    table.flush(&mut host.kernel, Some(&vrf), None).await;
    assert_eq!(table.unanswered.len(), 1);
    assert_eq!(table.counts.installed_routes, 0);
    assert_eq!(host.kernel.rows.len(), 1);
    host.kernel.unreadable = true;
    let mut tables = BTreeMap::from([(10, table)]);
    let error = drain_with(&mut tables, &mut host, &[]).await.unwrap_err();
    assert!(error.contains("table 10"), "{error}");
    let table = &tables[&10];
    assert_eq!(table.unanswered.len(), 1);
    assert!(table.book.is_some());
    assert!(table.book.as_ref().unwrap().has_slots());
    assert_eq!(host.kernel.rows.len(), 1);
    assert!(table.entries.contains_key(&prefix(1)));
    host.kernel.unreadable = false;
    drain_with(&mut tables, &mut host, &[]).await.unwrap();
    assert_eq!(tables[&10].unanswered.len(), 0);
    assert_eq!(tables[&10].counts.installed_routes, 0);
    assert_eq!(host.kernel.rows, []);
}

#[tokio::test]
async fn a_slow_sync_leaves_time_for_the_writes_behind_it() {
    let dir = tempfile::tempdir().unwrap();
    let vrf = Vrf::resolve(fixture()).remove(0);
    let mut io = MockIo::new(&dir);
    let mut table = Table::new(0, 10, Mode::EncapRed);
    bind(&mut table, &io.receipts, 3);
    table.select(prefix(1), Some(service()), vec![]);
    table.book.as_mut().unwrap().slow = READ_BUDGET;
    table.queue_page();
    table.flush(&mut io, Some(&vrf), None).await;
    assert_eq!(io.rows.len(), 1);
    assert_eq!(table.counts.installed_routes, 1);
}

#[tokio::test(start_paused = true)]
async fn a_planned_stop_removes_a_page_that_takes_longer_than_one_turn() {
    let dir = tempfile::tempdir().unwrap();
    let vrf = Vrf::resolve(fixture()).remove(0);
    let mut host = MockHost::new(&dir);
    let mut table = Table::new(0, 10, Mode::EncapRed);
    bind(&mut table, &host.kernel.receipts, 3);
    for n in 1..=8 {
        table.select(prefix(n), Some(service()), vec![]);
    }
    flush_table(&mut table, &mut host.kernel, &vrf).await;
    assert_eq!(host.kernel.rows.len(), 8);
    host.kernel.read_time = Duration::from_millis(300);
    let mut tables = BTreeMap::from([(10, table)]);
    drain_with(&mut tables, &mut host, &[]).await.unwrap();
    assert_eq!(host.kernel.rows, []);
    assert_eq!(tables[&10].counts.installed_routes, 0);
}

// One owner turn: read the rules, probe every SID, then write.
async fn turn(t: &mut Table, io: &mut MockIo, vrf: &Vrf) {
    let world = io.world.as_mut().unwrap();
    world.known_rules.clone_from(&world.rules);
    t.set_underlay(world.rules.clone());
    t.schedule_retry();
    t.promote_retries();
    t.probe = Some(Unbounded);
    let stop = tokio_util::sync::CancellationToken::new();
    t.probe_page(io, vrf.next_hop, &stop).await;
    flush_table(t, io, vrf).await;
}

// Imports that cover the SIDs of each other, VRF routes, rules, the underlay,
// unanswered lookups and writes, and crashes change in a random order. The
// result depends only on the last state, and it does not move any more.
#[tokio::test]
#[expect(
    clippy::too_many_lines,
    reason = "one random history with its expected result"
)]
async fn hidden_sids_settle_the_same_way_in_every_order() {
    let vrf = Vrf::resolve(fixture()).remove(0);
    let v6 = |net: &str, len| VpnPrefix::v6(net.parse().unwrap(), len).unwrap();
    let range = |net: &str, len| v6_range(net.parse().unwrap(), len);
    let sids: Vec<Ipv6Addr> = ["fd00:2::1", "fd00:2::2", "fd00:3::1"]
        .map(|sid| sid.parse().unwrap())
        .to_vec();
    let prefixes = [
        prefix(1),
        prefix(2),
        v6("::", 0),
        v6("fd00:2::", 32),
        v6("fd00:2::1", 128),
        v6("fd00:3::", 32),
        v6("2001:db8:1::", 48),
    ];
    for seed in 1..=60u64 {
        let mut state = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15);
        let mut pick = |n: usize| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            usize::try_from(state >> 33).unwrap() % n
        };
        let dir = tempfile::tempdir().unwrap();
        let mut host = MockHost::new(&dir);
        host.kernel.world = Some(World {
            main: sids.iter().copied().collect(),
            ..World::default()
        });
        let mut t = Table::new(0, 10, Mode::EncapRed);
        bind(&mut t, &host.kernel.receipts, 3);
        let mut wanted = BTreeMap::new();
        for _ in 0..30 {
            let io = &mut host.kernel;
            let world = io.world.as_mut().unwrap();
            match pick(12) {
                0..=3 => {
                    let p = prefixes[pick(prefixes.len())];
                    let sid = sids.get(pick(sids.len() + 1)).copied();
                    t.select(p, sid, vec![]);
                    match sid {
                        Some(sid) => wanted.insert(p, sid),
                        None => wanted.remove(&p),
                    };
                }
                4 => {
                    let sid = sids[pick(sids.len())];
                    if !world.main.remove(&sid) {
                        world.main.insert(sid);
                    }
                }
                5 => {
                    world.rules = [
                        vec![],
                        vec![range("fd00:2::", 32)],
                        vec![range("fd00:2::1", 128), range("fd00:3::", 32)],
                        vec![range("::", 0)],
                    ][pick(4)]
                    .clone();
                }
                6 => {
                    world.vrf = [
                        vec![],
                        vec![range("fd00:2::", 32)],
                        vec![range("fd00:2::2", 128)],
                        vec![range("::", 0)],
                    ][pick(4)]
                    .clone();
                }
                7 => io.lookup_fails = !io.lookup_fails,
                8 => io.silent = [Some(false), Some(true)][pick(2)],
                9 if io.silent.is_none() => {
                    // A crash. The routes come back in another order.
                    t = Table::new(0, 10, Mode::EncapRed);
                    let mut book = EncapBook::open(&host.kernel.receipts, 10, 3).unwrap();
                    let rows = host.kernel.rows.clone();
                    for (row, slot) in book
                        .recover(rows.into_iter(), false, &mut host)
                        .await
                        .unwrap()
                    {
                        t.adopt(row, slot, 3);
                    }
                    t.book = Some(book);
                    t.set_binding(Some((2, 3)), Some(true));
                    t.replay = Some(Instant::now() + REPLAY);
                    let mut left: Vec<_> = wanted.iter().map(|(&p, &sid)| (p, sid)).collect();
                    while !left.is_empty() {
                        let (p, sid) = left.swap_remove(pick(left.len()));
                        t.select(p, Some(sid), vec![]);
                        if pick(3) == 0 {
                            turn(&mut t, &mut host.kernel, &vrf).await;
                        }
                    }
                    t.replay = None;
                    t.sweep();
                }
                _ => turn(&mut t, io, &vrf).await,
            }
        }
        let io = &mut host.kernel;
        io.lookup_fails = false;
        io.silent = None;
        for _ in 0..4 {
            turn(&mut t, io, &vrf).await;
        }
        let world = io.world.clone().unwrap();
        let expected: BTreeSet<_> = wanted
            .iter()
            .filter(|&(p, &sid)| {
                let (prefix, len) = match *p {
                    VpnPrefix::V4 { addr, len } => (IpAddr::V4(addr), len),
                    VpnPrefix::V6 { addr, len } => (IpAddr::V6(addr), len),
                };
                world.path(&[], sid) == SidPath::Underlay
                    && !wanted.values().any(|&used| {
                        world.main.contains(&used)
                            && hides(prefix, len, used)
                            && !holds(&world.rules, used)
                    })
            })
            .map(|(&p, _)| p)
            .collect();
        let installed: BTreeSet<_> = t
            .entries
            .iter()
            .filter(|(_, entry)| entry.installed.is_some())
            .map(|(&p, _)| p)
            .collect();
        assert_eq!(installed, expected, "seed {seed}: {wanted:?} {world:?}");
        assert_eq!(io.rows.len(), expected.len(), "seed {seed}");
        let writes = io.log.len();
        for _ in 0..3 {
            turn(&mut t, io, &vrf).await;
        }
        assert_eq!(io.log.len(), writes, "seed {seed}: routes come and go");
    }
}

// One neighbor sends a route whose SID nobody can reach. It must not push out
// another import that happens to cover that SID.
#[tokio::test]
async fn a_route_with_an_unreachable_sid_leaves_covering_imports_alone() {
    let dir = tempfile::tempdir().unwrap();
    let mut io = MockIo::new(&dir);
    let vrf = Vrf::resolve(fixture()).remove(0);
    let mut t = Table::new(0, 10, Mode::EncapRed);
    bind(&mut t, &io.receipts, 3);
    let bad: Ipv6Addr = "2001:db8:1::5".parse().unwrap();
    io.world = Some(World {
        main: BTreeSet::from([service()]),
        ..World::default()
    });
    let good = VpnPrefix::v6("2001:db8:1::".parse().unwrap(), 48).unwrap();
    t.select(good, Some(service()), vec![]);
    turn(&mut t, &mut io, &vrf).await;
    for n in [1, 2] {
        t.select(prefix(n), Some(bad), vec![]);
        turn(&mut t, &mut io, &vrf).await;
        assert_eq!(t.entries[&prefix(n)].waiting, Some("sid_unreachable"));
        assert_eq!(t.entries[&good].waiting, None);
    }
    assert_eq!(io.log, ["add"]);
    // Once it is reachable, the covering import gives way.
    io.world.as_mut().unwrap().main.insert(bad);
    for _ in 0..3 {
        turn(&mut t, &mut io, &vrf).await;
    }
    assert_eq!(t.entries[&good].waiting, Some("sid_hidden_by_vrf"));
    assert_eq!(t.counts.installed_routes, 2);
}

// One import has a SID of another router, one a SID under the next locator
// and one a SID under the first locator.
#[tokio::test(start_paused = true)]
async fn imports_keep_forwarding_through_a_complete_locator_change() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let local_rib = lab.rib();
    let (rib, routes, _pages, _changes) = fake_rib();
    let at = |site: u8| {
        let mut plan = fixture_at(site);
        plan.vrfs.truncate(1);
        plan
    };
    let (first, second) = (at(1), at(2));
    let with_sid = |n: u8, sid: &str| {
        let mut route = row_with(n, "65001:100", "65001:11");
        let (attr, label) = PathAttribute::srv6_l3_service(
            sid.parse().unwrap(),
            20,
            Srv6SidStructure::with_transposition(32, 16, 16, 0, 16, 48),
        )
        .unwrap();
        route.nlri.labels = vec![label];
        let mut attributes = route.attributes.to_vec();
        *attributes.last_mut().unwrap() = attr;
        route.attributes = AttrSet::new(attributes);
        route
    };
    *routes.lock().unwrap() = vec![
        row_with(1, "65001:100", "65001:11"),
        with_sid(2, "fd00:1:2:99::"),
        with_sid(3, "fd00:1:1:99::"),
    ];
    let mut host = MockHost::new(&dir);
    let mut vrf = Vrf::resolve(first.clone()).remove(0);
    step(&mut vrf, &mut lab, &local_rib).await;
    let mut current = Imports::start_with(&first, &rib, &mut host).await.unwrap();
    let table = current.as_mut().unwrap().tables.get_mut(&10).unwrap();
    bind(table, &host.kernel.receipts, lab.vrf_index);
    let obstacle = Route::local(
        second.vrfs[0].sids.dt46.unwrap(),
        rustbgpd_evpn_linux::linux::srv6::Behavior::Dt4,
        90,
        7,
        SID_METRIC,
    );
    let (mut ready, mut imported) = (Vec::new(), Vec::new());
    // Before the edit, blocked, with both sets, with the new set only.
    for phase in 0..4 {
        match phase {
            1 => {
                lab.rows.push(obstacle);
                vrf.retarget(Vrf::resolve(second.clone()).remove(0));
            }
            2 => lab.rows.retain(|row| *row != obstacle),
            3 => tokio::time::advance(std::time::Duration::from_secs(10)).await,
            _ => (),
        }
        step(&mut vrf, &mut lab, &local_rib).await;
        ready.push(vrf.status.ready);
        let plan = if phase == 0 { &first } else { &second };
        let plan = with_owned_locators(plan, std::iter::once(&vrf)).into_owned();
        Imports::reconfigure_with(&mut current, &plan, &rib, &mut host, None, &[])
            .await
            .unwrap();
        settle(current.as_mut().unwrap(), &rib).await;
        let table = current.as_mut().unwrap().tables.get_mut(&10).unwrap();
        flush_table(table, &mut host.kernel, &vrf).await;
        let mut now: Vec<_> = host
            .kernel
            .rows
            .iter()
            .filter_map(|row| match row {
                Route::Encap {
                    prefix: IpAddr::V4(addr),
                    ..
                } => Some(addr.octets()[2]),
                _ => None,
            })
            .collect();
        now.sort_unstable();
        imported.push(now);
    }
    assert_eq!(ready, [true, false, true, true]);
    assert_eq!(imported, [vec![1, 2], vec![1], vec![1], vec![1, 3]]);
    // The tunnel to the other router was written once.
    assert_eq!(host.kernel.log, ["add", "add", "delete", "add"]);
}

// The old locator counts as ours until its SIDs have gone. Then the owner
// admits routes with a SID under it, without another edit.
#[tokio::test(start_paused = true)]
async fn the_owner_releases_an_old_locator_after_the_grace_time() {
    let dir = tempfile::tempdir().unwrap();
    let mut lab = Lab::new(&dir);
    let local_rib = lab.rib();
    let (rib, _routes, _pages, _changes) = fake_rib();
    let at = |site: u8| {
        let mut plan = fixture_at(site);
        plan.vrfs.truncate(1);
        Arc::new(plan)
    };
    let (first, second) = (at(1), at(2));
    let mut vrf = Vrf::resolve((*first).clone()).remove(0);
    step(&mut vrf, &mut lab, &local_rib).await;
    let kernel = Linux::connect(&directory(&dir)).await.unwrap();
    let mut active = Active::new(kernel, vec![vrf], first.clone(), &rib)
        .await
        .unwrap();
    let stop = CancellationToken::new();
    active.change(&second, &rib, &stop).await.unwrap();
    step(&mut active.vrfs[0], &mut lab, &local_rib).await;
    let ours = |active: &Active| active.imports.as_ref().unwrap().import_key.locators.clone();
    let [old, new] = [&first, &second].map(|plan| plan.locators[0].prefix);
    assert_eq!(ours(&active), [old, new]);
    tokio::time::advance(std::time::Duration::from_secs(11)).await;
    let _sid_events = active.control_sid_events();
    active.probe(&rib, &stop, None).await.unwrap();
    assert_eq!(ours(&active), [new], "{}", active.vrfs[0].status.reason);
}

// Red has a stuck former SID under the first locator and publishes under the
// second. Once those SIDs are gone, routes under the second can be imported,
// whether red gets a new device and locator or leaves.
#[tokio::test(start_paused = true)]
async fn a_drained_locator_is_released_while_a_former_sid_is_stuck() {
    for leaves in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let mut lab = Lab::new(&dir);
        let local_rib = lab.rib();
        let (rib, _routes, _pages, _changes) = fake_rib();
        // Blue has its own locator throughout.
        let other = fixture_at(4);
        let at = |site: u8| {
            let mut plan = fixture_at(site);
            let mut own = other.locators[0].clone();
            own.name = "other".into();
            plan.vrfs[1].locator = Some(own.name.clone());
            plan.vrfs[1].sids = other.vrfs[1].sids;
            plan.vrfs[1].import_route_targets = plan.vrfs[0].import_route_targets.clone();
            plan.locators.push(own);
            plan
        };
        let (first, second, mut next) = (at(1), at(2), at(3));
        next.vrfs[0].device = "other".into();
        if leaves {
            next.vrfs.remove(0);
            next.locators.remove(0);
        }
        let mut red = Vrf::resolve(first.clone()).remove(0);
        step(&mut red, &mut lab, &local_rib).await;
        let (sid, behavior) = red.services[0];
        let blue = Vrf::resolve(first.clone()).remove(1);
        let kernel = Linux::connect(&directory(&dir)).await.unwrap();
        let name = kernel.receipts.sid_name(sid, behavior, 10);
        let mut active = Active::new(kernel, vec![red, blue], Arc::new(first.clone()), &rib)
            .await
            .unwrap();
        let stop = CancellationToken::new();
        active
            .change(&Arc::new(second.clone()), &rib, &stop)
            .await
            .unwrap();
        step(&mut active.vrfs[0], &mut lab, &local_rib).await;
        std::fs::hard_link(dir.path().join(name), dir.path().join("held")).unwrap();
        tokio::time::advance(std::time::Duration::from_secs(11)).await;
        step(&mut active.vrfs[0], &mut lab, &local_rib).await;
        assert!(active.vrfs[0].status.reason.contains("former SID"));
        let next = Arc::new(next);
        // The local RIB of this test answers only VPN commands.
        for _ in 0..2 {
            let result = active.change(&next, &local_rib, &stop).await;
            assert_eq!(result.is_err(), leaves, "{result:?}");
            let ours = &active.imports.as_ref().unwrap().import_key.locators;
            let has = |plan: &ResolvedSrv6| ours.contains(&plan.locators[0].prefix);
            assert!(has(&first) && has(&next));
            assert!(!has(&second), "{ours:?}");
        }
    }
}

// Red leaves, but its import receipt is stuck. Blue joins under a new locator
// with the same name. Only red still has a SID under the old one.
#[tokio::test]
async fn a_stuck_removal_keeps_its_locator_when_another_gets_its_name() {
    let dir = tempfile::tempdir().unwrap();
    let (rib, _, _, _) = fake_rib();
    let mut first = make_plan("\"65001:11\"", "\"65001:12\"", false, false);
    let mut next = first.clone();
    first.vrfs.truncate(1);
    let first = Arc::new(first);
    let site = fixture_at(2);
    next.locators.clone_from(&site.locators);
    next.vrfs.remove(0);
    next.vrfs[0].sids = site.vrfs[1].sids;
    let [old, new] = [&first, &next].map(|plan| plan.locators[0].prefix);
    let kernel = Linux::connect(&directory(&dir)).await.unwrap();
    let held = dir.path().join("held");
    drop(EncapBook::open(&kernel.receipts, 10, 3).unwrap());
    std::fs::hard_link(dir.path().join(kernel.receipts.encap_name(10)), &held).unwrap();
    let vrfs = Vrf::resolve((*first).clone());
    let mut active = Active::new(kernel, vrfs, first, &rib).await.unwrap();
    let stop = CancellationToken::new();
    for name in ["blue", "green", "gray"] {
        next.vrfs[0].name = name.into();
        let next = Arc::new(next.clone());
        let error = active.change(&next, &rib, &stop).await.unwrap_err();
        assert!(error.contains("table 10"), "{error}");
        assert_eq!(active.vrfs[0].status.name, name);
        let imports = active.imports.as_ref().unwrap();
        assert!(imports.import_key.locators.contains(&old));
        assert!(imports.import_key.locators.contains(&new));
        assert_eq!(active.vrfs.len(), 2);
    }
    std::fs::remove_file(held).unwrap();
    active.change(&Arc::new(next), &rib, &stop).await.unwrap();
    assert_eq!(active.vrfs.len(), 1);
}

// Run in the netns test container with `EVPN_LINUX_NETNS=1`.
#[test]
fn netns_locator_change_keeps_imports_and_announcements() {
    in_netns("srv6_edge::imports::tests::netns_locator_change_inner");
}

// One local prefix and one import, through a change, an undo within the
// grace time, and a new VRF interface while another change is blocked.
#[tokio::test]
#[ignore = "invoked by netns_locator_change_keeps_imports_and_announcements inside its namespace"]
#[expect(clippy::too_many_lines, reason = "one history in one namespace")]
async fn netns_locator_change_inner() {
    use rustbgpd_evpn_linux::linux::srv6::LocalState::{Exact, Missing};
    const SECOND: std::time::Duration = std::time::Duration::from_secs(1);
    const LOCAL: &str = "ip link add lan type dummy
        ip link set lan master red
        ip link set lan up
        ip addr add 192.0.2.1/24 dev lan";
    ip(NETNS_RED);
    ip("ip -6 route add fd00:2:2::/48 via fd00:111::2 dev uplink");
    ip(LOCAL);
    let at = |site: u8| {
        let mut plan = fixture_at(site);
        plan.vrfs.truncate(1);
        Arc::new(plan)
    };
    let sid = |site: u8| at(site).vrfs[0].sids.dt46.unwrap();
    let dir = tempfile::tempdir().unwrap();
    let pinned = directory(&dir);
    let mut kernel = super::super::Linux::connect(&pinned).await.unwrap();
    let (rib, mut commands) = mpsc::channel(8);
    let announced = Arc::new(Mutex::new(Vec::new()));
    let log = Arc::clone(&announced);
    tokio::spawn(async move {
        let (changes, _) = broadcast::channel(8);
        while let Some(command) = commands.recv().await {
            match command {
                RibUpdate::SubscribeVpnChanges { reply } => drop(reply.send(changes.subscribe())),
                RibUpdate::QueryVpnBestPage { reply, .. } => {
                    drop(reply.send((vec![row(1)], None)));
                }
                RibUpdate::QueryVpnBest { keys, reply } => {
                    let known = keys.contains(&row(1).nlri.key());
                    drop(reply.send(known.then(|| row(1)).into_iter().collect()));
                }
                RibUpdate::InjectVpn { route, reply } => {
                    log.lock().unwrap().push(Some(route.sid));
                    drop(reply.send(Ok(())));
                }
                RibUpdate::WithdrawVpn { reply, .. } => {
                    log.lock().unwrap().push(None);
                    drop(reply.send(Ok(())));
                }
                _ => panic!("unexpected RIB command"),
            }
        }
    });
    let (plans, watched) = tokio::sync::watch::channel(at(1));
    let mut owner = super::super::spawn(watched, false, &forwarding(), &rib, &pinned);
    // Wait for the SID and for readiness with the import in place.
    let mut reach = async |site: u8, limit: u32| {
        let done = owner.status.wait_for(|rows| {
            rows.iter()
                .any(|v| v.ready && v.installed_routes == 1 && v.sids == [sid(site).to_string()])
        });
        let done = tokio::time::timeout(SECOND * limit, done).await.is_ok();
        assert!(done, "site {site}: {:?}", *owner.status.borrow());
        assert_eq!(announced.lock().unwrap().last(), Some(&Some(sid(site))));
    };
    let mut state = async |site: u8| {
        let dev = std::fs::read_to_string("/sys/class/net/uplink/ifindex").unwrap();
        let dt46 = rustbgpd_evpn_linux::linux::srv6::Behavior::Dt46;
        let route = Route::local(sid(site), dt46, 10, dev.trim().parse().unwrap(), SID_METRIC);
        let imports = kernel.io.encap_snapshot(10).await.unwrap().rows().count();
        (kernel.io.local_state(&route).await.unwrap(), imports)
    };
    reach(1, 20).await;
    plans.send_replace(at(2));
    let changed = Instant::now();
    reach(2, 5).await;
    while state(1).await == (Exact, 1) {
        assert!(changed.elapsed() < SECOND * 20, "the first SID stays");
        tokio::time::sleep(SECOND / 10).await;
    }
    assert!(changed.elapsed() >= SECOND * 10);
    assert_eq!(state(1).await, (Missing, 1));
    assert_eq!(state(2).await, (Exact, 1));
    // An undo does not wait for the grace time.
    plans.send_replace(at(3));
    reach(3, 5).await;
    plans.send_replace(at(2));
    reach(2, 5).await;
    assert_eq!(state(3).await, (Exact, 1));
    assert!(!announced.lock().unwrap().contains(&None));
    // Another route has the next SID. The interface is created again.
    let blocked = format!("blackhole {}/128", sid(4));
    ip(&format!("ip -6 route add {blocked}"));
    plans.send_replace(at(4));
    tokio::time::sleep(SECOND * 13).await;
    assert_eq!(state(2).await, (Exact, 1));
    assert_eq!(announced.lock().unwrap().last(), Some(&Some(sid(2))));
    ip("ip link delete lan; ip link delete red
        ip link add red type vrf table 10; ip link set red up");
    ip(LOCAL);
    tokio::time::sleep(SECOND * 3).await;
    ip(&format!("ip -6 route del {blocked}"));
    reach(4, 60).await;
    drop((reach, state));
    assert!(owner.withdraw().await);
    assert!(owner.cleanup(true).await);
    assert_eq!(
        kernel.io.encap_snapshot(10).await.unwrap().rows().count(),
        0
    );
    for entry in std::fs::read_dir(dir.path()).unwrap() {
        let entry = entry.unwrap();
        assert_eq!(entry.metadata().unwrap().len(), 0, "{entry:?}");
    }
}
