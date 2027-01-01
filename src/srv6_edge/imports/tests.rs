use super::super::{
    receipt::Receipts,
    tests::{EDGE, directory, plan},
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
    plan(&EDGE.replace(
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
        is_llgr_stale: false,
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
        table.endpoints.get_mut(&service()).unwrap().up = Some(false);
        assert_eq!(table.desired(&vrf, p), Err("sid_unreachable"));
        table.endpoints.get_mut(&service()).unwrap().up = Some(true);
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
    table.endpoints.get_mut(&service()).unwrap().up = Some(false);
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
    assert_eq!(book.recover([], true).await.unwrap(), []);
    assert_ne!(book.reserve(route(2), 3).unwrap(), slot);
    book.check(slot, route(1), 3).unwrap();
    drop(book);
    let mut book = EncapBook::open(&receipts, 10, 3).unwrap();
    assert_eq!(
        book.recover([route(1)], false).await.unwrap(),
        [(route(1), slot)]
    );
}

struct MockIo {
    receipts: Receipts,
    rows: Vec<Route>,
    sid_up: bool,
    lookup_fails: bool,
    lookups: usize,
    fail_delete: Option<(u32, IpAddr)>,
    // The next write gets no answer. The value says whether it landed.
    silent: Option<bool>,
    unreadable: bool,
    log: Vec<&'static str>,
}

impl MockIo {
    fn new(dir: &tempfile::TempDir) -> Self {
        Self {
            receipts: Receipts::new(directory(dir)).unwrap(),
            rows: Vec::new(),
            sid_up: true,
            lookup_fails: false,
            lookups: 0,
            fail_delete: None,
            silent: None,
            unreadable: false,
            log: Vec::new(),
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
        self.answer(|io| io.rows.push(*route))
    }
    async fn encap_replace_confirmed(
        &mut self,
        old: &Route,
        new: &Route,
    ) -> Result<(), DataplaneError> {
        tokio::task::yield_now().await;
        self.log.push("replace");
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
    async fn reachable(&mut self, _sid: Ipv6Addr) -> Result<bool, DataplaneError> {
        tokio::task::yield_now().await;
        self.lookups += 1;
        if self.lookup_fails {
            return Err(DataplaneError::Unanswered("timeout".into()));
        }
        Ok(self.sid_up)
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

async fn retry_table(table: &mut Table, io: &mut MockIo, vrf: &Vrf) {
    table.schedule_retry();
    table.promote_retries();
    flush_table(table, io, vrf).await;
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
    t.probe_page(&mut io, &stop).await;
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
    t.endpoints.get_mut(&service()).unwrap().up = None;
    t.sweep();
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!(io.rows.len(), 1);

    io.lookup_fails = false;
    t.probe = Some(Unbounded);
    t.probe_page(&mut io, &stop).await;
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!((io.rows.len(), t.counts.waiting_routes), (4, 0));
    io.sid_up = false;
    t.probe = Some(Unbounded);
    t.probe_page(&mut io, &stop).await;
    flush_table(&mut t, &mut io, &vrf).await;
    assert_eq!(io.rows, []);
    assert_eq!(t.counts.waiting_reasons.get("sid_unreachable"), Some(&4));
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
    let (_events, drift_rx) = broadcast::channel(8);
    let plan = fixture();
    let mut imports = Imports {
        feed: feed::Feed::subscribe(&tx, ImportPolicy::new(plan))
            .await
            .unwrap(),
        drift: drift::Drift::new(drift_rx),
        tables: BTreeMap::from([(10, Table::new(0, 10, Mode::EncapRed))]),
    };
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
    table.endpoints.get_mut(&service()).unwrap().up = Some(true);
    assert_eq!(table.desired(&vrf, old), Ok(Some((row, 3))));
    assert_eq!(table.desired(&vrf, prefix(2)), Err("source_unavailable"));
    table.check_source(
        (2, 3),
        Err(DataplaneError::InvalidArgument("wrong source".into())),
    );
    assert_eq!(table.desired(&vrf, old), Err("source_unavailable"));
}
