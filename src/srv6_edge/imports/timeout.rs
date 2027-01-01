use super::super::{
    receipt::Receipts,
    tests::{EDGE, directory, plan},
};
use super::*;
use rustbgpd_evpn_linux::linux::srv6::EncapSnapshot;
use tokio_util::sync::CancellationToken;

struct Timeout {
    receipts: Receipts,
    calls: usize,
}

impl write::KernelIo for Timeout {
    fn receipts(&self) -> &Receipts {
        &self.receipts
    }
    async fn encap_state(&mut self, _: &Route) -> Result<EncapState, DataplaneError> {
        self.calls += 1;
        tokio::time::sleep(Duration::from_secs(5)).await;
        Err(DataplaneError::Other("lookup timed out".into()))
    }
    fn encap_snapshot(
        &mut self,
        _: u32,
    ) -> impl Future<Output = Result<EncapSnapshot, DataplaneError>> {
        std::future::ready(Err(DataplaneError::Other(
            "failed proof must not dump".into(),
        )))
    }
    fn encap_add(&mut self, _: &Route) -> impl Future<Output = Result<(), DataplaneError>> {
        std::future::ready(Err(DataplaneError::Other(
            "failed proof must not add".into(),
        )))
    }
    fn encap_replace_confirmed(
        &mut self,
        _: &Route,
        _: &Route,
    ) -> impl Future<Output = Result<(), DataplaneError>> {
        std::future::ready(Err(DataplaneError::Other(
            "failed proof must not replace".into(),
        )))
    }
    fn encap_delete_confirmed(
        &mut self,
        _: &Route,
    ) -> impl Future<Output = Result<(), DataplaneError>> {
        std::future::ready(Err(DataplaneError::Other(
            "failed proof must not delete".into(),
        )))
    }
    fn reachable(&mut self, _: Ipv6Addr) -> impl Future<Output = Result<bool, DataplaneError>> {
        std::future::ready(Err(DataplaneError::Other("no candidate".into())))
    }
}

fn fixture(dir: &tempfile::TempDir, count: u8) -> (Timeout, Table, Vrf) {
    let receipts = Receipts::new(directory(dir)).unwrap();
    let mut book = EncapBook::open(&receipts, 10, 3).unwrap();
    let mut table = Table::new(0, 10, Mode::EncapRed);
    for n in 0..count {
        let row = Route::encap(
            [10, 0, n, 0].into(),
            24,
            10,
            "fd00:2:2:1::".parse().unwrap(),
            Mode::EncapRed,
            2,
            SID_METRIC,
        );
        table.adopt(row, book.reserve(row, 3).unwrap(), 3);
    }
    book.sync().unwrap();
    table.book = Some(book);
    for (&p, entry) in &mut table.entries {
        entry.verify = true;
        table.pending.insert(p);
    }
    (
        Timeout { receipts, calls: 0 },
        table,
        Vrf::resolve(plan(EDGE)).remove(0),
    )
}

#[tokio::test(start_paused = true)]
async fn timed_out_verification_admits_a_feed_page_before_each_retry() {
    let dir = tempfile::tempdir().unwrap();
    let (mut kernel, table, vrf) = fixture(&dir, 1);
    let mut tables = BTreeMap::from([(10, table)]);
    let stop = CancellationToken::new();
    for page in 1..=4 {
        let table = tables.get_mut(&10).unwrap();
        table.flush(&mut kernel, Some(&vrf), Some(&stop)).await;
        assert_eq!(kernel.calls, page);
        assert_eq!(table.retry.len(), 1);
        table.schedule_retry();
        assert_eq!(
            next_page(&tables, std::future::ready(Ok(page)))
                .await
                .unwrap(),
            Some(page)
        );
        tables.get_mut(&10).unwrap().promote_retries();
    }
}

#[tokio::test(start_paused = true)]
async fn stop_during_a_lookup_keeps_every_unprocessed_key_and_reservation() {
    let dir = tempfile::tempdir().unwrap();
    let (mut kernel, mut table, vrf) = fixture(&dir, 8);
    let stop = CancellationToken::new();
    let start = Instant::now();
    let ((), ()) = tokio::join!(table.flush(&mut kernel, Some(&vrf), Some(&stop)), async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        stop.cancel();
    });
    assert!(start.elapsed() < Duration::from_secs(5));
    assert_eq!(kernel.calls, 1);
    assert_eq!(table.pending.len(), 8);
    for entry in table.entries.values() {
        assert!(entry.verify);
        let old = entry.installed.unwrap();
        table
            .book
            .as_ref()
            .unwrap()
            .check(old.slot, old.row, 3)
            .unwrap();
    }
}
