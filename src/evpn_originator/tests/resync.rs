//! Local-host comparison, driven through the whole originator actor.
//!
//! Most tests play the kernel reader by hand, so each one decides what
//! happens between a request and its reply. Tokio's paused clock advances
//! only when every task is idle, so `settle` is not a race.

use super::*;
use rustbgpd_evpn_linux::{
    Dataplane, DataplaneError, InMemoryDataplane, InMemoryHandle, KernelFdbEntry, KernelFdbFlags,
    LocalHostQuery, LocalHostReader,
};
use std::sync::Mutex as StdMutex;
use tokio::sync::{Notify, broadcast};

#[derive(Default)]
struct RibView {
    advertised: BTreeMap<EvpnRouteKey, EvpnRibRoute>,
    /// Injects and withdraws so far.
    writes: usize,
    queries: usize,
    /// Routes every query returns.
    remote: Vec<EvpnRibRoute>,
}

struct Harness {
    originator: EvpnOriginatorHandle,
    rib: Arc<StdMutex<RibView>>,
    paused: watch::Sender<bool>,
    metrics: BgpMetrics,
}

impl Harness {
    fn spawn(
        instances: &Arc<EvpnInstanceTable>,
        observations: mpsc::Receiver<LocalMacObservation>,
        reader: LocalHostReader,
        with_events: bool,
    ) -> Self {
        let rib = Arc::new(StdMutex::new(RibView::default()));
        let view = Arc::clone(&rib);
        let (paused, mut pause) = watch::channel(false);
        let (rib_tx, mut rib_rx) = mpsc::channel(64);
        tokio::spawn(async move {
            let (events, _) = broadcast::channel(16);
            while let Some(update) = rib_rx.recv().await {
                if pause.wait_for(|paused| !paused).await.is_err() {
                    return;
                }
                let mut view = view.lock().unwrap();
                match update {
                    RibUpdate::QueryEvpnRoutes { reply, .. } => {
                        view.queries += 1;
                        let _ = reply.send(view.remote.clone());
                    }
                    RibUpdate::SubscribeEvpnRouteEvents { reply } if with_events => {
                        let _ = reply.send(events.subscribe());
                    }
                    RibUpdate::InjectEvpn { route, reply, .. } => {
                        view.writes += 1;
                        view.advertised.insert(route.key(), route);
                        let _ = reply.send(Ok(()));
                    }
                    RibUpdate::WithdrawEvpn { key, reply, .. } => {
                        view.writes += 1;
                        view.advertised.remove(&key);
                        let _ = reply.send(Ok(()));
                    }
                    _ => {}
                }
            }
        });
        let metrics = BgpMetrics::new();
        let originator = spawn_with_quarantine(
            OriginatorConfig::default(),
            instances,
            rib_tx,
            Some(observations),
            Some(reader),
            metrics.clone(),
            OriginatedLocalMacCounts::default(),
            CancellationToken::new(),
            Arc::new(BTreeMap::new()),
            duplicate_mac_quarantine_tx(),
        )
        .expect("originator spawned");
        Self {
            originator,
            rib,
            paused,
            metrics,
        }
    }

    fn advertised(&self) -> Vec<EvpnRouteKey> {
        self.rib
            .lock()
            .unwrap()
            .advertised
            .keys()
            .copied()
            .collect()
    }

    fn writes(&self) -> usize {
        self.rib.lock().unwrap().writes
    }
}

/// Originator whose kernel reader is the test.
struct ManualReader {
    h: Harness,
    live: mpsc::Sender<LocalMacObservation>,
    queries: mpsc::Receiver<LocalHostQuery>,
    needed: Arc<Notify>,
}

impl ManualReader {
    fn spawn(instances: &Arc<EvpnInstanceTable>) -> Self {
        Self::spawn_with_events(instances, true)
    }

    fn spawn_with_events(instances: &Arc<EvpnInstanceTable>, with_events: bool) -> Self {
        let needed = Arc::new(Notify::new());
        let (reader, queries) = LocalHostReader::channel(Arc::clone(&needed));
        let (live, observations) = mpsc::channel(1024);
        Self {
            h: Harness::spawn(instances, observations, reader, with_events),
            live,
            queries,
            needed,
        }
    }

    /// Next request, and how long it took to come.
    async fn query(&mut self) -> (LocalHostQuery, Duration) {
        let start = tokio::time::Instant::now();
        let query = tokio::time::timeout(Duration::from_mins(5), self.queries.recv())
            .await
            .expect("originator asks for a comparison")
            .expect("originator is running");
        (query, start.elapsed())
    }

    /// Answer the startup read with `hosts` and wait until they are
    /// advertised.
    async fn start_with(&mut self, hosts: &[(u8, u32)]) {
        let (query, _) = self.query().await;
        assert!(query.held.values().all(BTreeMap::is_empty));
        let hosts = hosts.iter().map(|&(m, port)| learned(m, port)).collect();
        query.reply.send(Ok(hosts)).unwrap();
        settle().await;
    }

    async fn live(&self, observation: LocalMacObservation) {
        self.live.send(observation).await.unwrap();
        settle().await;
    }
}

/// Let every task run until it waits for a timer.
async fn settle() {
    tokio::time::sleep(Duration::from_millis(50)).await;
}

fn learned(m: u8, ifindex: u32) -> LocalMacObservation {
    LocalMacObservation::Learned {
        vni: vni(100),
        mac: mac(m),
        ifindex,
    }
}

fn aged(m: u8) -> LocalMacObservation {
    LocalMacObservation::Aged {
        vni: vni(100),
        mac: mac(m),
    }
}

fn key(m: u8) -> EvpnRouteKey {
    macip_key_with(100, m, None)
}

fn many_mac(host: u16) -> MacAddress {
    let [high, low] = host.to_be_bytes();
    MacAddress::new([0x02, 0xe0, 0, 0, high, low])
}

fn add_kernel_host(handle: &InMemoryHandle, mac: MacAddress) {
    let entry = KernelFdbEntry {
        mac,
        vlan: None,
        dst: None,
        nh_id: None,
        protocol: None,
        flags: KernelFdbFlags {
            master: true,
            ..Default::default()
        },
    };
    handle.pre_load_local_fdb(vni(100), 22, entry);
}

/// A host the bridge learned before the daemon started produces no event.
#[tokio::test(start_paused = true)]
async fn originator_advertises_prelearned_local_host_on_startup() {
    let mut dp = InMemoryDataplane::new();
    add_kernel_host(&dp.handle(), mac(0x51));
    let observations = dp.take_local_mac_rx().unwrap();
    let reader = dp.take_local_host_reader().unwrap();
    let h = Harness::spawn(&instance_table(100), observations, reader, true);
    settle().await;
    assert_eq!(h.advertised(), vec![key(0x51)]);
    h.originator.shutdown().await;
}

/// Withdrawals dropped by the full channel must not leave routes behind,
/// and neither must hosts that moved in while it was full.
#[tokio::test(start_paused = true)]
async fn originator_recovers_dropped_withdrawals_after_channel_overflow() {
    let total = 1_200;
    let mut dp = InMemoryDataplane::new();
    let kernel = dp.handle();
    let observations = dp.take_local_mac_rx().unwrap();
    let reader = dp.take_local_host_reader().unwrap();
    let h = Harness::spawn(&instance_table(100), observations, reader, true);
    for host in 0..total {
        let mac = many_mac(host);
        add_kernel_host(&kernel, mac);
        kernel
            .inject_local_mac_observation(LocalMacObservation::Learned {
                vni: vni(100),
                mac,
                ifindex: 22,
            })
            .await;
    }
    settle().await;
    assert_eq!(h.advertised().len(), usize::from(total));

    // Stall the originator in a RIB write while every host goes away.
    h.paused.send_replace(true);
    let mut dropped = 0;
    for host in 0..total {
        let mac = many_mac(host);
        kernel.force_remove_local_fdb(vni(100), None, mac);
        let gone = LocalMacObservation::Aged { vni: vni(100), mac };
        if kernel.try_inject_local_mac_observation(gone).is_err() {
            dropped += 1;
        }
    }
    assert!(dropped > 0, "the burst must overflow the channel");
    add_kernel_host(&kernel, mac(0x51));
    h.paused.send_replace(false);

    tokio::time::sleep(Duration::from_secs(2)).await;
    assert_eq!(
        h.advertised(),
        vec![key(0x51)],
        "{dropped} dropped withdrawals"
    );
    h.originator.shutdown().await;
}

/// A live observation handled while the read was open is newer than the
/// read. The untouched host in the same reply still changes.
#[tokio::test(start_paused = true)]
async fn live_event_during_the_read_wins_over_its_difference() {
    let on_vxlan = LocalMacObservation::ObservedOnVxlanPort {
        vni: vni(100),
        mac: mac(1),
    };
    let cases = [
        // Learned again after the read saw it gone.
        (
            vec![(1, 22), (2, 22)],
            vec![aged(1), learned(1, 22)],
            aged(1),
            true,
        ),
        // Gone after the read saw it.
        (
            vec![(2, 22)],
            vec![learned(1, 22), aged(1)],
            learned(1, 22),
            false,
        ),
        // Moved behind a remote VTEP after the read saw a port move.
        (
            vec![(1, 22), (2, 22)],
            vec![on_vxlan],
            learned(1, 23),
            false,
        ),
    ];
    for (held, events, stale, stays) in cases {
        let mut r = ManualReader::spawn(&instance_table(100));
        r.start_with(&held).await;
        r.needed.notify_one();
        let (query, _) = r.query().await;
        for event in events {
            r.live(event).await;
        }
        query.reply.send(Ok(vec![stale.clone(), aged(2)])).unwrap();
        settle().await;
        let expected = if stays { vec![key(1)] } else { Vec::new() };
        assert_eq!(r.h.advertised(), expected, "stale difference {stale:?}");
        r.h.originator.shutdown().await;
    }
}

/// IP bindings say nothing about the bridge FDB, so they do not protect a
/// host that the read found gone.
#[tokio::test(start_paused = true)]
async fn ip_events_during_the_read_do_not_hide_a_lost_host() {
    let mut r = ManualReader::spawn(&instance_table(100));
    r.start_with(&[(1, 22)]).await;
    r.needed.notify_one();
    let (query, _) = r.query().await;
    let (vni, mac, ip) = (vni(100), mac(1), ipa("192.0.2.1"));
    r.live(LocalMacObservation::IpAdded { vni, mac, ip }).await;
    assert_eq!(
        r.h.advertised(),
        vec![macip_key_with(100, 1, Some("192.0.2.1"))]
    );
    query.reply.send(Ok(vec![aged(1)])).unwrap();
    settle().await;
    assert_eq!(r.h.advertised(), Vec::new());
    r.h.originator.shutdown().await;
}

/// The old reply describes the old bridge, so it must not be applied, and
/// the new bridge is read at once.
#[tokio::test(start_paused = true)]
async fn vni_redefined_during_the_read_discards_the_reply_and_reads_again() {
    let mut r = ManualReader::spawn(&instance_table(100));
    r.start_with(&[(1, 22)]).await;
    r.needed.notify_one();
    let (old, _) = r.query().await;

    let redefined = instance_table_with(evpn_instance(
        65000,
        100,
        777,
        Some("br-new".to_owned()),
        false,
    ));
    assert!(r.h.originator.replace_runtime_model(
        redefined,
        Arc::new(BTreeMap::new()),
        Arc::new(BTreeSet::new()),
    ));
    let (new, waited) = r.query().await;
    assert!(waited < Duration::from_millis(100), "{waited:?}");
    assert_eq!(
        new.instances.get(vni(100)).unwrap().bridge.as_deref(),
        Some("br-new")
    );
    assert!(old.reply.send(Ok(vec![aged(1), learned(2, 22)])).is_err());
    settle().await;
    assert_eq!(r.h.advertised(), vec![macip_key_with(777, 1, None)]);

    new.reply.send(Ok(vec![aged(1), learned(3, 33)])).unwrap();
    settle().await;
    assert_eq!(r.h.advertised(), vec![macip_key_with(777, 3, None)]);
    r.h.originator.shutdown().await;
}

/// A loss during a read may be about a row the read had already passed.
#[tokio::test(start_paused = true)]
async fn loss_during_the_read_causes_another_read() {
    let mut r = ManualReader::spawn(&instance_table(100));
    let (first, _) = r.query().await;
    r.needed.notify_one();
    settle().await;
    first.reply.send(Ok(vec![learned(1, 22)])).unwrap();
    let (second, waited) = r.query().await;
    assert!(waited <= Duration::from_secs(1), "{waited:?}");
    assert!(second.held[&vni(100)].contains_key(&mac(1)));
    second.reply.send(Ok(Vec::new())).unwrap();

    // Without a loss the next read is the periodic one.
    let (_, waited) = r.query().await;
    assert!(waited > Duration::from_secs(55), "{waited:?}");
    r.h.originator.shutdown().await;
}

/// A failed read is no evidence: nothing changes, and it is tried again
/// without a tight loop.
#[tokio::test(start_paused = true)]
async fn failed_read_changes_nothing_and_is_retried_later() {
    let mut r = ManualReader::spawn(&instance_table(100));
    r.start_with(&[(1, 22), (2, 22)]).await;
    let writes = r.h.writes();
    let (failed, _) = r.query().await;
    let error = DataplaneError::Other("dump interrupted".to_owned());
    failed.reply.send(Err(error)).unwrap();
    let (abandoned, waited) = r.query().await;
    assert_eq!(waited.as_secs(), 10);
    drop(abandoned);
    let (healthy, waited) = r.query().await;
    assert_eq!(waited.as_secs(), 10);
    assert_eq!(r.h.advertised(), vec![key(1), key(2)]);
    assert_eq!(r.h.writes(), writes);

    healthy.reply.send(Ok(vec![aged(1)])).unwrap();
    settle().await;
    assert_eq!(r.h.advertised(), vec![key(2)]);
    r.h.originator.shutdown().await;
}

/// The held hosts go to the reader even while their routes are suppressed,
/// so an unchanged kernel gives no difference. A moved host stays
/// suppressed until the quarantine ends.
#[tokio::test(start_paused = true)]
async fn comparison_does_not_end_a_duplicate_mac_quarantine() {
    let mut r = ManualReader::spawn(&instance_table_with(suppress_local_instance(100)));
    r.start_with(&[(1, 22)]).await;
    r.h.rib
        .lock()
        .unwrap()
        .remote
        .push(evpn_macip_route(100, 1, "10.0.0.2", Some(3), false));
    tokio::time::sleep(Duration::from_secs(6)).await;
    r.live(learned(1, 23)).await;
    assert_quarantine_metric(&r.h.metrics, 100, 1, 1);
    assert_eq!(r.h.advertised(), Vec::new());

    r.needed.notify_one();
    let (query, _) = r.query().await;
    assert_eq!(query.held[&vni(100)].get(&mac(1)), Some(&23));
    query.reply.send(Ok(vec![learned(1, 24)])).unwrap();
    settle().await;
    assert_eq!(r.h.advertised(), Vec::new());
    assert_quarantine_metric(&r.h.metrics, 100, 1, 1);
    r.h.originator.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn comparison_on_a_drained_segment_advertises_only_after_undrain() {
    let instances = instance_table(100);
    let mut r = ManualReader::spawn(&instances);
    r.start_with(&[(1, 22)]).await;
    let drained = drained_set_with(drain_test_esi());
    assert!(r.h.originator.replace_runtime_model(
        Arc::clone(&instances),
        drain_test_vni_to_esi(),
        drained,
    ));
    let (query, _) = r.query().await;
    assert!(query.held[&vni(100)].contains_key(&mac(1)));
    query.reply.send(Ok(vec![learned(2, 22)])).unwrap();
    settle().await;
    assert_eq!(r.h.advertised(), Vec::new());

    assert!(r.h.originator.replace_runtime_model(
        instances,
        drain_test_vni_to_esi(),
        Arc::new(BTreeSet::new()),
    ));
    settle().await;
    assert_eq!(r.h.advertised().len(), 2);
    r.h.originator.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn sticky_host_found_by_the_comparison_keeps_its_sticky_flag() {
    let sticky = local_instance(100).with_sticky_macs(BTreeSet::from([mac(1)]));
    let mut r = ManualReader::spawn(&instance_table_with(sticky));
    r.start_with(&[(1, 22)]).await;
    let is_sticky = |h: &Harness| {
        let rib = h.rib.lock().unwrap();
        extract_mac_mobility_full(rib.advertised[&key(1)].attributes.as_slice()).0
    };
    assert!(is_sticky(&r.h));
    let writes = r.h.writes();
    let (query, _) = r.query().await;
    query.reply.send(Ok(Vec::new())).unwrap();
    settle().await;
    assert!(is_sticky(&r.h));
    assert_eq!(r.h.writes(), writes, "an unchanged host sends nothing");
    r.h.originator.shutdown().await;
}

/// Without RIB events a new claim waits for a fresh look at the other
/// owners, as a live one does.
#[tokio::test(start_paused = true)]
async fn poll_only_originator_reads_the_rib_before_applying_differences() {
    let mut r = ManualReader::spawn_with_events(&instance_table(100), false);
    let (query, _) = r.query().await;
    settle().await;
    let queries = r.h.rib.lock().unwrap().queries;
    query.reply.send(Ok(vec![learned(1, 22)])).unwrap();
    settle().await;
    assert_eq!(r.h.advertised(), Vec::new());
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(r.h.rib.lock().unwrap().queries > queries);
    assert_eq!(r.h.advertised(), vec![key(1)]);
    r.h.originator.shutdown().await;
}

/// A learned host can wait for a RIB snapshot. A read that started without
/// it would not notice that it is gone.
#[tokio::test(start_paused = true)]
async fn read_waits_until_deferred_hosts_are_held() {
    let mut r = ManualReader::spawn_with_events(&instance_table(100), false);
    let (startup, _) = r.query().await;
    startup.reply.send(Ok(Vec::new())).unwrap();
    settle().await;
    // Without RIB events, this one waits for the next poll.
    r.live(learned(1, 22)).await;
    assert_eq!(r.h.advertised(), Vec::new());
    r.needed.notify_one();
    let (query, _) = r.query().await;
    assert!(query.held[&vni(100)].contains_key(&mac(1)));
    query.reply.send(Ok(vec![aged(1)])).unwrap();
    tokio::time::sleep(Duration::from_secs(10)).await;
    assert_eq!(r.h.advertised(), Vec::new());
    r.h.originator.shutdown().await;
}

/// A live host picked up together with a reply still needs a fresh look at
/// the other owners.
#[tokio::test(start_paused = true)]
async fn poll_only_live_host_next_to_a_reply_waits_for_the_rib() {
    let mut r = ManualReader::spawn_with_events(&instance_table(100), false);
    let (query, _) = r.query().await;
    settle().await;
    query.reply.send(Ok(Vec::new())).unwrap();
    r.live(learned(1, 22)).await;
    assert_eq!(r.h.advertised(), Vec::new());
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(r.h.advertised(), vec![key(1)]);
    r.h.originator.shutdown().await;
}
