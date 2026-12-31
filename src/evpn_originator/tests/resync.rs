//! Local-host comparison, driven through the whole originator actor.
//!
//! The tests play the kernel reader by hand, so each one decides what
//! happens between a request and its reply. Tokio's paused clock advances
//! only when every task is idle, so `settle` is not a race.

use super::*;
use rustbgpd_evpn_linux::{DataplaneError, LocalHostQuery, LocalHostReader};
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
        observations: mpsc::Receiver<impl LiveObservation>,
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
                    RibUpdate::QueryEvpnRemoteMacs { reply } => {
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

/// A host the bridge learned before the daemon started produces no event.
#[tokio::test(start_paused = true)]
async fn originator_advertises_prelearned_local_host_on_startup() {
    let mut r = ManualReader::spawn(&instance_table(100));
    r.start_with(&[(0x51, 22)]).await;
    assert_eq!(r.h.advertised(), vec![key(0x51)]);
    r.h.originator.shutdown().await;
}

/// Withdrawals dropped by the full channel must not leave routes behind,
/// and neither must hosts that moved in while it was full.
#[tokio::test(start_paused = true)]
async fn originator_recovers_dropped_withdrawals_after_channel_overflow() {
    let total = 1_200;
    let vni = vni(100);
    let mut r = ManualReader::spawn(&instance_table(100));
    r.start_with(&[]).await;
    for host in 0..total {
        let (mac, ifindex) = (many_mac(host), 22);
        let learned = LocalMacObservation::Learned { vni, mac, ifindex };
        r.live.send(learned).await.unwrap();
    }
    settle().await;
    assert_eq!(r.h.advertised().len(), usize::from(total));

    // Stall the originator in a RIB write while every host goes away.
    r.h.paused.send_replace(true);
    let mut dropped = 0;
    for host in 0..total {
        let mac = many_mac(host);
        let gone = LocalMacObservation::Aged { vni, mac };
        if r.live.try_send(gone).is_err() {
            dropped += 1;
            r.needed.notify_one();
        }
    }
    assert!(dropped > 0, "the burst must overflow the channel");
    r.h.paused.send_replace(false);

    let (query, waited) = r.query().await;
    assert!(waited <= Duration::from_secs(1), "{waited:?}");
    let mut changes: Vec<_> = query.held[&vni]
        .keys()
        .map(|&mac| LocalMacObservation::Aged { vni, mac })
        .collect();
    assert_eq!(changes.len(), dropped);
    changes.push(learned(0x51, 22));
    query.reply.send(Ok(changes)).unwrap();
    settle().await;
    assert_eq!(r.h.advertised(), vec![key(0x51)]);
    r.h.originator.shutdown().await;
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

async fn replacement_read_after_binding_refusal(publish_first: Option<bool>) {
    let mut r = ManualReader::spawn(&instance_table(100));
    r.start_with(&[]).await;
    let next = instance_table_with(evpn_instance(
        65000,
        100,
        777,
        Some("br-new".to_owned()),
        false,
    ));
    assert!(r.h.originator.replace_runtime_model(
        next,
        Arc::new(BTreeMap::new()),
        Arc::new(BTreeSet::new())
    ));
    let (query, _) = r.query().await;
    assert_eq!(
        query.instances.get(vni(100)).unwrap().bridge.as_deref(),
        Some("br-new")
    );
    let mut start = tokio::time::Instant::now();
    if publish_first == Some(true) {
        r.needed.notify_one();
        // Let the actor consume the notification while the reply is pending.
        settle().await;
    }
    query
        .reply
        .send(Err(DataplaneError::HostBindingPending))
        .unwrap();
    if publish_first == Some(false) {
        settle().await;
        start = tokio::time::Instant::now();
        r.needed.notify_one();
    }
    let (retry, _) = r.query().await;
    assert_eq!(
        start.elapsed(),
        Duration::from_secs(if publish_first.is_some() { 1 } else { 10 })
    );
    retry.reply.send(Ok(vec![learned(3, 33)])).unwrap();
    settle().await;
    assert_eq!(r.h.advertised(), vec![macip_key_with(777, 3, None)]);
    r.h.originator.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn binding_retry_after_inventory_publication() {
    replacement_read_after_binding_refusal(Some(false)).await;
}

#[tokio::test(start_paused = true)]
async fn binding_retry_keeps_publication_before_refusal() {
    replacement_read_after_binding_refusal(Some(true)).await;
}

#[tokio::test(start_paused = true)]
async fn binding_retry_without_publication_waits_ten_seconds() {
    replacement_read_after_binding_refusal(None).await;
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
    // The old host is neither a route nor a known host on the replacement bridge.
    assert!(new.held.values().all(BTreeMap::is_empty));
    assert_eq!(r.h.advertised(), Vec::new());

    new.reply.send(Ok(vec![aged(1), learned(3, 33)])).unwrap();
    settle().await;
    assert_eq!(r.h.advertised(), vec![macip_key_with(777, 3, None)]);
    r.h.originator.shutdown().await;
}

#[tokio::test(start_paused = true)]
async fn replacement_discards_deferred_and_queued_old_bridge_learns() {
    let (reader, mut queries) = LocalHostReader::channel(Arc::default());
    let (live, observations) = mpsc::channel(8);
    let h = Harness::spawn(&instance_table(100), observations, reader, false);
    let event = |name: &str, observation| LocalMacEvent {
        binding: Some(Arc::new(HostBinding {
            bridge: name.to_owned(),
            vlan: None,
        })),
        observation,
    };
    queries
        .recv()
        .await
        .unwrap()
        .reply
        .send(Ok(Vec::new()))
        .unwrap();
    settle().await;
    // The first learn is waiting for a RIB snapshot; the second is still queued.
    live.try_send(event("br100", learned(1, 22))).unwrap();
    settle().await;
    assert_eq!(live.capacity(), 8);
    assert_eq!(h.writes(), 0);
    live.try_send(event("br100", learned(2, 22))).unwrap();
    let next = instance_table_with(evpn_instance(
        65000,
        100,
        777,
        Some("br-new".to_owned()),
        false,
    ));
    assert!(h.originator.replace_runtime_model(
        next,
        Arc::new(BTreeMap::new()),
        Arc::new(BTreeSet::new())
    ));
    let query = tokio::time::timeout(Duration::from_secs(10), queries.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(query.held.values().all(BTreeMap::is_empty));
    // A late age from the previous bridge cannot hide a fresh comparison.
    live.try_send(event("br100", aged(3))).unwrap();
    query.reply.send(Ok(vec![learned(3, 33)])).unwrap();
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(h.writes(), 1, "only the new bridge host may be advertised");
    assert_eq!(h.advertised(), vec![macip_key_with(777, 3, None)]);
    live.try_send(event("br-new", aged(3))).unwrap();
    settle().await;
    assert_eq!(h.advertised(), Vec::new());
    h.originator.shutdown().await;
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

/// Case 1: a host whose MAC and IP were both in the kernel before startup is
/// advertised directly as MAC+IP with a single RIB write (no MAC-only churn).
#[tokio::test(start_paused = true)]
async fn repro_prelearned_host_ip_is_missing_after_startup_comparison() {
    let mut r = ManualReader::spawn(&instance_table(100));
    let (query, _) = r.query().await;
    assert!(query.held_ips.is_empty());
    let (vni, host_mac, ip) = (vni(100), mac(0x51), ipa("192.0.2.10"));
    query
        .reply
        .send(Ok(vec![
            LocalMacObservation::IpAdded {
                vni,
                mac: host_mac,
                ip,
            },
            learned(0x51, 22),
        ]))
        .unwrap();
    settle().await;
    assert_eq!(
        r.h.advertised(),
        vec![macip_key_with(100, 0x51, Some("192.0.2.10"))],
        "pre-learned host IP should be advertised as MAC+IP after startup comparison"
    );
    assert_eq!(
        r.h.rib.lock().unwrap().writes,
        1,
        "startup host with known IP must go straight to MAC+IP in one write"
    );
    r.h.originator.shutdown().await;
}

/// Case 2: when an IP removal event is lost while the MAC stays live on its
/// bridge port, the comparison receives `held_ips` and downgrades the host
/// back to MAC-only.
#[tokio::test(start_paused = true)]
async fn repro_lost_ip_removal_leaves_stale_mac_ip_advertised() {
    let mut r = ManualReader::spawn(&instance_table(100));
    r.start_with(&[(0x51, 22)]).await;
    let (vni, host_mac, ip) = (vni(100), mac(0x51), ipa("192.0.2.10"));
    r.live(LocalMacObservation::IpAdded {
        vni,
        mac: host_mac,
        ip,
    })
    .await;
    assert_eq!(
        r.h.advertised(),
        vec![macip_key_with(100, 0x51, Some("192.0.2.10"))]
    );

    r.needed.notify_one();
    let (query, _) = r.query().await;
    assert_eq!(query.held[&vni].get(&host_mac), Some(&22));
    assert!(
        query
            .held_ips
            .get(&vni)
            .and_then(|m| m.get(&host_mac))
            .is_some_and(|ips| ips.contains(&ip)),
        "comparison query must carry live_mac_ip"
    );
    query
        .reply
        .send(Ok(vec![LocalMacObservation::IpRemoved {
            vni,
            mac: Some(host_mac),
            ip,
        }]))
        .unwrap();
    settle().await;
    assert_eq!(
        r.h.advertised(),
        vec![key(0x51)],
        "lost IP removal should downgrade the host back to MAC-only after comparison"
    );
    r.h.originator.shutdown().await;
}

/// Case 3: a comparison removes a MAC (clearing `live_mac_ip`) and a later
/// comparison finds the MAC and its still-live IP again; `held_ips` is empty
/// after the age, and the host returns directly as MAC+IP.
#[tokio::test(start_paused = true)]
async fn repro_comparison_aged_then_relearned_mac_loses_its_ip() {
    let mut r = ManualReader::spawn(&instance_table(100));
    r.start_with(&[(0x51, 22)]).await;
    let (vni, host_mac, ip) = (vni(100), mac(0x51), ipa("192.0.2.10"));
    r.live(LocalMacObservation::IpAdded {
        vni,
        mac: host_mac,
        ip,
    })
    .await;
    assert_eq!(
        r.h.advertised(),
        vec![macip_key_with(100, 0x51, Some("192.0.2.10"))]
    );

    // First comparison ages the MAC, wiping live_mac_ip and withdrawing MAC+IP.
    r.needed.notify_one();
    let (first, _) = r.query().await;
    first.reply.send(Ok(vec![aged(0x51)])).unwrap();
    settle().await;
    assert_eq!(r.h.advertised(), Vec::new());

    // Second comparison sees held_ips empty for 0x51 and restores MAC+IP directly.
    r.needed.notify_one();
    let (second, _) = r.query().await;
    assert!(
        second
            .held_ips
            .get(&vni)
            .and_then(|m| m.get(&host_mac))
            .is_none()
    );
    second
        .reply
        .send(Ok(vec![
            LocalMacObservation::IpAdded {
                vni,
                mac: host_mac,
                ip,
            },
            learned(0x51, 22),
        ]))
        .unwrap();
    settle().await;
    assert_eq!(
        r.h.advertised(),
        vec![macip_key_with(100, 0x51, Some("192.0.2.10"))],
        "re-learned host should regain its still-live IP binding after comparison"
    );
    r.h.originator.shutdown().await;
}

/// An IP discovered only by startup comparison (never seen as a live event)
/// must withdraw immediately when a live `FAILED`/`DELNEIGH` without a MAC
/// (`mac: None`) arrives, without waiting for the next periodic comparison.
#[tokio::test(start_paused = true)]
async fn compared_ip_then_failed_without_mac_withdraws_at_once() {
    let mut r = ManualReader::spawn(&instance_table(100));
    let (vni, host_mac, ip) = (vni(100), mac(0x51), ipa("192.0.2.10"));
    let (startup, _) = r.query().await;
    startup
        .reply
        .send(Ok(vec![
            LocalMacObservation::IpAdded {
                vni,
                mac: host_mac,
                ip,
            },
            learned(0x51, 22),
        ]))
        .unwrap();
    settle().await;
    assert_eq!(
        r.h.advertised(),
        vec![macip_key_with(100, 0x51, Some("192.0.2.10"))]
    );

    // Live NUD_FAILED without NDA_LLADDR: resolved via originator's ip_owners.
    r.live(LocalMacObservation::IpRemoved { vni, mac: None, ip })
        .await;
    assert_eq!(
        r.h.advertised(),
        vec![key(0x51)],
        "compared IP must downgrade to MAC-only immediately on mac: None removal"
    );
    // No comparison was triggered by the removal.
    assert!(r.queries.try_recv().is_err());
    r.h.originator.shutdown().await;
}

/// Unknown `FAILED` / `DELNEIGH` events without a MAC (such as an ARP scan)
/// must be O(log N) no-ops with zero RIB writes and zero resync triggers.
#[tokio::test(start_paused = true)]
async fn unknown_failed_without_mac_does_not_write_or_resync() {
    let mut r = ManualReader::spawn(&instance_table(100));
    r.start_with(&[(0x51, 22)]).await;
    let writes_before = r.h.rib.lock().unwrap().writes;
    for host in 1..=100u8 {
        r.live(LocalMacObservation::IpRemoved {
            vni: vni(100),
            mac: None,
            ip: IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, host)),
        })
        .await;
    }
    assert_eq!(r.h.rib.lock().unwrap().writes, writes_before);
    assert!(r.queries.try_recv().is_err());
    r.h.originator.shutdown().await;
}

/// An in-place `IpAdded` for a new MAC displaces the previous owner directly
/// in the originator (withdrawing the old MAC+IP, downgrading the old MAC to
/// MAC-only, injecting the new MAC+IP, and recording a duplicate-IP move).
#[tokio::test(start_paused = true)]
async fn in_place_ip_added_rebind_displaces_previous_mac_and_records_move() {
    let mut table = EvpnInstanceTable::new();
    let mut inst = local_instance(100);
    inst.duplicate_ip_detection.enabled = true;
    table.insert(inst).unwrap();
    let mut r = ManualReader::spawn(&Arc::new(table));
    let (vni, old_mac, new_mac, ip) = (vni(100), mac(1), mac(2), ipa("192.0.2.10"));
    let (startup, _) = r.query().await;
    startup
        .reply
        .send(Ok(vec![
            LocalMacObservation::IpAdded {
                vni,
                mac: old_mac,
                ip,
            },
            learned(1, 22),
            learned(2, 22),
        ]))
        .unwrap();
    settle().await;
    assert_eq!(
        r.h.advertised(),
        vec![macip_key_with(100, 1, Some("192.0.2.10")), key(2)]
    );

    // Single live IpAdded for new_mac (no separate IpRemoved from notify_loop).
    r.live(LocalMacObservation::IpAdded {
        vni,
        mac: new_mac,
        ip,
    })
    .await;
    assert_eq!(
        r.h.advertised(),
        vec![key(1), macip_key_with(100, 2, Some("192.0.2.10"))]
    );
    assert_duplicate_ip_metrics(&r.h.metrics, 1, 0);
    r.h.originator.shutdown().await;
}

/// A live IP event during an open comparison overtakes the comparison's IP
/// diff for that `(vni, ip)`, and a live `Aged` overtakes a stale comparison
/// `IpAdded` for the dead MAC.
#[tokio::test(start_paused = true)]
async fn live_ip_and_aged_events_overtake_comparison_ip_diffs() {
    let mut r = ManualReader::spawn(&instance_table(100));
    r.start_with(&[(1, 22), (2, 22)]).await;
    let (vni, ip1, ip2) = (vni(100), ipa("192.0.2.1"), ipa("192.0.2.2"));
    r.live(LocalMacObservation::IpAdded {
        vni,
        mac: mac(1),
        ip: ip1,
    })
    .await;

    r.needed.notify_one();
    let (query, _) = r.query().await;
    // Live events arrive while the comparison is in flight:
    // - mac(1) loses ip1 live, while comparison still thought ip1 was live/added.
    // - mac(2) ages out live, while comparison still wants to add ip2 to mac(2).
    r.live(LocalMacObservation::IpRemoved {
        vni,
        mac: None,
        ip: ip1,
    })
    .await;
    r.live(aged(2)).await;
    // - mac(1) gets ip3 again, while the comparison saw it gone.
    let ip3 = ipa("192.0.2.3");
    r.live(LocalMacObservation::IpAdded {
        vni,
        mac: mac(1),
        ip: ip3,
    })
    .await;

    query
        .reply
        .send(Ok(vec![
            LocalMacObservation::IpAdded {
                vni,
                mac: mac(1),
                ip: ip1,
            },
            LocalMacObservation::IpAdded {
                vni,
                mac: mac(2),
                ip: ip2,
            },
            LocalMacObservation::IpRemoved {
                vni,
                mac: Some(mac(1)),
                ip: ip3,
            },
        ]))
        .unwrap();
    settle().await;
    let expected = macip_key_with(100, 1, Some("192.0.2.3"));
    assert_eq!(
        r.h.advertised(),
        vec![expected],
        "live IP and MAC events must beat stale comparison IP diffs"
    );
    // The old ip2 must not wait for mac(2) either.
    r.live(learned(2, 22)).await;
    assert_eq!(r.h.advertised(), vec![expected, key(2)]);
    r.h.originator.shutdown().await;
}

/// Scale test: 10,000 hosts with 2 IPs each delivered through startup
/// comparison advertise 20,000 MAC+IP routes with exactly 20,000 RIB writes
/// (zero MAC-only inject+withdraw churn across 256-item actor turns).
#[tokio::test(start_paused = true)]
async fn startup_ten_thousand_hosts_with_two_ips_emits_zero_mac_only_writes() {
    const HOSTS: u32 = 10_000;
    let mut r = ManualReader::spawn(&instance_table(100));
    let (startup, _) = r.query().await;
    let vni = vni(100);
    let mut changes = Vec::with_capacity((HOSTS * 3) as usize);
    for i in 0..HOSTS {
        let b = i.to_be_bytes();
        let host_mac = MacAddress::new([2, 0, b[0], b[1], b[2], b[3]]);
        let ip4 = IpAddr::V4(std::net::Ipv4Addr::new(10, b[1], b[2], b[3]));
        let ip6 = IpAddr::V6(std::net::Ipv6Addr::new(
            0x2001,
            0x0db8,
            0,
            0,
            0,
            0,
            u16::from_be_bytes([b[0], b[1]]),
            u16::from_be_bytes([b[2], b[3]]),
        ));
        changes.push(LocalMacObservation::IpAdded {
            vni,
            mac: host_mac,
            ip: ip4,
        });
        changes.push(LocalMacObservation::IpAdded {
            vni,
            mac: host_mac,
            ip: ip6,
        });
        changes.push(LocalMacObservation::Learned {
            vni,
            mac: host_mac,
            ifindex: 22,
        });
    }
    let t0 = std::time::Instant::now();
    startup.reply.send(Ok(changes)).unwrap();
    settle().await;
    let elapsed = t0.elapsed();
    let (adv_len, writes) = {
        let view = r.h.rib.lock().unwrap();
        (view.advertised.len(), view.writes)
    };
    assert_eq!(adv_len, (HOSTS * 2) as usize);
    assert_eq!(
        writes,
        (HOSTS * 2) as usize,
        "expected exactly 1 RIB write per (MAC, IP) with zero MAC-only churn"
    );
    eprintln!(
        "10k hosts x 2 IPs originator: elapsed={elapsed:?}, advertised={adv_len}, rib_writes={writes}"
    );
    r.h.originator.shutdown().await;
}

/// When an IP moves to another MAC while the RIB snapshot is unavailable,
/// the previous owner's MAC+IP route must be withdrawn immediately rather
/// than waiting for the next snapshot poll — and if the new MAC ages out
/// before the snapshot arrives, neither the old owner nor a superseded
/// queued activation may remain advertised.
#[tokio::test(start_paused = true)]
async fn ip_rebind_without_rib_snapshot_withdraws_old_owner_immediately() {
    for then_age_new in [false, true] {
        for with_events in [true, false] {
            let mut r = ManualReader::spawn_with_events(&instance_table(100), with_events);
            let (v, ip) = (vni(100), ipa("192.0.2.10"));
            r.start_with(&[(1, 22), (2, 22)]).await;
            tokio::time::sleep(Duration::from_secs(6)).await;
            r.live(LocalMacObservation::IpAdded {
                vni: v,
                mac: mac(1),
                ip,
            })
            .await;
            // Let the snapshot cache expire so the next IpAdded must wait for
            // a fresh RIB view.
            tokio::time::sleep(Duration::from_secs(6)).await;
            assert!(
                r.h.advertised()
                    .contains(&macip_key_with(100, 1, Some("192.0.2.10")))
            );

            let t0 = tokio::time::Instant::now();
            r.live
                .send(LocalMacObservation::IpAdded {
                    vni: v,
                    mac: mac(2),
                    ip,
                })
                .await
                .unwrap();
            if then_age_new {
                r.live.send(aged(2)).await.unwrap();
            }

            let mut withdrawn_after = None;
            for _ in 0..20 {
                tokio::time::sleep(Duration::from_millis(5)).await;
                if !r
                    .h
                    .advertised()
                    .contains(&macip_key_with(100, 1, Some("192.0.2.10")))
                {
                    withdrawn_after = Some(t0.elapsed());
                    break;
                }
            }
            assert!(
                withdrawn_after.is_some_and(|d| d <= Duration::from_millis(100)),
                "events={with_events} then_age_new={then_age_new}: old MAC+IP was not withdrawn promptly ({withdrawn_after:?})"
            );
            // Once the next RIB snapshot arrives, the old MAC downgrades to
            // MAC-only and the new MAC advertises the IP only if it did not
            // age out while waiting.
            tokio::time::sleep(Duration::from_secs(6)).await;
            let advertised = r.h.advertised();
            assert!(
                advertised.contains(&macip_key_with(100, 1, None)),
                "old MAC should downgrade to MAC-only after snapshot recovery"
            );
            assert!(
                !advertised.contains(&macip_key_with(100, 1, Some("192.0.2.10"))),
                "old MAC+IP must stay withdrawn"
            );
            assert_eq!(
                advertised.contains(&macip_key_with(100, 2, Some("192.0.2.10"))),
                !then_age_new,
                "new MAC+IP must advertise iff MAC 2 did not age out"
            );
            r.h.originator.shutdown().await;
        }
    }
}

/// If an IP queues on MAC B while the snapshot is unavailable, then moves to
/// MAC C and MAC C ages out before the snapshot arrives, MAC B's superseded
/// activation must not resurrect once the snapshot becomes ready.
#[tokio::test(start_paused = true)]
async fn queued_ip_rebind_cancels_superseded_queued_activation() {
    let mut r = ManualReader::spawn_with_events(&instance_table(100), false);
    let (v, ip) = (vni(100), ipa("192.0.2.20"));
    r.start_with(&[(1, 22), (2, 22), (3, 22)]).await;
    // Pause snapshot readiness by advancing past staleness and withholding
    // nothing further until after the queued sequence settles.
    tokio::time::sleep(Duration::from_secs(6)).await;
    r.live
        .send(LocalMacObservation::IpAdded {
            vni: v,
            mac: mac(2),
            ip,
        })
        .await
        .unwrap();
    r.live
        .send(LocalMacObservation::IpAdded {
            vni: v,
            mac: mac(3),
            ip,
        })
        .await
        .unwrap();
    r.live.send(aged(3)).await.unwrap();

    // Advance past the next snapshot poll so any surviving queued activation
    // would be replayed.
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert!(
        !r.h.advertised()
            .contains(&macip_key_with(100, 2, Some("192.0.2.20"))),
        "superseded queued IpAdded for MAC 2 must not resurrect"
    );
    assert!(
        !r.h.advertised()
            .contains(&macip_key_with(100, 3, Some("192.0.2.20"))),
        "aged MAC 3 must not advertise the IP"
    );
    r.h.originator.shutdown().await;
}

/// The kernel's event for a failed neighbor names no MAC. It must also cancel
/// an IP that still waits for the RIB snapshot and so has no owner yet.
#[tokio::test(start_paused = true)]
async fn failed_without_mac_cancels_a_waiting_ip() {
    let mut r = ManualReader::spawn_with_events(&instance_table(100), false);
    let (vni, ip) = (vni(100), ipa("192.0.2.20"));
    r.start_with(&[(1, 22)]).await;
    // The snapshot is too old now.
    tokio::time::sleep(Duration::from_secs(6)).await;
    for event in [
        LocalMacObservation::IpAdded {
            vni,
            mac: mac(1),
            ip,
        },
        LocalMacObservation::IpRemoved { vni, mac: None, ip },
    ] {
        r.live.send(event).await.unwrap();
    }
    tokio::time::sleep(Duration::from_secs(6)).await;
    assert_eq!(r.h.advertised(), vec![key(1)]);
    r.h.originator.shutdown().await;
}

/// The owner of each IP in the live and waiting caches.
fn cached_ip_owners(state: &OriginatorState) -> BTreeMap<(EvpnInstanceId, IpAddr), MacAddress> {
    let live = state
        .live_mac_ip
        .iter()
        .flat_map(|(&vni, macs)| macs.iter().map(move |(&mac, ips)| (vni, mac, ips)));
    let waiting = state
        .pending_ip_bindings
        .iter()
        .map(|(&(vni, mac), ips)| (vni, mac, ips));
    let mut owners = BTreeMap::new();
    for (vni, mac, ips) in live.chain(waiting) {
        for &ip in ips {
            let other = owners.insert((vni, ip), mac);
            assert!(other.is_none_or(|other| other == mac), "{ip} has two MACs");
        }
    }
    owners
}

/// Whatever events come, also on a drained segment, the index of IP owners
/// matches the caches.
#[tokio::test]
async fn ip_owner_index_matches_the_caches() {
    let instances = instance_table_many(&[100, 200]);
    let to_esi = drain_test_vni_to_esi();
    let none = BTreeSet::new();
    let drained = BTreeSet::from([drain_test_esi()]);
    let metrics = BgpMetrics::new();
    for seed in 1..=300u64 {
        let mut rng = seed.wrapping_mul(0x9E37_79B9_7F4A_7C15);
        let mut next = move |n: u64| {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            (rng >> 11) % n
        };
        let (rib_tx, mut rib_rx) = mpsc::channel(64);
        tokio::spawn(async move {
            while let Some(update) = rib_rx.recv().await {
                if let RibUpdate::InjectEvpn { reply, .. } | RibUpdate::WithdrawEvpn { reply, .. } =
                    update
                {
                    let _ = reply.send(Ok(()));
                }
            }
        });
        let mut state = originator_state(&instances);
        state.remote_snapshot_ready = true;
        let counts = OriginatedLocalMacCounts::default();
        for _ in 0..200 {
            let vni = vni(if next(4) == 0 { 200 } else { 100 });
            let mac = mac(u8::try_from(next(4)).unwrap() + 1);
            let ip = ipa(&format!("192.0.2.{}", next(20) + 1));
            let ifindex = 22;
            let event = match next(12) {
                0 | 1 => LocalMacObservation::Learned { vni, mac, ifindex },
                2 => LocalMacObservation::Aged { vni, mac },
                3 => LocalMacObservation::ObservedOnVxlanPort { vni, mac },
                4..=6 => {
                    let mac = (next(3) == 0).then_some(mac);
                    LocalMacObservation::IpRemoved { vni, mac, ip }
                }
                _ => LocalMacObservation::IpAdded { vni, mac, ip },
            };
            let esis = if next(5) == 0 { &drained } else { &none };
            handle_observation(
                &event, &mut state, &instances, &rib_tx, &metrics, &counts, &to_esi, esis,
            )
            .await;
            let want = cached_ip_owners(&state);
            assert_eq!(state.ip_owners, want, "seed {seed}, after {event:?}");
        }
    }
}

/// An IP can wait for its MAC. If the kernel drops it unseen, the comparison
/// must find that before it reports the MAC.
#[tokio::test(start_paused = true)]
async fn ip_that_waits_for_its_mac_is_compared() {
    let mut r = ManualReader::spawn(&instance_table(100));
    r.start_with(&[(1, 22)]).await;
    let (vni, ip) = (vni(100), ipa("192.0.2.2"));
    r.live(LocalMacObservation::IpAdded {
        vni,
        mac: mac(2),
        ip,
    })
    .await;
    r.needed.notify_one();
    let (query, _) = r.query().await;
    assert!(!query.held[&vni].contains_key(&mac(2)));
    let waiting = BTreeMap::from([(mac(2), BTreeSet::from([ip]))]);
    assert_eq!(query.held_ips, BTreeMap::from([(vni, waiting)]));
    let gone = LocalMacObservation::IpRemoved {
        vni,
        mac: Some(mac(2)),
        ip,
    };
    query.reply.send(Ok(vec![gone, learned(2, 22)])).unwrap();
    settle().await;
    assert_eq!(r.h.advertised(), vec![key(1), key(2)]);
    r.h.originator.shutdown().await;
}
