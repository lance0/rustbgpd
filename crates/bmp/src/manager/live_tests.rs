use std::net::Ipv4Addr;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use super::tests::{collector_series_exists, gauge_value};
use super::*;
use crate::BmpCollectorStatus;

struct AbortWitness(Arc<AtomicUsize>);

impl Drop for AbortWitness {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

struct LiveHarness {
    event_tx: mpsc::Sender<BmpEvent>,
    control_tx: mpsc::Sender<BmpControlEvent>,
    updates_tx: mpsc::Sender<CollectorUpdate>,
    status: BmpCollectorStatusHandle,
    manager: tokio::task::JoinHandle<()>,
}

impl LiveHarness {
    async fn apply(&self, specs: Vec<BmpCollectorSpec>) {
        self.update(specs, false).await;
    }

    async fn update(&self, target: Vec<BmpCollectorSpec>, retire_only: bool) {
        let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
        self.updates_tx
            .send(CollectorUpdate {
                target,
                retire_only,
                reply: ack_tx,
            })
            .await
            .expect("collector updates channel closed");
        tokio::time::timeout(Duration::from_secs(2), ack_rx)
            .await
            .expect("collector update was not acknowledged")
            .expect("collector update acknowledgement dropped");
    }

    async fn shutdown(self) {
        self.control_tx
            .send(BmpControlEvent::Shutdown)
            .await
            .expect("shutdown control send failed");
        tokio::time::timeout(Duration::from_secs(3), self.manager)
            .await
            .expect("BMP manager did not finish shutdown")
            .expect("BMP manager panicked");
    }
}

fn spawn_live(metrics: BgpMetrics) -> LiveHarness {
    let (event_tx, event_rx) = mpsc::channel(64);
    let (control_tx, control_rx) = mpsc::channel(64);
    let (updates_tx, updates_rx) = mpsc::channel(16);
    let status = BmpCollectorStatusHandle::new(metrics.clone());
    let manager = BmpManager::new(event_rx, control_rx, Vec::new(), metrics)
        .with_live_collectors(control_tx.clone(), updates_rx)
        .with_collector_status(status.clone());
    LiveHarness {
        event_tx,
        control_tx,
        updates_tx,
        status,
        manager: tokio::spawn(manager.run()),
    }
}

fn spawn_live_with_loc_rib(
    metrics: BgpMetrics,
    cfg: BmpLocRibConfig,
    dump_tx: mpsc::Sender<BmpDumpRequest>,
) -> LiveHarness {
    let (event_tx, event_rx) = mpsc::channel(64);
    let (control_tx, control_rx) = mpsc::channel(64);
    let (updates_tx, updates_rx) = mpsc::channel(16);
    let status = BmpCollectorStatusHandle::new(metrics.clone());
    let manager = BmpManager::new(event_rx, control_rx, Vec::new(), metrics)
        .with_live_collectors(control_tx.clone(), updates_rx)
        .with_loc_rib(cfg, dump_tx)
        .with_collector_status(status.clone());
    LiveHarness {
        event_tx,
        control_tx,
        updates_tx,
        status,
        manager: tokio::spawn(manager.run()),
    }
}

fn live_spec(addr: SocketAddr, version: BmpVersion, tag: &str) -> BmpCollectorSpec {
    BmpCollectorSpec {
        address: addr.to_string(),
        filter: BmpMonitorFilter::default(),
        version,
        reconnect_interval: 1,
        sys_name: format!("rustbgpd-{tag}"),
        sys_descr: "test".to_string(),
        identity: format!("{tag}:{version:?}"),
    }
}

fn loc_rib_config() -> BmpLocRibConfig {
    BmpLocRibConfig {
        local_asn: 65001,
        router_id: Ipv4Addr::new(10, 0, 0, 1),
        open_pdu: Bytes::from_static(&[0x11; 29]),
    }
}

fn peer_up_event() -> BmpEvent {
    let mut peer = tests::sample_peer_info();
    peer.timestamp = std::time::UNIX_EPOCH;
    tests::peer_up_event(peer)
}

async fn bind_listener() -> (TcpListener, SocketAddr) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    (listener, addr)
}

async fn accept_within(listener: &TcpListener) -> TcpStream {
    tokio::time::timeout(Duration::from_secs(3), listener.accept())
        .await
        .expect("timed out accepting BMP client")
        .unwrap()
        .0
}

async fn read_bmp(stream: &mut TcpStream) -> Vec<u8> {
    let mut header = [0u8; 6];
    tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut header))
        .await
        .expect("timed out reading BMP header")
        .unwrap();
    let length = usize::try_from(u32::from_be_bytes([
        header[1], header[2], header[3], header[4],
    ]))
    .expect("BMP length fits usize");
    let mut message = header.to_vec();
    message.resize(length, 0);
    if length > 6 {
        tokio::time::timeout(Duration::from_secs(3), stream.read_exact(&mut message[6..]))
            .await
            .expect("timed out reading BMP body")
            .unwrap();
    }
    message
}

async fn read_rest(stream: &mut TcpStream) -> Vec<u8> {
    let mut tail = Vec::new();
    tokio::time::timeout(Duration::from_secs(3), stream.read_to_end(&mut tail))
        .await
        .expect("timed out reading BMP stream tail")
        .unwrap();
    tail
}

async fn expect_no_bytes(stream: &mut TcpStream, why: &str) {
    let mut buf = [0u8; 64];
    let read = tokio::time::timeout(Duration::from_millis(150), stream.read(&mut buf)).await;
    assert!(read.is_err(), "{why}: unexpected bytes arrived");
}

fn initiation(spec: &BmpCollectorSpec) -> Vec<u8> {
    crate::codec::encode_initiation(&spec.sys_name, &spec.sys_descr, spec.version).to_vec()
}

fn termination(reason: u16, text: &str, version: BmpVersion) -> Vec<u8> {
    crate::codec::encode_termination(reason, text, version).to_vec()
}

/// Unchanged entries keep their TCP connection and receive no extra message;
/// changing one collector leaves its unchanged sibling completely untouched.
#[tokio::test]
async fn live_unchanged_collector_keeps_connection_and_sibling_gets_nothing() {
    let (listener_a, addr_a) = bind_listener().await;
    let (listener_b, addr_b) = bind_listener().await;
    let metrics = BgpMetrics::new();
    let harness = spawn_live(metrics);
    let spec_a = live_spec(addr_a, BmpVersion::V3, "a");
    let spec_b = live_spec(addr_b, BmpVersion::V4, "b");
    harness.apply(vec![spec_a.clone(), spec_b.clone()]).await;

    let mut stream_a = accept_within(&listener_a).await;
    let mut stream_b = accept_within(&listener_b).await;
    assert_eq!(read_bmp(&mut stream_a).await, initiation(&spec_a));
    assert_eq!(read_bmp(&mut stream_b).await, initiation(&spec_b));

    let peer_up = peer_up_event();
    harness.event_tx.send(peer_up_event()).await.unwrap();
    assert_eq!(
        read_bmp(&mut stream_a).await,
        BmpManager::encode_event(&peer_up, BmpVersion::V3).to_vec()
    );
    assert_eq!(
        read_bmp(&mut stream_b).await,
        BmpManager::encode_event(&peer_up, BmpVersion::V4).to_vec()
    );

    harness.apply(vec![spec_a.clone(), spec_b.clone()]).await;
    expect_no_bytes(&mut stream_a, "unchanged collector A").await;
    expect_no_bytes(&mut stream_b, "unchanged collector B").await;
    assert!(
        tokio::time::timeout(Duration::from_millis(150), listener_a.accept())
            .await
            .is_err(),
        "unchanged collector A reconnected"
    );
    assert!(
        tokio::time::timeout(Duration::from_millis(150), listener_b.accept())
            .await
            .is_err(),
        "unchanged collector B reconnected"
    );

    let mut changed_b = spec_b.clone();
    changed_b.filter.rib_in_pre = false;
    changed_b.filter.rib_in_post = true;
    changed_b.identity.push_str(":changed");
    harness.apply(vec![spec_a, changed_b.clone()]).await;

    assert_eq!(
        read_bmp(&mut stream_b).await,
        termination(4, "collector removed from configuration", spec_b.version)
    );
    assert!(
        read_rest(&mut stream_b).await.is_empty(),
        "old collector stream kept data after Termination"
    );
    let mut new_b = accept_within(&listener_b).await;
    assert_eq!(read_bmp(&mut new_b).await, initiation(&changed_b));
    assert_eq!(
        read_bmp(&mut new_b).await,
        BmpManager::encode_event(&peer_up, BmpVersion::V4).to_vec()
    );
    expect_no_bytes(&mut stream_a, "unchanged sibling A").await;
    assert!(
        tokio::time::timeout(Duration::from_millis(150), listener_a.accept())
            .await
            .is_err(),
        "unchanged sibling A reconnected"
    );

    harness.shutdown().await;
    assert_eq!(
        read_rest(&mut stream_a).await,
        termination(0, "daemon shutting down", BmpVersion::V3)
    );
    assert_eq!(
        read_rest(&mut new_b).await,
        termination(0, "daemon shutting down", BmpVersion::V4)
    );
}

/// Removing a collector mid-dump cancels its forwarder and drops buffered
/// deltas; a replacement at the same address gets a fresh id and fresh dump,
/// and stale control events for the retired id cannot attach to it.
#[tokio::test]
async fn live_removal_during_dump_rolls_back_and_replacement_gets_fresh_session() {
    let (listener, addr) = bind_listener().await;
    let metrics = BgpMetrics::new();
    let (dump_tx, mut dump_rx) = mpsc::channel::<BmpDumpRequest>(4);
    let harness = spawn_live_with_loc_rib(metrics.clone(), loc_rib_config(), dump_tx);
    let mut spec = live_spec(addr, BmpVersion::V3, "old");
    spec.filter.loc_rib = true;
    harness.apply(vec![spec.clone()]).await;

    let mut old_stream = accept_within(&listener).await;
    assert_eq!(read_bmp(&mut old_stream).await, initiation(&spec));
    assert_eq!(read_bmp(&mut old_stream).await[5], 3, "Loc-RIB Peer Up");
    let old_dump = tokio::time::timeout(Duration::from_secs(2), dump_rx.recv())
        .await
        .expect("no initial Loc-RIB dump request")
        .expect("dump channel closed");
    assert!(old_dump.cursor.is_none());

    harness
        .event_tx
        .send(BmpEvent::LocRibStats {
            per_family: vec![(1, 1, 1)],
        })
        .await
        .unwrap();
    for _ in 0..200 {
        if gauge_value(&metrics, "bmp_loc_rib_dump_live_buffer_depth", addr) == 1 {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert_eq!(
        gauge_value(&metrics, "bmp_loc_rib_dump_live_buffer_depth", addr),
        1
    );

    harness.apply(Vec::new()).await;
    assert!(
        old_dump.reply.is_closed(),
        "retired dump forwarder still holds its reply"
    );
    assert!(
        !collector_series_exists(&metrics, "bmp_loc_rib_dump_live_buffer_depth", addr),
        "retired collector series were kept"
    );
    assert_eq!(
        read_rest(&mut old_stream).await,
        termination(4, "collector removed from configuration", BmpVersion::V3)
    );

    let mut replacement = spec.clone();
    replacement.version = BmpVersion::V4;
    replacement.identity.push_str(":replacement");
    harness.apply(vec![replacement.clone()]).await;
    let mut new_stream = accept_within(&listener).await;
    assert_eq!(read_bmp(&mut new_stream).await, initiation(&replacement));
    assert_eq!(
        read_bmp(&mut new_stream).await[5],
        3,
        "fresh Loc-RIB Peer Up"
    );
    expect_no_bytes(&mut new_stream, "replacement before its fresh dump").await;
    let new_dump = tokio::time::timeout(Duration::from_secs(2), dump_rx.recv())
        .await
        .expect("no replacement Loc-RIB dump request")
        .expect("dump channel closed");
    assert!(!new_dump.reply.is_closed());
    assert!(old_dump.reply.is_closed());

    let (sender, _receiver) = mpsc::channel(1);
    let (bootstrap_tx, bootstrap_rx) = tokio::sync::oneshot::channel();
    harness
        .control_tx
        .send(BmpControlEvent::CollectorConnected {
            collector_id: 0,
            collector_addr: addr,
            sender,
            bootstrap: bootstrap_tx,
        })
        .await
        .unwrap();
    assert!(
        tokio::time::timeout(Duration::from_secs(1), bootstrap_rx)
            .await
            .unwrap()
            .is_err(),
        "stale collector id received a bootstrap"
    );

    harness.shutdown().await;
}

/// A replacement client cannot connect while the retired client is still
/// finishing, and a retired stable id is never reused.
#[tokio::test]
async fn live_replacement_waits_for_retiring_client_and_never_reuses_ids() {
    let (event_tx, event_rx) = mpsc::channel(8);
    let (control_tx, control_rx) = mpsc::channel(8);
    let (updates_tx, updates_rx) = mpsc::channel(8);
    let mut manager = BmpManager::new(event_rx, control_rx, Vec::new(), BgpMetrics::new())
        .with_live_collectors(control_tx, updates_rx);
    let addr = SocketAddr::from(([127, 0, 0, 1], 9));
    let old_spec = live_spec(addr, BmpVersion::V3, "old");
    let new_spec = live_spec(addr, BmpVersion::V4, "new");
    manager.collectors.push(Collector {
        id: 0,
        addr,
        addr_label: addr.to_string(),
        filter: BmpMonitorFilter::default(),
        version: BmpVersion::V3,
        spec: Some(old_spec),
        phase: CollectorPhase::Disconnected,
        generation: Arc::new(AtomicU64::new(0)),
    });
    manager.next_collector_id = 1;
    let (stop, stop_rx) = tokio::sync::watch::channel(false);
    let reason = Arc::new(AtomicU16::new(0));
    let (gate_tx, gate_rx) = tokio::sync::oneshot::channel::<()>();
    let handle = tokio::spawn(async move {
        let _ = gate_rx.await;
    });
    manager.clients.insert(
        0,
        ManagedClient {
            stop,
            reason: Arc::clone(&reason),
            handle,
        },
    );

    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    manager
        .apply_live_collectors(Vec::new(), false, ack_tx)
        .await;
    tokio::time::timeout(Duration::from_secs(1), ack_rx)
        .await
        .unwrap()
        .unwrap();
    assert!(manager.collectors.is_empty());
    assert_eq!(reason.load(Ordering::SeqCst), 4);
    assert!(*stop_rx.borrow());
    assert_eq!(
        manager.retiring,
        std::collections::VecDeque::from(vec![(0usize, addr)])
    );

    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    manager
        .apply_live_collectors(vec![new_spec], false, ack_tx)
        .await;
    tokio::time::timeout(Duration::from_secs(1), ack_rx)
        .await
        .unwrap()
        .unwrap();
    assert_eq!(manager.collectors.len(), 1);
    assert_eq!(manager.collectors[0].id, 1, "retired id must not be reused");
    assert_eq!(
        manager.pending_starts.len(),
        1,
        "replacement client must wait behind the retiring client"
    );
    assert_eq!(manager.clients.len(), 1);
    assert!(manager.clients.contains_key(&0));

    let _ = gate_tx.send(());
    manager.handle_client_event(ClientEvent::Exited(0)).await;
    assert!(manager.pending_starts.is_empty());
    assert!(!manager.clients.contains_key(&0));
    assert!(
        manager.clients.contains_key(&1),
        "replacement client did not start after retirement finished"
    );
    drop(updates_tx);
    drop(event_tx);
}

/// A removed collector that does not finish holds back only a new client of
/// its own address, and only until its own deadline.
#[tokio::test(start_paused = true)]
async fn a_slow_retiring_client_delays_only_its_own_address() {
    let (_event_tx, event_rx) = mpsc::channel(8);
    let (control_tx, control_rx) = mpsc::channel(8);
    let (_updates_tx, updates_rx) = mpsc::channel(8);
    let mut manager = BmpManager::new(event_rx, control_rx, Vec::new(), BgpMetrics::new())
        .with_live_collectors(control_tx, updates_rx);
    let slow = SocketAddr::from(([127, 0, 0, 1], 9));
    let other = SocketAddr::from(([127, 0, 0, 1], 10));
    manager.collectors.push(Collector {
        id: 0,
        addr: slow,
        addr_label: slow.to_string(),
        filter: BmpMonitorFilter::default(),
        version: BmpVersion::V3,
        spec: Some(live_spec(slow, BmpVersion::V3, "old")),
        phase: CollectorPhase::Disconnected,
        generation: Arc::new(AtomicU64::new(0)),
    });
    manager.next_collector_id = 1;
    manager.clients.insert(
        0,
        ManagedClient {
            stop: tokio::sync::watch::channel(false).0,
            reason: Arc::new(AtomicU16::new(0)),
            handle: tokio::spawn(std::future::pending()),
        },
    );

    let target = vec![
        live_spec(slow, BmpVersion::V4, "new"),
        live_spec(other, BmpVersion::V3, "new"),
    ];
    let (ack_tx, _ack) = tokio::sync::oneshot::channel();
    manager.apply_live_collectors(target, false, ack_tx).await;
    assert!(
        manager.clients.contains_key(&2),
        "another address starts at once"
    );
    assert!(
        !manager.clients.contains_key(&1),
        "one address never has two clients"
    );

    let expired = loop {
        let event = manager.client_event_rx.recv().await.unwrap();
        if matches!(event, ClientEvent::RetireDeadline(0)) {
            break event;
        }
    };
    manager.handle_client_event(expired).await;
    assert!(!manager.clients.contains_key(&0), "the old client is ended");
    assert!(manager.clients.contains_key(&1) && manager.pending_starts.is_empty());
}

/// Updates-channel closure shuts down owned clients with daemon-shutdown
/// Termination reason 0 even while the other channels remain open.
#[tokio::test]
async fn live_updates_close_stops_clients_with_shutdown_termination() {
    let (listener, addr) = bind_listener().await;
    let metrics = BgpMetrics::new();
    let harness = spawn_live(metrics);
    let spec = live_spec(addr, BmpVersion::V3, "close");
    harness.apply(vec![spec.clone()]).await;

    let mut stream = accept_within(&listener).await;
    assert_eq!(read_bmp(&mut stream).await, initiation(&spec));
    let LiveHarness {
        event_tx,
        control_tx,
        updates_tx,
        manager,
        ..
    } = harness;
    drop(updates_tx);
    assert_eq!(
        read_rest(&mut stream).await,
        termination(0, "daemon shutting down", BmpVersion::V3)
    );
    tokio::time::timeout(Duration::from_secs(3), manager)
        .await
        .expect("manager did not shut down on updates channel close")
        .unwrap();
    drop(event_tx);
    drop(control_tx);
}

/// Replacing the only collector, or undoing its removal, passes through a
/// moment without collectors. Sessions keep their streams and send no second
/// Peer Up, so the new connection needs the first one.
#[tokio::test]
async fn live_replacement_of_the_only_collector_keeps_peer_ups() {
    let (listener, addr) = bind_listener().await;
    let harness = spawn_live(BgpMetrics::new());
    let first = live_spec(addr, BmpVersion::V3, "first");
    harness.apply(vec![first.clone()]).await;
    let mut stream = accept_within(&listener).await;
    assert_eq!(read_bmp(&mut stream).await, initiation(&first));
    harness.event_tx.send(peer_up_event()).await.unwrap();
    let peer_up = BmpManager::encode_event(&peer_up_event(), BmpVersion::V3).to_vec();
    assert_eq!(read_bmp(&mut stream).await, peer_up);

    for (retired_to, tag) in [(None, "undone"), (Some("changed"), "changed")] {
        let next = live_spec(addr, BmpVersion::V3, tag);
        let interim = retired_to.map(|tag| live_spec(addr, BmpVersion::V3, tag));
        harness.update(interim.into_iter().collect(), true).await;
        harness.update(vec![next.clone()], false).await;
        let mut stream = accept_within(&listener).await;
        assert_eq!(read_bmp(&mut stream).await, initiation(&next));
        assert_eq!(read_bmp(&mut stream).await, peer_up, "{tag}");
        let route = BmpEvent::RouteMonitoring {
            peer_info: tests::sample_peer_info(),
            update_pdu: Bytes::from_static(&[0xAA; 23]),
        };
        harness.event_tx.send(route).await.unwrap();
        assert_eq!(read_bmp(&mut stream).await[5], 0, "{tag}: live route");
    }
    harness.shutdown().await;
}

/// Removing the last collector ends replay enrollments and leaves the manager
/// usable for the next add. A Peer Up stays until its session ends the stream.
#[tokio::test]
async fn live_last_removal_keeps_peers_until_their_sessions_end() {
    let (event_tx, event_rx) = mpsc::channel(8);
    let (control_tx, control_rx) = mpsc::channel(8);
    let (updates_tx, updates_rx) = mpsc::channel(8);
    let mut manager = BmpManager::new(event_rx, control_rx, Vec::new(), BgpMetrics::new())
        .with_live_collectors(control_tx, updates_rx);
    let (_listener, addr) = bind_listener().await;
    let spec = live_spec(addr, BmpVersion::V3, "cache");

    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    manager
        .apply_live_collectors(vec![spec], false, ack_tx)
        .await;
    ack_rx.await.unwrap();
    manager.handle_event(&peer_up_event()).await;
    assert_eq!(manager.peer_up_cache.len(), 1);

    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    manager
        .apply_live_collectors(Vec::new(), false, ack_tx)
        .await;
    ack_rx.await.unwrap();
    assert!(manager.collectors.is_empty());
    assert_eq!(manager.peer_up_cache.len(), 1);
    assert!(manager.outbound_replays.is_empty());
    let down = BmpEvent::PeerDown {
        peer_info: tests::sample_peer_info(),
        reason: crate::PeerDownReason::MonitoringStopped,
    };
    manager.handle_event(&down).await;
    assert!(manager.peer_up_cache.is_empty());
    assert_eq!(
        manager.next_collector_id, 1,
        "retired id must not be reused"
    );

    let replacement = live_spec(addr, BmpVersion::V4, "cache2");
    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    manager
        .apply_live_collectors(vec![replacement], false, ack_tx)
        .await;
    ack_rx.await.unwrap();
    assert_eq!(manager.collectors[0].id, 1);
    assert!(manager.peer_up_cache.is_empty());
    drop(updates_tx);
    drop(event_tx);
}

/// Three stuck clients share one aggregate shutdown deadline and are all
/// aborted when it expires.
#[tokio::test(start_paused = true)]
async fn live_client_shutdown_uses_one_aggregate_deadline() {
    let (_event_tx, event_rx) = mpsc::channel(1);
    let (_control_tx, control_rx) = mpsc::channel(1);
    let mut manager = BmpManager::new(event_rx, control_rx, Vec::new(), BgpMetrics::new());
    let cancelled = Arc::new(AtomicUsize::new(0));
    for id in 0..3 {
        let cancelled = Arc::clone(&cancelled);
        let handle = tokio::spawn(async move {
            let _witness = AbortWitness(cancelled);
            std::future::pending::<()>().await;
        });
        let (stop, _rx) = tokio::sync::watch::channel(false);
        manager.clients.insert(
            id,
            ManagedClient {
                stop,
                reason: Arc::new(AtomicU16::new(0)),
                handle,
            },
        );
    }
    tokio::task::yield_now().await;

    let started = tokio::time::Instant::now();
    let shutdown = tokio::spawn(async move {
        manager.shutdown_clients().await;
        manager
    });
    tokio::task::yield_now().await;
    tokio::time::advance(BMP_CLIENT_STOP_DEADLINE).await;
    for _ in 0..10 {
        if shutdown.is_finished() {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!(
        shutdown.is_finished(),
        "three clients exceeded one aggregate shutdown budget"
    );
    let manager = shutdown.await.unwrap();
    tokio::task::yield_now().await;
    assert_eq!(
        cancelled.load(Ordering::SeqCst),
        3,
        "every client pending at the aggregate deadline must be aborted"
    );
    assert_eq!(
        tokio::time::Instant::now().duration_since(started),
        BMP_CLIENT_STOP_DEADLINE
    );
    assert!(manager.clients.is_empty());
}

async fn wait_for(mut condition: impl FnMut() -> bool) {
    for _ in 0..400 {
        if condition() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(condition(), "condition was not reached before the timeout");
}

/// The connected gauge is present from the configured collector set, follows
/// live connection transitions, is reaped on live removal, and moves to the
/// new address on an address change.
#[tokio::test]
async fn live_collector_connected_gauge_and_status_follow_live_changes() {
    let (listener_a, addr_a) = bind_listener().await;
    let (listener_b, addr_b) = bind_listener().await;
    let metrics = BgpMetrics::new();
    let harness = spawn_live(metrics.clone());
    let spec_a = live_spec(addr_a, BmpVersion::V3, "a");
    harness.apply(vec![spec_a.clone()]).await;

    assert!(
        collector_series_exists(&metrics, "bmp_collector_connected", addr_a),
        "collector gauge must be present for the configured collector"
    );

    let mut stream_a = accept_within(&listener_a).await;
    assert_eq!(read_bmp(&mut stream_a).await, initiation(&spec_a));
    wait_for(|| {
        gauge_value(&metrics, "bmp_collector_connected", addr_a) == 1
            && harness
                .status
                .snapshot()
                .first()
                .is_some_and(|row| row.connected)
    })
    .await;
    assert_eq!(
        harness.status.snapshot(),
        vec![BmpCollectorStatus {
            address: addr_a.to_string(),
            connected: true,
            last_error: None,
        }]
    );

    // Changing the address retires the old collector (with its series) and
    // configures the new one.
    let spec_b = live_spec(addr_b, BmpVersion::V3, "b");
    harness.apply(vec![spec_b.clone()]).await;
    assert!(
        !collector_series_exists(&metrics, "bmp_collector_connected", addr_a),
        "removed collector gauge survived the live change"
    );
    assert!(
        collector_series_exists(&metrics, "bmp_collector_connected", addr_b),
        "new collector gauge is missing"
    );
    let mut stream_b = accept_within(&listener_b).await;
    assert_eq!(read_bmp(&mut stream_b).await, initiation(&spec_b));
    wait_for(|| {
        gauge_value(&metrics, "bmp_collector_connected", addr_b) == 1
            && harness
                .status
                .snapshot()
                .first()
                .is_some_and(|row| row.connected && row.address == addr_b.to_string())
    })
    .await;

    // Removing the collector removes both the gauge and the status row.
    harness.apply(Vec::new()).await;
    assert!(
        !collector_series_exists(&metrics, "bmp_collector_connected", addr_b),
        "removed collector gauge survived removal"
    );
    assert_eq!(harness.status.snapshot(), Vec::new());
    drop(stream_a);
    drop(stream_b);
    harness.shutdown().await;
}

/// A failed connection records its reason on the collector's status row,
/// while the gauge stays 0 and the series remains present.
#[tokio::test]
async fn live_collector_connect_failure_is_visible_in_status() {
    let (listener, addr) = bind_listener().await;
    drop(listener);
    let metrics = BgpMetrics::new();
    let harness = spawn_live(metrics.clone());
    let spec = live_spec(addr, BmpVersion::V3, "down");
    harness.apply(vec![spec]).await;
    wait_for(|| {
        harness
            .status
            .snapshot()
            .first()
            .is_some_and(|row| !row.connected && row.last_error.is_some())
    })
    .await;
    let error = harness.status.snapshot()[0].last_error.clone().unwrap();
    assert!(
        error.contains("refused") || error.contains("Connection"),
        "unexpected error text: {error}"
    );
    assert_eq!(gauge_value(&metrics, "bmp_collector_connected", addr), 0);
    assert!(collector_series_exists(
        &metrics,
        "bmp_collector_connected",
        addr
    ));
    harness.shutdown().await;
}

/// A collector that fails once and then accepts a connection becomes
/// connected and clears its recorded error.
#[tokio::test]
async fn live_collector_connect_failure_then_success_clears_error() {
    let (listener, addr) = bind_listener().await;
    drop(listener);
    let metrics = BgpMetrics::new();
    let harness = spawn_live(metrics.clone());
    let spec = live_spec(addr, BmpVersion::V3, "recover");
    harness.apply(vec![spec.clone()]).await;
    wait_for(|| {
        harness
            .status
            .snapshot()
            .first()
            .is_some_and(|row| !row.connected && row.last_error.is_some())
    })
    .await;
    assert_eq!(gauge_value(&metrics, "bmp_collector_connected", addr), 0);

    let listener = TcpListener::bind(addr).await.unwrap();
    let mut stream = accept_within(&listener).await;
    assert_eq!(read_bmp(&mut stream).await, initiation(&spec));
    wait_for(|| {
        gauge_value(&metrics, "bmp_collector_connected", addr) == 1
            && harness
                .status
                .snapshot()
                .first()
                .is_some_and(|row| row.connected && row.last_error.is_none())
    })
    .await;
    assert_eq!(
        harness.status.snapshot(),
        vec![BmpCollectorStatus {
            address: addr.to_string(),
            connected: true,
            last_error: None,
        }]
    );
    drop(stream);
    drop(listener);
    harness.shutdown().await;
}

/// An idle collector close disconnects the client and clears both surfaces
/// without an outgoing write or a control-channel notification.
#[tokio::test]
async fn live_collector_idle_eof_marks_disconnected_and_gauge_zero() {
    let (listener, addr) = bind_listener().await;
    let metrics = BgpMetrics::new();
    let harness = spawn_live(metrics.clone());
    let spec = live_spec(addr, BmpVersion::V3, "idle");
    harness.apply(vec![spec.clone()]).await;
    let mut stream = accept_within(&listener).await;
    assert_eq!(read_bmp(&mut stream).await, initiation(&spec));
    wait_for(|| gauge_value(&metrics, "bmp_collector_connected", addr) == 1).await;
    drop(stream);
    drop(listener);
    wait_for(|| {
        gauge_value(&metrics, "bmp_collector_connected", addr) == 0
            && harness.status.snapshot().first().is_some_and(|row| {
                !row.connected
                    && row.last_error.as_deref() == Some("collector closed the connection")
            })
    })
    .await;
    harness.shutdown().await;
}

/// While a change waits for its sources, the list already shows the new
/// collectors, and a collector that stays keeps its connection.
#[tokio::test]
async fn live_change_lists_collectors_that_still_wait_for_their_sources() {
    let (kept_listener, kept_addr) = bind_listener().await;
    let (_changed_listener, changed_addr) = bind_listener().await;
    let (_added_listener, added_addr) = bind_listener().await;
    let metrics = BgpMetrics::new();
    let harness = spawn_live(metrics.clone());
    let kept = live_spec(kept_addr, BmpVersion::V3, "kept");
    harness
        .apply(vec![
            kept.clone(),
            live_spec(changed_addr, BmpVersion::V3, "old"),
        ])
        .await;
    let _stream = accept_within(&kept_listener).await;
    wait_for(|| {
        gauge_value(&metrics, "bmp_collector_connected", kept_addr) == 1
            && gauge_value(&metrics, "bmp_collector_connected", changed_addr) == 1
    })
    .await;

    let target = vec![
        live_spec(added_addr, BmpVersion::V3, "added"),
        live_spec(changed_addr, BmpVersion::V4, "new"),
        kept,
    ];
    harness.update(target, true).await;
    let rows: Vec<_> = harness
        .status
        .snapshot()
        .into_iter()
        .map(|row| (row.address, row.connected))
        .collect();
    assert_eq!(
        rows,
        [
            (added_addr.to_string(), false),
            (changed_addr.to_string(), false),
            (kept_addr.to_string(), true),
        ]
    );
    for (addr, value) in [(added_addr, 0), (changed_addr, 0), (kept_addr, 1)] {
        assert!(collector_series_exists(
            &metrics,
            "bmp_collector_connected",
            addr
        ));
        assert_eq!(
            gauge_value(&metrics, "bmp_collector_connected", addr),
            value
        );
    }
    assert!(
        collector_series_exists(&metrics, "bmp_replay_attempts_total", changed_addr),
        "a changed collector keeps its counters"
    );
    harness.shutdown().await;
}

/// Same-address replacement starts a fresh row; the retired client's drop
/// cannot clear the replacement's connected state.
#[tokio::test]
async fn live_same_address_replacement_keeps_new_connected_state() {
    let (listener, addr) = bind_listener().await;
    let metrics = BgpMetrics::new();
    let harness = spawn_live(metrics.clone());
    let old_spec = live_spec(addr, BmpVersion::V3, "old");
    harness.apply(vec![old_spec.clone()]).await;
    let mut old_stream = accept_within(&listener).await;
    assert_eq!(read_bmp(&mut old_stream).await, initiation(&old_spec));
    wait_for(|| gauge_value(&metrics, "bmp_collector_connected", addr) == 1).await;

    let new_spec = live_spec(addr, BmpVersion::V3, "new");
    harness.apply(vec![new_spec.clone()]).await;
    let mut new_stream = accept_within(&listener).await;
    assert_eq!(read_bmp(&mut new_stream).await, initiation(&new_spec));
    assert_eq!(
        read_bmp(&mut old_stream).await,
        termination(4, "collector removed from configuration", old_spec.version)
    );
    wait_for(|| {
        gauge_value(&metrics, "bmp_collector_connected", addr) == 1
            && harness
                .status
                .snapshot()
                .first()
                .is_some_and(|row| row.connected)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(gauge_value(&metrics, "bmp_collector_connected", addr), 1);
    assert!(harness.status.snapshot()[0].connected);
    drop(new_stream);
    drop(listener);
    harness.shutdown().await;
}

/// A Loc-RIB live-buffer overflow fences the collector generation. The
/// client ends the connection and clears both surfaces even though the
/// manager rejects the late disconnect notification as stale.
#[tokio::test]
async fn live_loc_rib_overflow_fence_clears_connected_state() {
    let (listener, addr) = bind_listener().await;
    let metrics = BgpMetrics::new();
    let (dump_tx, mut dump_rx) = mpsc::channel::<BmpDumpRequest>(4);
    let harness = spawn_live_with_loc_rib(metrics.clone(), loc_rib_config(), dump_tx);
    let mut spec = live_spec(addr, BmpVersion::V3, "overflow");
    spec.filter.loc_rib = true;
    spec.reconnect_interval = 30;
    harness.apply(vec![spec.clone()]).await;
    let mut stream = accept_within(&listener).await;
    assert_eq!(read_bmp(&mut stream).await, initiation(&spec));
    let _peer_up = tokio::time::timeout(Duration::from_secs(2), read_bmp(&mut stream))
        .await
        .expect("Loc-RIB Peer Up bootstrap");
    let _dump_request = tokio::time::timeout(Duration::from_secs(2), dump_rx.recv())
        .await
        .expect("initial Loc-RIB dump request")
        .expect("dump request channel closed");
    wait_for(|| gauge_value(&metrics, "bmp_collector_connected", addr) == 1).await;

    for _ in 0..LOC_RIB_DUMP_LIVE_BUFFER_CAP {
        harness
            .event_tx
            .send(BmpEvent::LocRibStats { per_family: vec![] })
            .await
            .unwrap();
    }
    harness
        .event_tx
        .send(BmpEvent::LocRibStats { per_family: vec![] })
        .await
        .unwrap();
    wait_for(|| {
        gauge_value(&metrics, "bmp_collector_connected", addr) == 0
            && harness
                .status
                .snapshot()
                .first()
                .is_some_and(|row| !row.connected)
    })
    .await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert_eq!(gauge_value(&metrics, "bmp_collector_connected", addr), 0);
    drop(stream);
    drop(listener);
    harness.shutdown().await;
}

/// Coordinated shutdown reaps the configured status row and gauge.
#[tokio::test]
async fn live_manager_shutdown_leaves_no_connected_collector_state() {
    let (listener, addr) = bind_listener().await;
    let metrics = BgpMetrics::new();
    let harness = spawn_live(metrics.clone());
    let spec = live_spec(addr, BmpVersion::V3, "shutdown");
    harness.apply(vec![spec.clone()]).await;
    let mut stream = accept_within(&listener).await;
    assert_eq!(read_bmp(&mut stream).await, initiation(&spec));
    wait_for(|| gauge_value(&metrics, "bmp_collector_connected", addr) == 1).await;
    let status = harness.status.clone();
    harness.shutdown().await;
    assert_eq!(status.snapshot(), Vec::new());
    assert!(!collector_series_exists(
        &metrics,
        "bmp_collector_connected",
        addr
    ));
}
