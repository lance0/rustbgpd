use std::net::Ipv4Addr;
use std::sync::atomic::AtomicUsize;
use std::time::Duration;

use tokio::io::AsyncReadExt;
use tokio::net::{TcpListener, TcpStream};

use super::tests::{collector_series_exists, gauge_value};
use super::*;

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
    let manager = BmpManager::new(event_rx, control_rx, Vec::new(), metrics)
        .with_live_collectors(control_tx.clone(), updates_rx);
    LiveHarness {
        event_tx,
        control_tx,
        updates_tx,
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
    let manager = BmpManager::new(event_rx, control_rx, Vec::new(), metrics)
        .with_live_collectors(control_tx.clone(), updates_rx)
        .with_loc_rib(cfg, dump_tx);
    LiveHarness {
        event_tx,
        control_tx,
        updates_tx,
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
    manager.apply_live_collectors(Vec::new(), ack_tx).await;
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
    manager.apply_live_collectors(vec![new_spec], ack_tx).await;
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
    manager.apply_live_collectors(target, ack_tx).await;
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
    manager.apply_live_collectors(vec![spec], ack_tx).await;
    ack_rx.await.unwrap();
    manager.handle_event(&peer_up_event()).await;
    assert_eq!(manager.peer_up_cache.len(), 1);

    let (ack_tx, ack_rx) = tokio::sync::oneshot::channel();
    manager.apply_live_collectors(Vec::new(), ack_tx).await;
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
        .apply_live_collectors(vec![replacement], ack_tx)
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
