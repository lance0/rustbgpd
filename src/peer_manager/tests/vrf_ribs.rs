use super::*;

/// A manager with the global RIB and one RIB for each of `vrfs`, whose
/// mailbox has room for `room` updates.
fn manager(
    vrfs: &[(&str, usize)],
) -> (
    PeerManager,
    mpsc::Receiver<RibUpdate>,
    Vec<mpsc::Receiver<RibUpdate>>,
) {
    let (_tx, rx) = mpsc::channel(16);
    let (rib_tx, rib_rx) = mpsc::channel(64);
    let mut mgr = PeerManager::new(
        rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
    );
    let receivers = vrfs
        .iter()
        .map(|(vrf, room)| {
            let (tx, rx) = mpsc::channel(*room);
            let table = crate::vrf_runtime::VrfTable {
                rib_tx: tx,
                forwarding_state: Arc::new(crate::forwarding_state::ForwardingState::for_vrf(&[])),
            };
            mgr.vrf_ribs.0.insert((*vrf).into(), VrfRib::new(table));
            rx
        })
        .collect();
    (mgr, rib_rx, receivers)
}

fn config(addr: IpAddr, vrf: Option<&str>) -> PeerManagerNeighborConfig {
    PeerManagerNeighborConfig {
        vrf: vrf.map(Arc::from),
        ..make_config(addr, 65002)
    }
}

fn in_vrf(addr: IpAddr, vrf: &str) -> PeerKey {
    PeerKey::new(addr, None, Some(vrf.into()))
}

/// The neighbors whose deletion or release `rx` holds.
fn ended(rx: &mut mpsc::Receiver<RibUpdate>) -> Vec<PeerId> {
    std::iter::from_fn(|| rx.try_recv().ok())
        .filter_map(|update| match update {
            RibUpdate::PeerDeleted { peer, .. } | RibUpdate::ReleasePeer { peer } => Some(peer),
            _ => None,
        })
        .collect()
}

#[tokio::test]
async fn a_full_vrf_rib_delays_no_other_table() {
    let (mut mgr, mut global_rx, mut vrf_rx) = manager(&[("blue", 1), ("red", 64)]);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let (global, blue, red) = (key(addr), in_vrf(addr, "blue"), in_vrf(addr, "red"));
    for vrf in [None, Some("blue"), Some("red")] {
        mgr.add_peer(config(addr, vrf)).await.unwrap();
    }
    let ids = [&global, &blue, &red].map(|peer| mgr.rib_peer_of(peer));
    for rx in std::iter::once(&mut global_rx).chain(&mut vrf_rx) {
        while rx.try_recv().is_ok() {}
    }
    let (reply, _answer) = oneshot::channel();
    mgr.rib_for(&blue)
        .try_send(RibUpdate::QueryLocRibCount { reply })
        .expect("fills the mailbox of blue");

    mgr.delete_peer(blue.clone(), false).await.unwrap();
    assert!(mgr.deferred_rib.queue.is_empty());
    assert_eq!(mgr.vrf_ribs.0["blue"].deferred.queue.len(), 2);
    assert!(mgr.refuse_inbound_behind_deferred_cleanup(&blue, false));
    for other in [&global, &red] {
        assert!(!mgr.refuse_inbound_behind_deferred_cleanup(other, false));
        mgr.delete_peer(other.clone(), false).await.unwrap();
    }
    assert_eq!(ended(&mut global_rx), [ids[0], ids[0]]);
    assert_eq!(ended(&mut vrf_rx[1]), [ids[2], ids[2]]);

    // The cleanup of blue follows in order once its RIB reads again.
    assert!(vrf_rx[0].try_recv().is_ok());
    for _ in 0..2 {
        assert!(mgr.vrf_ribs.ready());
        assert!(mgr.vrf_ribs.send_oldest().await);
        assert_eq!(ended(&mut vrf_rx[0]), [ids[1]]);
    }
    assert!(!mgr.vrf_ribs.ready());
}

#[tokio::test]
async fn deferred_updates_go_to_whichever_vrf_has_room() {
    let (mut mgr, _global_rx, mut vrf_rx) = manager(&[("blue", 1), ("red", 1)]);
    for vrf in ["blue", "red"] {
        for _ in 0..2 {
            let (reply, _answer) = oneshot::channel();
            let update = RibUpdate::QueryLocRibCount { reply };
            mgr.defer_rib_update_in(Some(vrf), None, update).unwrap();
        }
    }
    tokio::select! {
        biased;
        _ = mgr.vrf_ribs.send_oldest() => panic!("both mailboxes are full"),
        () = tokio::task::yield_now() => {}
    }
    assert!(vrf_rx[1].try_recv().is_ok(), "red reads one");
    assert!(mgr.vrf_ribs.send_oldest().await);
    assert!(mgr.vrf_ribs.0["red"].deferred.queue.is_empty());
    assert_eq!(mgr.vrf_ribs.0["blue"].deferred.queue.len(), 1);

    drop(vrf_rx.remove(0));
    assert!(!mgr.vrf_ribs.send_oldest().await, "the RIB of blue exited");
    assert!(!mgr.vrf_ribs.ready());
}

/// A VRF without a RIB must lose its neighbors' updates, not hand them to the
/// global table.
#[tokio::test]
async fn a_neighbor_of_a_vrf_without_a_rib_reaches_no_table() {
    let (mut mgr, mut global_rx, mut vrf_rx) = manager(&[("blue", 64)]);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let gone = in_vrf(addr, "gone");
    mgr.add_peer(config(addr, Some("gone"))).await.unwrap();
    assert!(mgr.rib_for(&gone).is_closed());
    assert!(mgr.rib_of(mgr.rib_peer_of(&gone)).is_closed());
    mgr.delete_peer(gone, false).await.unwrap();
    assert!(global_rx.try_recv().is_err());
    assert!(vrf_rx[0].try_recv().is_err());
}

#[tokio::test]
async fn an_export_policy_moves_in_the_rib_of_the_neighbor() {
    let (mut mgr, mut global_rx, mut vrf_rx) = manager(&[("blue", 64)]);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let blue = in_vrf(addr, "blue");
    mgr.add_peer(config(addr, Some("blue"))).await.unwrap();
    while vrf_rx[0].try_recv().is_ok() {}
    while global_rx.try_recv().is_ok() {}
    let peer = mgr.rib_peer_of(&blue);
    let mut blue_rx = vrf_rx.remove(0);
    let rib = tokio::spawn(async move {
        let Some(RibUpdate::ReplacePeerExportPolicy { peer, reply, .. }) = blue_rx.recv().await
        else {
            panic!("the replacement goes to the RIB of blue");
        };
        let _ = reply.send(Ok(()));
        peer
    });
    mgr.replace_peer_export_policy_in_rib(peer, None, None, None, OperatorReadAdmission::Served)
        .await
        .unwrap();
    assert_eq!(rib.await.unwrap(), peer);
    assert!(global_rx.try_recv().is_err());
}

/// Each RIB gets the holds of its own neighbors, and an empty set clears all.
#[tokio::test]
async fn export_holds_and_dataset_changes_reach_every_rib() {
    let (mut mgr, global_rx, mut vrf_rx) = manager(&[("blue", 64)]);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let (global, blue) = (key(addr), in_vrf(addr, "blue"));
    let ribs = [global_rx, vrf_rx.remove(0)].map(|mut rx| {
        tokio::spawn(async move {
            let (mut holds, mut dataset) = (Vec::new(), Vec::new());
            while let Some(update) = rx.recv().await {
                match update {
                    RibUpdate::SetExportReloadHolds { peers, reply } => {
                        holds.push(peers.into_iter().collect::<Vec<_>>());
                        let _ = reply.send(());
                    }
                    RibUpdate::ReevaluatePeerExportPolicies { peers, reply, .. } => {
                        dataset.push(peers.len());
                        let _ = reply.send(Ok(()));
                    }
                    _ => {}
                }
            }
            (holds, dataset)
        })
    });
    let endpoints = [&global, &blue].map(PeerKey::rib_endpoint);
    mgr.set_export_reload_holds(endpoints.iter().cloned().collect())
        .await
        .unwrap();
    mgr.set_export_reload_holds(BTreeSet::new()).await.unwrap();
    mgr.reevaluate_dataset_exports(vec![blue], OperatorReadAdmission::Served, None)
        .await
        .unwrap_or_else(|_| panic!("every RIB answers"));
    drop(mgr);
    let [global_rib, blue_rib] = ribs;
    let [global_holds, blue_holds] = endpoints.map(|endpoint| vec![vec![endpoint], vec![]]);
    assert_eq!(global_rib.await.unwrap(), (global_holds, vec![0]));
    assert_eq!(blue_rib.await.unwrap(), (blue_holds, vec![1]));
}

/// Two neighbors can have one address: an event must say which one it means.
#[tokio::test]
async fn lifecycle_events_name_the_vrf() {
    let (mut mgr, _global_rx, _vrf_rx) = manager(&[("blue", 64)]);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    for vrf in [None, Some("blue")] {
        mgr.add_peer(config(addr, vrf)).await.unwrap();
        let peer = PeerKey::new(addr, None, vrf.map(Arc::from));
        mgr.disable_peer(peer, None).await.unwrap();
    }
    let disabled: Vec<_> = (mgr.session_event_history.iter())
        .filter(|event| event.event_type == SessionLifecycleEventType::PeerDisabled)
        .map(|event| event.reason.as_str())
        .collect();
    assert_eq!(
        disabled,
        ["peer 10.0.0.2 disabled", "peer vrf=blue/10.0.0.2 disabled"]
    );
}

/// As the daemon's: a parked VRF resumes, a new one gets its RIB.
fn opener(runtimes: &crate::vrf_runtime::VrfRuntimes) -> crate::vrf_runtime::VrfOpener {
    let vrfs = runtimes.clone();
    Box::new(move |config, vrf| {
        let tables = config.vrf_fib_tables(vrf);
        if let Some(known) = vrfs.resume(vrf, &tables) {
            return known;
        }
        let (senders, receivers) = crate::vrf_runtime::rib_channels(16);
        let rib = rustbgpd_rib::RibManager::new(
            receivers.updates,
            receivers.queries,
            None,
            None,
            vrfs.metrics(),
        );
        let forwarding = crate::forwarding_state::ForwardingState::for_vrf(&[]);
        vrfs.open(vrf.clone(), tables, senders, rib, Arc::new(forwarding))
            .ok_or_else(|| "stopping".to_string())
    })
}

fn with_blue(config: &Config, table_id: u32) -> Config {
    let row = format!("name = \"blue\"\ndevice = \"vrf-blue\"\ntable_id = {table_id}");
    Config {
        vrfs: vec![toml::from_str(&row).unwrap()],
        ..config.clone()
    }
}

/// A configuration opens the VRFs it adds and parks those it removes. A parked
/// VRF comes back with the same RIB, but not with another table.
#[tokio::test]
async fn a_configuration_opens_and_parks_vrfs() {
    let (mut mgr, _global_rx, _) = manager(&[]);
    let (runtimes, mut ended) = crate::vrf_runtime::VrfRuntimes::new(BgpMetrics::new(), None);
    let served = runtimes.state_reader();
    mgr = mgr.with_vrf_opener(runtimes.clone(), opener(&runtimes));
    let without = mgr.current_config.clone();
    let blue = |table_id| with_blue(&without, table_id);
    let names = || served().into_iter().map(|row| row.name).collect::<Vec<_>>();

    mgr.open_vrfs(&blue(1001)).unwrap();
    mgr.replace_current_config(blue(1001));
    mgr.park_vrfs();
    assert_eq!(names(), ["blue"]);
    let addr = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    mgr.add_peer(config(addr, Some("blue"))).await.unwrap();
    let rib = mgr.vrf_ribs.0["blue"].tx.clone();

    // Not while a neighbor is left.
    mgr.replace_current_config(without.clone());
    mgr.park_vrfs();
    assert_eq!(names(), ["blue"]);
    mgr.delete_peer(in_vrf(addr, "blue"), false).await.unwrap();
    mgr.park_vrfs();
    assert_eq!(names(), [""; 0]);

    let error = mgr.open_vrfs(&blue(1002)).unwrap_err();
    assert!(error.contains("restart"), "{error}");
    assert_eq!(names(), [""; 0]);
    let mut renamed = blue(1001);
    renamed.vrfs[0].name = "navy".into();
    let error = mgr.open_vrfs(&renamed).unwrap_err();
    assert!(error.contains("\"blue\" had this device"), "{error}");
    mgr.open_vrfs(&blue(1001)).unwrap();
    assert_eq!(names(), ["blue"]);
    assert!(mgr.vrf_ribs.0["blue"].tx.same_channel(&rib));

    // A reload that failed after this left the VRF open. The next one does not
    // take it with another table.
    assert!(mgr.open_vrfs(&blue(1002)).is_err());
    assert_eq!(names(), [""; 0]);
    // A refused VRF takes back the one opened before it.
    let mut two = blue(1002);
    let mut first = two.vrfs[0].clone();
    first.name = "amber".into();
    first.table_id = 1004;
    first.device = "vrf-amber".into();
    two.vrfs.insert(0, first);
    assert!(mgr.open_vrfs(&two).is_err());
    assert_eq!(names(), [""; 0]);
    runtimes.begin_close().await;
    let mut green = blue(1003);
    green.vrfs[0].name = "green".into();
    green.vrfs[0].device = "vrf-green".into();
    assert!(mgr.open_vrfs(&green).is_err(), "the daemon is stopping");
    assert!(ended.try_recv().is_err(), "no RIB ended by itself");
}

/// A running manager that starts without VRFs, and the VRFs it opens.
async fn running(
    config: &Config,
) -> (
    mpsc::Sender<PeerManagerCommand>,
    mpsc::Sender<InternalCommand>,
    crate::vrf_runtime::VrfRuntimes,
    tokio::task::JoinHandle<()>,
) {
    let (tx, rx) = mpsc::channel(8);
    let (internal_tx, internal_rx) = mpsc::channel(8);
    let (rib_tx, mut rib_rx) = mpsc::channel(8);
    let (runtimes, _ended) = crate::vrf_runtime::VrfRuntimes::new(BgpMetrics::new(), None);
    let mgr = PeerManager::new_with_config(
        rx,
        internal_rx,
        65001,
        Ipv4Addr::new(10, 0, 0, 1),
        None,
        None,
        BgpMetrics::new(),
        rib_tx,
        None,
        None,
        config.clone(),
    )
    .with_vrf_opener(runtimes.clone(), opener(&runtimes));
    let task = tokio::spawn(mgr.run());
    acknowledge_initial_dampening_owners(&mut rib_rx).await;
    (tx, internal_tx, runtimes, task)
}

/// Each way in which a running manager adopts or refuses a configuration
/// leaves the VRFs of the configuration in force, and no other.
#[tokio::test]
async fn a_running_manager_keeps_the_vrfs_of_its_configuration() {
    let without = make_dynamic_manager_config();
    let blue = with_blue(&without, 1001);
    let (tx, internal_tx, runtimes, task) = running(&without).await;
    let served = runtimes.state_reader();
    let shown = || {
        let listed = !served().is_empty();
        let readable = format!("{:?}", runtimes.served()).contains("blue");
        assert_eq!(listed, readable, "the status and the route reads agree");
        listed
    };
    let stage = async |config: &Config| {
        let (reply, done) = oneshot::channel();
        let stage = InternalCommand::StageTransactionConfig {
            candidate: Box::new(config.clone()),
            scope: TransactionConfigScope::FullRestore,
            reply,
        };
        internal_tx.send(stage).await.unwrap();
        done.await.unwrap()
    };
    let commit = async || {
        let (reply, done) = oneshot::channel();
        let commit = PeerManagerCommand::CommitConfigSnapshotStage { reply };
        tx.send(commit).await.unwrap();
        done.await.unwrap().unwrap();
    };
    let adopt = async |config: &Config| {
        let (ack, done) = oneshot::channel();
        let adopt = InternalCommand::ReplaceConfigSnapshot {
            config: Box::new(config.clone()),
            deletions: Vec::new(),
            ack: Some(ack),
        };
        internal_tx.send(adopt).await.unwrap();
        done.await.unwrap().unwrap();
    };
    let preflight = async |config: &Config| {
        let (reply, done) = oneshot::channel();
        let preflight = InternalCommand::PreflightReloadGeneration {
            candidate: Box::new(config.clone()),
            route: std::sync::Weak::new(),
            reply,
        };
        internal_tx.send(preflight).await.unwrap();
        done.await.unwrap()
    };

    let Ok(rollback) = stage(&blue).await else {
        panic!("the stage of a new VRF was refused");
    };
    assert!(shown(), "open before the commit");
    let (reply, done) = oneshot::channel();
    let restore = InternalCommand::RestoreTransactionConfig { rollback, reply };
    internal_tx.send(restore).await.unwrap();
    done.await.unwrap().unwrap();
    assert!(!shown(), "a transaction that is undone");

    let mut refused = blue.clone();
    let mut neighbor = config_neighbor("192.0.2.1".parse().unwrap(), 65002);
    neighbor.conditional_advertisements = vec!["missing".into()];
    refused.neighbors.push(neighbor);
    assert!(stage(&refused).await.is_err());
    assert!(!shown(), "a transaction that is refused");

    assert!(stage(&blue).await.is_ok());
    commit().await;
    assert!(shown(), "a transaction that adds the VRF");
    assert!(stage(&without).await.is_ok());
    assert!(shown(), "the removal is not committed yet");
    commit().await;
    assert!(!shown(), "a transaction that removes the VRF");

    preflight(&blue).await.unwrap();
    adopt(&blue).await;
    assert!(shown(), "a reload that adds the VRF");
    adopt(&without).await;
    assert!(!shown(), "a reload that removes the VRF");

    drop(tx);
    drop(internal_tx);
    task.await.unwrap();
}

/// A reload opens a new VRF in its preflight. Without a RIB the outbound
/// maximum then refuses the reload: the VRF closes again.
#[tokio::test]
async fn a_reload_refused_after_its_preflight_closes_the_new_vrf() {
    let without = make_dynamic_manager_config();
    let uds = without.global.telemetry.grpc_uds.clone();
    let (tx, internal_tx, runtimes, task) = running(&without).await;
    let with_vrf = with_blue(&without, 1001);
    let mut limited = with_vrf.clone();
    let mut neighbor = config_neighbor("192.0.2.1".parse().unwrap(), 65002);
    neighbor.max_prefixes_out_ipv4_unicast = std::num::NonZero::new(10);
    limited.neighbors.push(neighbor);
    let no_rib = mpsc::channel(1).0;
    for (desired, opened) in [(with_vrf, true), (limited, false)] {
        let outcome = crate::reload::reload_config_with_tcp_ao(
            crate::reload::SighupReloadPlan {
                running_cluster_id: None,
                baseline_runtime: without.clone(),
                desired: crate::config::AcceptedConfigSnapshot::from_config_for_test(desired),
                honor_redrive: crate::reload::HonorRedrive::default(),
            },
            None,
            uds.as_ref(),
            &tx,
            Some(&internal_tx),
            Some(&no_rib),
            None,
            None,
            None,
            None,
        )
        .await;
        let outcome = format!("{outcome:?}");
        assert_eq!(
            !outcome.contains("prefix_limit.prepare"),
            opened,
            "{outcome}"
        );
        // The manager answers in order, so it has taken what the reload sent.
        let (reply, done) = oneshot::channel();
        let ask = InternalCommand::PendingStops { reply };
        internal_tx.send(ask).await.unwrap();
        done.await.unwrap();
        assert_eq!(!runtimes.state_reader()().is_empty(), opened, "{outcome}");
    }
    drop(tx);
    drop(internal_tx);
    task.await.unwrap();
}

/// The last neighbors of a VRF take its kernel routes with them. That loss is
/// on disk for the longest time that an OPEN in this VRF let one of them hold our
/// routes, and 40 minutes for the removal. A VRF that keeps or gains a neighbor
/// records none.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn the_last_neighbors_of_a_vrf_record_its_forwarding_loss() {
    use rustbgpd_transport::LocalForwardingState as _;
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::{Duration, Instant};
    let [first, second, other] = [2, 3, 4].map(|host| IpAddr::V4(Ipv4Addr::new(10, 0, 0, host)));
    for by_reload in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let pinned = crate::PinnedRuntimeStateDirectory::prepare(dir.path()).unwrap();
        let store = crate::GrRestartMarkerStore::new(Arc::new(pinned));
        let lost = |vrf: &str| {
            let until = Instant::now() + Duration::from_secs(1);
            store.for_vrf(vrf).inherited_losses(until)
        };
        let (mut mgr, _global_rx, _vrf_rx) = manager(&[("blue", 64), ("red", 64)]);
        for vrf in ["blue", "red"] {
            let ipv4 = [(Afi::Ipv4, Safi::Unicast)];
            let state = crate::forwarding_state::ForwardingState::for_vrf(&ipv4)
                .with_restart_loss(store.for_vrf(vrf).restart_loss(Instant::now()));
            state.advertise_retention(Duration::from_mins(62));
            mgr.vrf_ribs.0.get_mut(vrf).unwrap().forwarding_state = Arc::new(state);
            for address in [first, second] {
                mgr.add_peer(config(address, Some(vrf))).await.unwrap();
            }
        }
        let [blue, red] = ["blue", "red"].map(|vrf| [in_vrf(first, vrf), in_vrf(second, vrf)]);
        if by_reload {
            let next = vec![config(other, Some("red"))];
            let removed = [&blue[..1], &red].concat();
            mgr.reconcile_peers(next, removed, Vec::new()).await;
            assert_eq!((lost("blue"), lost("red")), ([None; 4], [None; 4]));
            mgr.reconcile_peers(Vec::new(), blue[1..].to_vec(), Vec::new())
                .await;
        } else {
            mgr.delete_peer_runtime(blue[0].clone(), false)
                .await
                .unwrap();
            assert_eq!(lost("blue"), [None; 4]);
            mgr.delete_peer_runtime(blue[1].clone(), false)
                .await
                .unwrap();
        }
        let [Some(end), None, None, None] = lost("blue") else {
            panic!("{:?}", lost("blue"));
        };
        let left = end.saturating_duration_since(Instant::now()).as_secs();
        assert!((6090..=6120).contains(&left), "{left}");
        assert_eq!(lost("red"), [None; 4]);
    }
}

/// A loss counts the timers of the neighbors in its own VRF, before their first
/// OPEN and also in a VRF that the same reload adds.
#[cfg(target_os = "linux")]
#[tokio::test]
async fn a_forwarding_loss_counts_the_timers_of_its_vrf() {
    use std::os::unix::fs::PermissionsExt as _;
    use std::time::{Duration, Instant};
    let dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let pinned = crate::PinnedRuntimeStateDirectory::prepare(dir.path()).unwrap();
    let store = crate::GrRestartMarkerStore::new(Arc::new(pinned));
    let (mut mgr, _global_rx, _) = manager(&[]);
    let (runtimes, _ended) = crate::vrf_runtime::VrfRuntimes::new(BgpMetrics::new(), None);
    mgr = mgr.with_vrf_opener(runtimes.clone(), opener(&runtimes));
    let mut next = with_blue(&mgr.current_config, 1001);
    let mut red = next.vrfs[0].clone();
    red.name = "red".into();
    red.device = "vrf-red".into();
    red.table_id = 1002;
    next.vrfs.push(red);
    mgr.open_vrfs(&next).unwrap();
    for vrf in ["blue", "red"] {
        let state =
            crate::forwarding_state::ForwardingState::for_vrf(&[(Afi::Ipv4, Safi::Unicast)])
                .with_restart_loss(store.for_vrf(vrf).restart_loss(Instant::now()));
        mgr.vrf_ribs.0.get_mut(vrf).unwrap().forwarding_state = Arc::new(state);
    }
    let address = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let neighbor = |vrf, llgr_stale_time| PeerManagerNeighborConfig {
        graceful_restart: true,
        gr_restart_time: 120,
        llgr_stale_time,
        ..config(address, Some(vrf))
    };
    let added = vec![neighbor("blue", 0), neighbor("red", 3600)];
    mgr.reconcile_peers(added, Vec::new(), Vec::new()).await;
    // A later reload gives one neighbor a longer time.
    let changed = vec![neighbor("blue", 600)];
    mgr.reconcile_peers(Vec::new(), Vec::new(), changed).await;
    let removed = vec![in_vrf(address, "blue"), in_vrf(address, "red")];
    mgr.reconcile_peers(Vec::new(), removed, Vec::new()).await;
    for (vrf, minutes) in [("blue", 12 + 40), ("red", 62 + 40)] {
        let until = Instant::now() + Duration::from_secs(1);
        let end = store.for_vrf(vrf).inherited_losses(until)[0].unwrap();
        let left = end.saturating_duration_since(Instant::now()).as_secs();
        assert!(
            (minutes * 60 - 30..=minutes * 60).contains(&left),
            "{vrf}: {left}"
        );
    }
    let global = &mgr.local_forwarding_state;
    assert!(global.advertised_retention().is_zero());
}

/// A new VRF device resets a passive neighbor as well: it stays passive and
/// enabled, and waits for the next connection.
#[tokio::test]
async fn a_new_device_resets_a_passive_neighbor() {
    let (mut mgr, _global_rx, _vrf_rx) = manager(&[("blue", 64)]);
    let address = IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2));
    let mut neighbor = config(address, Some("blue"));
    neighbor.session_options.passive = Some(true);
    mgr.add_peer(neighbor).await.unwrap();
    mgr.reset_vrf("blue").await;
    let managed = &mgr.peers[&in_vrf(address, "blue")];
    assert!(managed.enabled && managed.transport_config.peer.passive);
}
