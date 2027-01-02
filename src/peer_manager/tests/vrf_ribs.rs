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
