//! A scoped address change is a deletion and an addition, not a rename.
use super::*;

fn scoped(address: &str, interface: &str) -> Config {
    load_test_config(&format!(
        "{BASE}[[neighbors]]\naddress = \"{address}\"\ninterface = \"{interface}\"\nremote_asn = {SOURCE_ASN}\n"
    ))
}

async fn check(walk: &Intent, address: &str, disabled: bool, drained: bool) {
    let peers = walk
        .ask(|reply| PeerManagerCommand::ListPeers { reply })
        .await;
    let [peer] = peers.as_slice() else {
        panic!("expected only {address}%lo");
    };
    assert_eq!(peer.address, address.parse::<IpAddr>().unwrap());
    assert_eq!(peer.interface.as_deref(), Some("lo"));
    assert_eq!(peer.enabled, !disabled);
    assert_eq!(peer.graceful_shutdown_advertise_intent, drained);
}

#[tokio::test]
async fn a_scoped_neighbor_keeps_its_own_requests_on_undo() {
    let old = "fe80::1";
    let new = "fe80::2";
    let shape = Shape {
        wide: false,
        ..START
    };
    let mut walk = Box::pin(Intent::with_config(
        scoped(old, "lo"),
        shape,
        0,
        Arc::default(),
        SETTLE,
    ))
    .await;
    let load = |candidate| {
        reload(
            &walk.daemon.peers,
            &walk.daemon.internal,
            &walk.daemon.rib_tx,
            candidate,
        )
    };
    let peer = PeerKey::new(old.parse().unwrap(), Some("lo".into()), None);
    walk.ask(|reply| PeerManagerCommand::DisablePeer {
        peer: peer.clone(),
        reason: None,
        reply,
    })
    .await
    .unwrap();
    walk.ask(|reply| PeerManagerCommand::SetGracefulShutdown {
        peer: Some(peer),
        enabled: true,
        reply,
    })
    .await
    .unwrap();
    assert!(!Box::pin(load(scoped(new, "rbgp-missing"))).await.unwrap());
    check(&walk, old, true, true).await;

    for save in [false, true] {
        let request = apply_request(&walk.daemon, &scoped(new, "lo"), true).await;
        let mut apply = tokio::spawn(walk.daemon.controller.clone().apply(request));
        let publish = tokio::select! {
            result = &mut apply => panic!("renumber failed before persistence: {result:?}"),
            staged = walk.staged() => staged.unwrap(),
        };
        check(&walk, new, false, false).await;
        if save {
            publish
                .send(ConfigPersistCommitOutcome::PublishedDurable)
                .unwrap();
            apply.await.unwrap().unwrap();
            walk.ask(|reply| PeerManagerCommand::SetGracefulShutdown {
                peer: None,
                enabled: false,
                reply,
            })
            .await
            .unwrap();
            walk.daemon.abort("walk").await.unwrap();
        } else {
            publish
                .send(ConfigPersistCommitOutcome::NotPublished("refused".into()))
                .unwrap();
            assert!(apply.await.unwrap().is_err());
        }
        check(&walk, old, true, !save).await;
    }
    let daemon = &walk.daemon;
    assert!(
        Box::pin(reload(
            &daemon.peers,
            &daemon.internal,
            &daemon.rib_tx,
            scoped(new, "lo")
        ))
        .await
        .unwrap()
    );
    check(&walk, new, false, false).await;
    daemon.rib_task.abort();
}
