//! A partial honor fan-out advances the knob. Snapshot adoption must not
//! consume its retry, even when the next speaker uses the same RIB identity.
use super::*;
use crate::config::AcceptedConfigSnapshot;
use crate::peer_manager::tests::collision::{read_bgp_message, send_bgp_message};
use crate::reload::{self, HonorRedrive, SighupCompletion, SighupReloadOutcome, SighupReloadPlan};
use bytes::BytesMut;

mod combined;

#[tokio::test]
async fn sequential_honor_reload_ends_the_down_members_retention() {
    for graceful in [true, false] {
        Box::pin(honor_reload(graceful, false, false)).await;
    }
}

#[tokio::test]
async fn lost_withdrawal_names_the_peer_and_retries_on_unchanged_sighup() {
    for graceful in [true, false] {
        for reconnect in [false, true] {
            Box::pin(honor_reload(graceful, true, reconnect)).await;
        }
    }
}

/// Connect as the member and announce one route. The manager drops the
/// connection when a session answers its state query too late; connect again
/// then, as a peer does.
async fn connect(tx: &mpsc::Sender<PeerManagerCommand>, prefix: u8) -> TcpStream {
    loop {
        let started = tokio::time::Instant::now();
        if let Some(client) = try_connect(tx, prefix).await {
            return client;
        }
        assert!(
            started.elapsed() >= super::super::super::super::PEER_QUERY_TIMEOUT,
            "the connection was dropped without a late state reply"
        );
    }
}

async fn try_connect(tx: &mpsc::Sender<PeerManagerCommand>, prefix: u8) -> Option<TcpStream> {
    let (stream, mut client) = localhost_inbound_stream().await;
    tx.send(PeerManagerCommand::AcceptInbound {
        stream,
        peer_addr: sock(MEMBER),
        tcp_ao_info: None,
        tcp_ao_generation: None,
        vrf: None,
    })
    .await
    .unwrap();
    let mut buf = BytesMut::new();
    if !matches!(client.peek(&mut [0]).await, Ok(1)) {
        return None;
    }
    assert!(matches!(
        read_bgp_message(&mut client, &mut buf).await,
        Message::Open(_)
    ));
    send_bgp_message(&mut client, &Message::Open(restarting_open(MEMBER_ASN))).await;
    if !matches!(client.peek(&mut [0]).await, Ok(1)) {
        return None;
    }
    match read_bgp_message(&mut client, &mut buf).await {
        Message::Keepalive => {}
        Message::Notification(_) => return None,
        other => panic!("expected KEEPALIVE: {other:?}"),
    }
    send_bgp_message(&mut client, &Message::Keepalive).await;
    announce_burst(&mut client, prefix, 1).await;
    Some(client)
}

async fn sighup(
    tx: &mpsc::Sender<PeerManagerCommand>,
    internal: &mpsc::Sender<InternalCommand>,
    runtime: &mut Config,
    desired: &Config,
    redrive: &mut HonorRedrive,
) -> SighupCompletion {
    let trace = Arc::new(std::sync::Mutex::new(reload::SighupReloadTrace::default()));
    let outcome = reload::reload_config_with_tcp_ao_recorded(
        SighupReloadPlan {
            baseline_runtime: runtime.clone(),
            desired: AcceptedConfigSnapshot::from_config_for_test(desired.clone()),
            honor_redrive: *redrive,
            running_cluster_id: None,
        },
        runtime.global.telemetry.grpc_tcp.as_ref(),
        runtime.global.telemetry.grpc_uds.as_ref(),
        tx,
        Some(internal),
        None,
        None,
        None,
        None,
        None,
        Some(Arc::clone(&trace)),
    )
    .await;
    let SighupReloadOutcome::Acknowledged(result) = outcome else {
        panic!("honor change not acknowledged: {outcome:?}")
    };
    *runtime = result.runtime;
    let (ack, adopted) = oneshot::channel();
    internal
        .send(InternalCommand::ReplaceConfigSnapshot {
            config: Box::new(runtime.clone()),
            deletions: result.deletions,
            ack: Some(ack),
        })
        .await
        .unwrap();
    adopted.await.unwrap().unwrap();
    *redrive = redrive.after(&result.completion, &trace.lock().unwrap());
    result.completion
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AfterRefusal {
    Static,
    Retry,
    Revert,
    LostReply,
    Reconnect,
    ReconnectThenDrop,
}

#[tokio::test]
async fn static_refusal_retries_on_the_idle_session() {
    for graceful in [true, false] {
        Box::pin(refused_then_retired(graceful, AfterRefusal::Static)).await;
    }
}

#[tokio::test]
async fn refused_graceful_shutdown_is_retried_after_retirement() {
    Box::pin(refused_then_retired(true, AfterRefusal::Retry)).await;
}

#[tokio::test]
async fn refused_blackhole_is_retried_after_retirement() {
    Box::pin(refused_then_retired(false, AfterRefusal::Retry)).await;
}

#[tokio::test]
async fn reverting_a_refused_honor_change_keeps_routes_and_deadline() {
    for graceful in [true, false] {
        Box::pin(refused_then_retired(graceful, AfterRefusal::Revert)).await;
    }
}

#[tokio::test]
async fn refused_honor_retry_needs_the_rib_reply() {
    for graceful in [true, false] {
        Box::pin(refused_then_retired(graceful, AfterRefusal::LostReply)).await;
    }
}

#[tokio::test]
async fn refused_honor_retry_keeps_a_relearned_prefix_even_after_another_drop() {
    for graceful in [true, false] {
        for case in [AfterRefusal::Reconnect, AfterRefusal::ReconnectThenDrop] {
            Box::pin(refused_then_retired(graceful, case)).await;
        }
    }
}

fn assert_partial(completion: &SighupCompletion, graceful: bool, reason: &str) {
    let SighupCompletion::KnownPartial { failures } = completion else {
        panic!("expected partial: {completion:?}");
    };
    assert_eq!(failures.len(), 1);
    let bucket = if graceful {
        "honor_graceful_shutdown.apply"
    } else {
        "honor_blackhole.apply"
    };
    assert_eq!(failures[0].bucket, bucket);
    assert_eq!(failures[0].target, key(MEMBER).to_string());
    assert!(
        failures[0].error.to_string().contains(reason),
        "{failures:?}"
    );
}

async fn configure_supplier(mgr: &mut PeerManager, is_static: bool) -> Config {
    let mut runtime = if is_static {
        load_test_config(&format!(
            "{}\n[[neighbors]]\naddress = \"{MEMBER}\"\nremote_asn = {MEMBER_ASN}\npeer_group = \"ix-members\"\n",
            CONFIG.split_once("[[dynamic_neighbors]]").unwrap().0
        ))
    } else {
        load_test_config(CONFIG)
    };
    runtime.global.honor_graceful_shutdown = false;
    runtime.global.honor_blackhole = false;
    mgr.replace_current_config(runtime.clone());
    mgr.dynamic_ranges = PeerManager::parse_dynamic_ranges(&runtime);
    if is_static {
        let config = PeerManager::peer_manager_config_from_resolved(
            runtime.resolved_neighbors().unwrap().pop().unwrap(),
            false,
        );
        mgr.add_peer(config).await.unwrap();
    }
    runtime
}

async fn original_supplier(
    tx: &mpsc::Sender<PeerManagerCommand>,
    real: &mpsc::Sender<RibUpdate>,
    roster: &rustbgpd_api::import_roster::ImportRosterReader,
) -> (TcpStream, PeerId, u64) {
    let client = connect(tx, 1).await;
    tokio::time::timeout(Duration::from_secs(5), async {
        while loc_rib_count(real).await != 1 {
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("the original session supplies a route");
    let snapshot = roster.load();
    let supplier = &snapshot.peers()[0];
    (
        client,
        supplier.rib_peer.get().unwrap(),
        supplier.session_id,
    )
}

async fn refused_then_retired(graceful: bool, case: AfterRefusal) {
    let (mut mgr, real, rib) = manager_with_rib();
    let mut runtime = Box::pin(configure_supplier(&mut mgr, case == AfterRefusal::Static)).await;
    let roster = mgr.import_roster();
    let (relay, mut ends) = relay_ends(&mut mgr, case == AfterRefusal::LostReply);
    let mut desired = runtime.clone();
    desired.global.honor_graceful_shutdown = graceful;
    desired.global.honor_blackhole = !graceful;
    let (tx, rx) = mpsc::channel(2);
    let (internal, internal_rx) = mpsc::channel(1);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let actor = tokio::spawn(mgr.run());
    let mut redrive = HonorRedrive::default();
    let (mut client, peer, through) = original_supplier(&tx, &real, &roster).await;
    // A second attempt while Established must refuse again, without
    // withdrawing the first prefix or resetting the original connection.
    for _ in 0..2 {
        let result = sighup(&tx, &internal, &mut runtime, &desired, &mut redrive).await;
        assert_partial(&result, graceful, "Route Refresh");
        assert_ne!(redrive, HonorRedrive::default());
        assert!(ends.is_empty());
        assert_eq!(loc_rib_count(&real).await, 1);
    }
    announce_burst(&mut client, 2, 1).await;
    until_retention(&real, peer, |n, r| n == 2 && r.stale_routes == 0).await;
    drop(client);
    let (_, before) = until_retention(&real, peer, |n, r| {
        n == 2
            && r.stale_routes == 2
            && (case == AfterRefusal::Static || roster.load().peers().is_empty())
    })
    .await;
    assert!(before.next_deadline.is_some());

    let redial = matches!(
        case,
        AfterRefusal::Reconnect | AfterRefusal::ReconnectThenDrop
    );
    let mut successor = None;
    if redial {
        successor = Some(connect(&tx, 2).await);
        until_retention(&real, peer, |n, r| n == 2 && r.stale_routes == 1).await;
        if case == AfterRefusal::ReconnectThenDrop {
            drop(successor.take());
            until_retention(&real, peer, |_, r| {
                r.stale_routes == 2 && roster.load().peers().is_empty()
            })
            .await;
        }
    }
    if case == AfterRefusal::Revert {
        desired.global.honor_graceful_shutdown = false;
        desired.global.honor_blackhole = false;
    }
    if case == AfterRefusal::LostReply {
        let result = sighup(&tx, &internal, &mut runtime, &desired, &mut redrive).await;
        assert_partial(&result, graceful, "dropped retained-route end reply");
        assert_eq!(ends.try_recv(), Ok((peer, through)));
        assert!(ends.is_empty());
        assert_eq!(retention(&real, peer).await.stale_routes, 2);
    }
    let mut started = tokio::time::Instant::now();
    let mut retry = sighup(&tx, &internal, &mut runtime, &desired, &mut redrive).await;
    // An idle session that answered its state query too late still owes a
    // refresh, which the next reload clears.
    while started.elapsed() >= super::super::super::super::PEER_QUERY_TIMEOUT
        && matches!(retry, SighupCompletion::KnownPartial { .. })
    {
        assert_partial(&retry, graceful, "route refresh owed");
        started = tokio::time::Instant::now();
        retry = sighup(&tx, &internal, &mut runtime, &desired, &mut redrive).await;
    }
    assert!(matches!(retry, SighupCompletion::Complete), "{retry:?}");
    assert_eq!(redrive, HonorRedrive::default());
    if case == AfterRefusal::Revert {
        let after = retention(&real, peer).await;
        assert_eq!(after.stale_routes, 2);
        assert_eq!(after.next_deadline, before.next_deadline);
        assert_eq!(loc_rib_count(&real).await, 2);
    } else if case == AfterRefusal::Static {
        // The static path confirms session admission, not the RIB reply.
        until_retention(&real, peer, |n, r| n == 0 && r.stale_routes == 0).await;
    } else {
        assert_eq!(ends.try_recv(), Ok((peer, through)));
        assert_eq!(
            retention(&real, peer).await.stale_routes,
            usize::from(redial && successor.is_none())
        );
        assert_eq!(loc_rib_count(&real).await, usize::from(redial));
        if redial {
            assert_only_relearned_prefix(&real).await;
        }
    }
    assert!(ends.is_empty());
    actor.abort();
    relay.abort();
    rib.abort();
}

/// A reload that changes only an honor setting reaches the live client of
/// an accept-any range that is in our AS, as the next accept would: it is
/// asked for its routes again under the new rules, both ways.
#[tokio::test]
async fn an_honor_reload_reaches_an_internal_wildcard_member() {
    for graceful in [true, false] {
        let (mut mgr, _, rib) = manager_with_rib();
        let mut runtime = load_test_config(CONFIG);
        let mut client = internal_wildcard_member(&mut mgr, runtime.clone(), true).await;
        let (tx, rx) = mpsc::channel(2);
        let (internal, internal_rx) = mpsc::channel(1);
        mgr.rx = rx;
        mgr.internal_rx = Some(internal_rx);
        let actor = tokio::spawn(mgr.run());
        let mut redrive = HonorRedrive::default();
        let mut buf = BytesMut::new();
        for enabled in [true, false] {
            let mut desired = runtime.clone();
            if graceful {
                desired.global.honor_graceful_shutdown = enabled;
            } else {
                desired.global.honor_blackhole = enabled;
            }
            let completion = sighup(&tx, &internal, &mut runtime, &desired, &mut redrive).await;
            assert!(matches!(completion, SighupCompletion::Complete));
            let asked = tokio::time::timeout(std::time::Duration::from_secs(5), async {
                while !matches!(
                    read_bgp_message(&mut client, &mut buf).await,
                    Message::RouteRefresh(_)
                ) {}
            });
            asked.await.expect("asked for its routes again");
        }
        actor.abort();
        rib.abort();
    }
}

async fn honor_reload(graceful: bool, lose_reply: bool, redial: bool) {
    let (mut mgr, peer, rib) = fixture().await;
    let through = mgr.retained_dynamic[&key(MEMBER)].last_session.unwrap();
    let real = mgr.rib_tx.clone();
    let (relay, mut ends) = relay_ends(&mut mgr, lose_reply);
    let mut runtime = mgr.current_config.clone();
    let mut desired = runtime.clone();
    if graceful {
        desired.global.honor_graceful_shutdown = !runtime.global.honor_graceful_shutdown;
    } else {
        desired.global.honor_blackhole = !runtime.global.honor_blackhole;
    }
    let (tx, rx) = mpsc::channel(2);
    let (internal, internal_rx) = mpsc::channel(1);
    mgr.rx = rx;
    mgr.internal_rx = Some(internal_rx);
    let actor = tokio::spawn(mgr.run());
    let mut redrive = HonorRedrive::default();
    let mut client = None;
    for round in 0..=usize::from(lose_reply) {
        let completion = sighup(&tx, &internal, &mut runtime, &desired, &mut redrive).await;
        assert_eq!(ends.try_recv(), Ok((peer, through)));
        assert!(ends.is_empty(), "snapshot retried the honor claim");
        if lose_reply && round == 0 {
            assert_partial(&completion, graceful, "dropped retained-route end reply");
            assert_eq!(retention(&real, peer).await.stale_routes, 1);
            if redial {
                client = Some(connect(&tx, 2).await);
                until_retention(&real, peer, |n, r| n == 2 && r.stale_routes == 1).await;
            }
        } else {
            assert!(matches!(completion, SighupCompletion::Complete));
            assert_eq!(redrive, HonorRedrive::default());
        }
    }
    assert_eq!(retention(&real, peer).await.stale_routes, 0);
    assert_eq!(loc_rib_count(&real).await, usize::from(client.is_some()));
    actor.abort();
    relay.abort();
    rib.abort();
}
