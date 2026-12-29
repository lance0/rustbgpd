//! UPDATE messages of a private client's first table and policy reload. The
//! RIB reads both in pages; one envelope joins the pages of a turn, because a
//! session packs the rows of one envelope only.
use std::sync::atomic::{AtomicUsize, Ordering::Relaxed};

use super::*;

/// Above the size from which tables go out in pages.
const ROUTES: u32 = 12_288;
const ATTRIBUTE_SETS: u32 = 64;

#[derive(Clone, Copy, Debug, PartialEq)]
enum Client {
    OwnPolicy,
    Orr,
    AddPath,
}

fn config(addr: Ipv4Addr, client: Client) -> TransportConfig {
    let mut peer = PeerConfig::new(LOCAL_ASN, LOCAL_ASN, CLUSTER_ID);
    peer.families = vec![(Afi::Ipv4, Safi::Unicast)];
    peer.add_path_send = client == Client::AddPath;
    let mut config = TransportConfig::new(peer, SocketAddr::new(addr.into(), 179));
    config.route_reflector_client = true;
    config.cluster_id = Some(CLUSTER_ID);
    config.orr_vantage = (client == Client::Orr).then_some(IpAddr::V4(OVERRIDE_NEXT_HOP));
    config
}

/// Count the UPDATE messages with routes, and the routes, of `row` bytes each.
async fn count(mut socket: TcpStream, row: usize, seen: Arc<[AtomicUsize; 2]>) {
    loop {
        let frame = read_single_raw_bgp_message(&mut socket).await;
        if frame[18] == 2 {
            let withdrawn = be16(&frame[19..]);
            let nlri = frame.len() - 23 - withdrawn - be16(&frame[21 + withdrawn..]);
            seen[0].fetch_add(usize::from(nlri != 0), Relaxed);
            seen[1].fetch_add(nlri / row, Relaxed);
        }
    }
}

/// Encode what the RIB sends until `rows` routes were sent. Returns the
/// UPDATE messages, and those of one envelope with the same routes.
async fn messages(
    run: &mut Run,
    (wire, reader): (&[AtomicUsize; 2], &tokio::task::JoinHandle<()>),
    rows: usize,
) -> (usize, usize) {
    let session = &mut run.receivers[1].session;
    let mut whole = empty_outbound_update();
    let written = |goal: usize| async move {
        let all = async {
            while wire[1].load(Relaxed) < goal && !reader.is_finished() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
        };
        let end = match tokio::time::timeout(Duration::from_secs(60), all).await {
            Ok(()) if reader.is_finished() => "the wire reader stopped",
            Ok(()) => "the wire reader ran",
            Err(_) => "no more came for 60 s",
        };
        assert_eq!(wire[1].swap(0, Relaxed), goal, "routes on the wire: {end}");
        wire[0].swap(0, Relaxed)
    };
    let (mut announce, mut next_hops) = (Vec::new(), Vec::new());
    while announce.len() < rows {
        let update = tokio::time::timeout(Duration::from_secs(60), session.outbound_rx.recv());
        let update = update.await.expect("the RIB sends its routes").unwrap();
        assert_eq!(update.withdraw.len(), 0);
        if update.announce.is_empty() {
            continue;
        }
        announce.extend(update.announce.iter().cloned());
        next_hops.extend(update.next_hop_override.iter().cloned());
        whole.exact_export_snapshot = update.exact_export_snapshot.clone();
        session.test_drain_outbound(update).await;
    }
    let paged = written(rows).await;
    whole.announce = announce.into();
    whole.next_hop_override = next_hops.into();
    session.test_drain_outbound(whole).await;
    (paged, written(rows).await)
}

/// With a page to an envelope there are 2.6 times as many messages as from one
/// envelope with the whole table. The row limit of an envelope leaves a few
/// short.
#[tokio::test(flavor = "multi_thread", worker_threads = 3)]
async fn pages_of_one_turn_share_update_messages() {
    for client in [Client::OwnPolicy, Client::Orr, Client::AddPath] {
        let (mut run, manager) = Run::unstarted(true);
        let manager = manager.with_bench_poll_budget(Duration::from_mins(1));
        run.manager = Some(tokio::spawn(manager.run()));
        run.peer_up(A).await;
        register_test_source(&run.rib_tx, PeerId::from_ipv4(C), 0).await;
        let sources = if client == Client::AddPath {
            vec![A, C]
        } else {
            vec![A]
        };
        for source in sources.iter().copied() {
            let attributes: Vec<_> = (0..ATTRIBUTE_SETS)
                .map(|n| ibgp_attrs(100, vec![n]))
                .collect();
            for first in (0..ROUTES).step_by(1_000) {
                let rows = (first..ROUTES.min(first + 1_000)).map(|n| Route {
                    attributes: Arc::clone(&attributes[(n % ATTRIBUTE_SETS) as usize]),
                    ..route(
                        source,
                        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x1000_0000 + (n << 8)), 24)),
                        100,
                        vec![],
                    )
                });
                run.routes(source, rows.collect(), vec![]).await;
                run.settle().await;
            }
        }
        let rows = ROUTES as usize * sources.len();
        run.open_session(
            B,
            config(B, client),
            export_chain(client == Client::OwnPolicy),
            SessionIdentity::default(),
            false,
            false,
        )
        .await;
        let wire = Arc::new([AtomicUsize::new(0), AtomicUsize::new(0)]);
        let (_other, dummy) = connected_stream_pair().await;
        let socket = std::mem::replace(&mut run.receivers[1].wire, dummy);
        let row = if client == Client::AddPath { 8 } else { 4 };
        let reader = tokio::spawn(count(socket, row, Arc::clone(&wire)));
        let first = messages(&mut run, (&wire, &reader), rows).await;
        let mut entries = vec![statement(
            PolicyAction::Permit,
            None,
            None,
            RouteModifications {
                set_med: Some(50),
                ..RouteModifications::default()
            },
        )];
        if client == Client::OwnPolicy {
            entries.insert(
                0,
                statement(
                    PolicyAction::Deny,
                    None,
                    Some(NeighborSetMatch {
                        addresses: vec![],
                        remote_asns: vec![65099],
                        peer_groups: vec![],
                    }),
                    RouteModifications::default(),
                ),
            );
        }
        let policy = PolicyChain::new(vec![Policy {
            entries,
            default_action: PolicyAction::Permit,
        }]);
        let (reply, done) = oneshot::channel();
        run.send(RibUpdate::ReplacePeerExportPolicy {
            peer: PeerId::from_ipv4(B),
            expected_registration: None,
            export_policy: Some(policy),
            reply,
        })
        .await;
        let reload = messages(&mut run, (&wire, &reader), rows).await;
        done.await.unwrap().unwrap();
        reader.abort();
        for (what, (paged, whole)) in [("first table", first), ("reload", reload)] {
            assert!(
                paged * 100 <= whole * 115,
                "{client:?}, {what}: {paged} messages, {whole} from one envelope"
            );
        }
    }
}
