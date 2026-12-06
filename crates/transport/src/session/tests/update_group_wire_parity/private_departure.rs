//! Same-peer replacement submitted after part of the old advertised table was freed.
use std::pin::Pin;
use std::sync::Weak;
use std::task::{Context, Poll, Waker};

use super::*;

const SURVIVOR: u8 = 1;
const DEPARTING: u8 = 7;
const FILLER: u32 = 8_192;

fn config(addr: Ipv4Addr) -> TransportConfig {
    let mut peer = PeerConfig::new(LOCAL_ASN, 65_002, CLUSTER_ID);
    peer.families = vec![(Afi::Ipv4, Safi::Unicast)];
    let mut config = TransportConfig::new(peer, SocketAddr::new(addr.into(), 179));
    config.route_server_client = true;
    config
}

fn witness_policy() -> PolicyChain {
    PolicyChain::new(vec![Policy {
        entries: [SURVIVOR, DEPARTING]
            .map(|n| {
                statement(
                    PolicyAction::Permit,
                    Some(Prefix::V4(v4_prefix(n))),
                    None,
                    RouteModifications::default(),
                )
            })
            .into(),
        default_action: PolicyAction::Deny,
    }])
}

/// Witnesses of A's advertised table: its first slot, which retires last, and
/// the attributes its other rows share with the RIB.
async fn setup(run: &mut Run) -> [Weak<AttrSet>; 2] {
    run.establish(A, config(A), export_chain(true)).await;
    register_test_source(&run.rib_tx, PeerId::from_ipv4(C), 0).await;
    let survivor = make_sourced_route(C, v4_prefix(SURVIVOR), 65_100);
    run.routes(C, vec![survivor.clone()], vec![]).await;
    run.settle().await;

    // A's first slot has a unique post-policy MED. Its lifetime witnesses the old
    // advertised table independently of the retirement job's own accounting.
    let old = {
        let route = first_advertised(run).await;
        assert_eq!(route.prefix, survivor.prefix);
        assert_eq!(route.med(), 77);
        Arc::downgrade(&route.attributes)
    };

    for first in (0..FILLER).step_by(256) {
        let rows = (first..first + 256)
            .map(|n| Route {
                prefix: Prefix::V4(Ipv4Prefix::new(Ipv4Addr::from(0x0a40_0000 + n), 32)),
                ..survivor.clone()
            })
            .collect();
        run.routes(C, rows, vec![]).await;
        run.settle().await;
    }
    let (reply, count) = oneshot::channel();
    run.send(RibUpdate::QueryAdvertisedCount {
        peer: PeerId::from_ipv4(A),
        reply,
    })
    .await;
    assert_eq!(count.await.unwrap(), FILLER as usize + 1);
    let filler = {
        let route = first_advertised(run).await;
        assert_ne!(route.prefix, survivor.prefix);
        Arc::downgrade(&route.attributes)
    };
    assert!(filler.strong_count() > FILLER as usize);
    run.routes(
        A,
        vec![make_sourced_route(A, v4_prefix(DEPARTING), 65_101)],
        vec![],
    )
    .await;
    run.settle().await;
    run.establish(B, config(B), witness_policy()).await;
    [old, filler]
}

/// The first route of A's advertised view, in prefix order.
async fn first_advertised(run: &mut Run) -> Route {
    let (reply, page) = oneshot::channel();
    run.send(RibUpdate::QueryRoutesPage {
        accept_releasing: false,
        live: false,
        scope: rustbgpd_rib::RouteQueryScope::Advertised {
            peer: PeerId::from_ipv4(A),
        },
        filter: None,
        after: None,
        expected_version: None,
        page_size: 1,
        reply,
    })
    .await;
    let rows = page.await.unwrap().unwrap().routes;
    assert_eq!(rows.len(), 1);
    rows[0].clone()
}

fn registered_peers(metrics: &BgpMetrics) -> f64 {
    metrics
        .registry()
        .gather()
        .iter()
        .find(|family| family.name() == "bgp_rib_outbound_registered_peers")
        .unwrap()
        .get_metric()[0]
        .get_gauge()
        .get_value()
}

fn check_route_attributes(attributes: &Attrs, source: Ipv4Addr, asn: u32) {
    let (raw, mp_next_hop) = attributes;
    assert_eq!(mp_next_hop.as_slice(), b"");
    let attrs = rustbgpd_wire::attribute::decode_path_attributes(raw, true, &[]).unwrap();
    let expected = [
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath {
            segments: vec![AsPathSegment::AsSequence(vec![asn])],
        }),
        PathAttribute::NextHop(source),
    ];
    assert_eq!(attrs.len(), expected.len());
    assert!(
        expected.iter().all(|attr| attrs.contains(attr)),
        "{attrs:?}"
    );
}

fn check_old_wire(frames: &[Vec<u8>]) {
    let wire = trace(frames);
    let survivor = ((1, 1), vec![24, 10, 200, SURVIVOR]);
    assert_eq!(wire.events.len(), FILLER as usize + 1);
    for n in 0..FILLER {
        let mut prefix = vec![32];
        prefix.extend_from_slice(&(0x0a40_0000 + n).to_be_bytes());
        assert!(matches!(
            &wire.events[&((1, 1), prefix)][..],
            [(_, Some(_))]
        ));
    }
    assert!(matches!(&wire.events[&survivor][..], [(_, Some(_))]));
    let attrs =
        rustbgpd_wire::attribute::decode_path_attributes(&wire.state[&survivor].0, true, &[])
            .unwrap();
    assert!(attrs.contains(&PathAttribute::Med(77)));
    assert_eq!(wire.eors[&(1, 1)], [BTreeMap::new()]);
}

/// One physical actor poll, with the actor held still between calls.
fn poll_actor(actor: &mut Pin<Box<impl Future<Output = ()>>>) -> Poll<()> {
    actor.as_mut().poll(&mut Context::from_waker(Waker::noop()))
}

#[tokio::test]
async fn reconnect_replays_exact_tcp_history_during_private_departure_retirement() {
    let (mut run, manager) = Run::unstarted(true);
    let mut actor = Box::pin(manager.run());
    let [old, filler] = tokio::select! {
        witnesses = Box::pin(setup(&mut run)) => witnesses,
        () = &mut actor => panic!("RIB stopped during setup"),
    };

    let mut departed = run.receivers.remove(0);
    assert_eq!(departed.addr, A);
    check_old_wire(&departed.collect_wire().await);
    let registered_before = registered_peers(&run.metrics);
    departed.session.drive_fsm(Event::TcpConnectionFails).await;
    drop(departed);
    assert_eq!(
        old.strong_count(),
        1,
        "only A's installed export must own its modified attributes"
    );

    // Stop at the first poll that frees part of the table after the teardown poll.
    let metrics = run.metrics.clone();
    let deregistered = || {
        let removed = registered_before - registered_peers(&metrics);
        (removed - 1.0).abs() < f64::EPSILON
    };
    let mut detached_rows = None;
    for _ in 0..256 {
        assert!(poll_actor(&mut actor).is_pending());
        if let Some(rows) = detached_rows {
            if filler.strong_count() < rows {
                break;
            }
        } else if deregistered() {
            detached_rows = Some(filler.strong_count());
        }
        tokio::task::yield_now().await;
    }
    assert!(
        detached_rows.is_some_and(|rows| filler.strong_count() < rows),
        "no later poll freed part of the old table"
    );
    assert!(
        old.strong_count() > 0,
        "the old table was freed before the replacement could arrive"
    );

    // Hold the actor between polls while the replacement FSM queues its own PeerUp.
    run.establish_session(A, config(A), witness_policy(), SessionIdentity::primary(1))
        .await;
    assert!(
        run.receivers
            .last()
            .unwrap()
            .session
            .established
            .registered(),
        "the replacement PeerUp must have entered the actor FIFO"
    );
    assert!(old.strong_count() > 0);
    let mut held_polls = 0;
    for _ in 0..256 {
        assert!(poll_actor(&mut actor).is_pending());
        if old.strong_count() == 0 {
            break;
        }
        assert!(
            deregistered(),
            "the replacement registered before the old table was freed"
        );
        held_polls += 1;
        tokio::task::yield_now().await;
    }
    assert!(held_polls > 0 && old.strong_count() == 0);
    run.manager = Some(tokio::spawn(actor));
    run.settle().await;

    let key = |n| ((1, 1), vec![24, 10, 200, n]);
    let frames = run.finish().await.frames;
    assert_eq!(frames.len(), 2);
    for (peer, frames) in frames {
        let wire = trace(&frames);
        let surviving = key(SURVIVOR);
        let lost = key(DEPARTING);
        assert_eq!(wire.state.keys().collect::<Vec<_>>(), [&surviving]);
        assert!(matches!(&wire.events[&surviving][..], [(_, Some(_))]));
        check_route_attributes(&wire.state[&surviving], C, 65_100);
        let mut expected_marker = BTreeMap::from([(surviving, 1)]);
        if peer == B {
            assert_eq!(wire.events.len(), 2);
            assert!(matches!(&wire.events[&lost][..], [(_, Some(_)), (_, None)]));
            check_route_attributes(wire.events[&lost][0].1.as_ref().unwrap(), A, 65_101);
            expected_marker.insert(lost, 1);
        } else {
            assert_eq!(peer, A);
            assert_eq!(
                wire.events.len(),
                1,
                "replacement inherited its predecessor's wire rows"
            );
        }
        assert_eq!(wire.eors[&(1, 1)], [expected_marker]);
    }
}
