//! Same-peer replacement submitted while the old advertised table is physically retiring.
use std::sync::Weak;
use std::task::{Context, Waker};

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

async fn setup(run: &mut Run) -> Weak<AttrSet> {
    run.establish(A, config(A), export_chain(true)).await;
    register_test_source(&run.rib_tx, PeerId::from_ipv4(C), 0).await;
    let survivor = make_sourced_route(C, v4_prefix(SURVIVOR), 65_100);
    run.routes(C, vec![survivor.clone()], vec![]).await;
    run.settle().await;

    // A's first slot has a unique post-policy MED. Its lifetime witnesses the old
    // advertised table independently of the retirement job's own accounting.
    let (reply, page) = oneshot::channel();
    run.send(RibUpdate::QueryRoutesPage {
        accept_releasing: false,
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
    let old = {
        let rows = page.await.unwrap().unwrap().routes;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].prefix, survivor.prefix);
        assert_eq!(rows[0].med(), 77);
        Arc::downgrade(&rows[0].attributes)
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
    run.routes(
        A,
        vec![make_sourced_route(A, v4_prefix(DEPARTING), 65_101)],
        vec![],
    )
    .await;
    run.settle().await;
    run.establish(B, config(B), witness_policy()).await;
    old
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

#[tokio::test]
async fn reconnect_replays_exact_tcp_history_during_private_departure_retirement() {
    let (mut run, manager) = Run::unstarted(true);
    let mut actor = Box::pin(manager.run());
    let old = tokio::select! {
        old = Box::pin(setup(&mut run)) => old,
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

    for _ in 0..256 {
        assert!(
            actor
                .as_mut()
                .poll(&mut Context::from_waker(Waker::noop()))
                .is_pending()
        );
        if registered_peers(&run.metrics) < registered_before {
            break;
        }
        tokio::task::yield_now().await;
    }
    assert!((registered_before - registered_peers(&run.metrics) - 1.0).abs() < f64::EPSILON);
    assert!(
        old.strong_count() > 0,
        "peer removal freed the entire old table in one poll"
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
    assert!(
        old.strong_count() > 0,
        "reconnect missed physical retirement"
    );
    run.manager = Some(tokio::spawn(actor));
    run.settle().await;
    assert_eq!(
        old.strong_count(),
        0,
        "replacement replay must follow retirement"
    );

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
