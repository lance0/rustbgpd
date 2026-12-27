//! The effective MRAI and local origination interval are zero. Drain each
//! change separately so a coalesced final state cannot hide a delayed send.
use super::*;
use rustbgpd_wire::ParsedUpdate;

const SINK: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);
const SOURCE: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 4);
const IP: Family = (Afi::Ipv4, Safi::Unicast);
const FLOW: Family = (Afi::Ipv4, Safi::FlowSpec);

async fn next_change(receiver: &mut (PeerSession, TcpStream)) -> ParsedUpdate {
    let (session, wire) = receiver;
    loop {
        let update = session.outbound_rx.recv().await.unwrap();
        if update.announce.is_empty()
            && update.unicast_withdrawals().next().is_none()
            && update.flowspec_announce.is_empty()
        {
            continue; // initial EoR
        }
        session.test_drain_outbound(update).await;
        break;
    }
    loop {
        if let Message::Update(msg) = read_single_bgp_message(wire).await {
            return msg.parse(true, false, &[]).unwrap();
        }
    }
}

fn entry(prefix: Ipv4Prefix) -> Ipv4NlriEntry {
    Ipv4NlriEntry { prefix, path_id: 0 }
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_external_and_internal_replacement_and_withdrawal_without_delay() {
    for asn in [65002, 65001] {
        frozen_wire(Box::pin(learned_changes(asn))).await;
    }
}

async fn learned_changes(asn: u16) {
    let (tx, rx) = mpsc::channel(32);
    let (_queries, qrx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(rx, qrx, None, None, BgpMetrics::new());
    let actor = tokio::spawn(manager.run());
    let mut sink = register(&tx, IP, SINK, SINK, asn, 7).await;
    let peer = PeerId::from_ipv4(SOURCE);
    register_test_source(&tx, peer, 1).await;
    let start = tokio::time::Instant::now();
    let prefix = v4_prefix(1);
    for (destination, tag) in [(prefix, 1), (prefix, 2), (v4_prefix(2), 3), (prefix, 0)] {
        let (announced, withdrawn) = if tag == 0 {
            (vec![], vec![(Prefix::V4(destination), 0)])
        } else {
            let mut route = make_sourced_route(SOURCE, destination, 65003);
            route.attributes = AttrSet::new(vec![
                PathAttribute::Origin(Origin::Igp),
                PathAttribute::AsPath(AsPath {
                    segments: vec![AsPathSegment::AsSequence(vec![65003])],
                }),
                PathAttribute::NextHop(SOURCE),
                PathAttribute::Communities(vec![tag]),
            ]);
            (vec![route], vec![])
        };
        tx.send(RibUpdate::RoutesReceived {
            peer,
            session_id: 1,
            announced,
            withdrawn,
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        })
        .await
        .unwrap();
        let change = next_change(&mut sink).await;
        assert_eq!(tokio::time::Instant::now(), start);
        if tag == 0 {
            assert_eq!(change.withdrawn, [entry(destination)]);
        } else {
            assert_eq!(change.announced, [entry(destination)]);
            assert!(
                change
                    .attributes
                    .contains(&PathAttribute::Communities(vec![tag]))
            );
        }
    }
    actor.abort();
}

#[tokio::test(start_paused = true)]
async fn rfc_rule_local_unicast_and_flowspec_changes_without_origination_delay() {
    for family in [IP, FLOW] {
        frozen_wire(Box::pin(local_changes(family))).await;
    }
}

async fn local_changes(family: Family) {
    let (tx, rx) = mpsc::channel(32);
    let (_queries, qrx) = mpsc::channel(8);
    let manager = rustbgpd_rib::RibManager::new(rx, qrx, None, None, BgpMetrics::new());
    let actor = tokio::spawn(manager.run());
    let mut sink = register(&tx, family, SINK, SINK, 65001, 7).await;
    let start = tokio::time::Instant::now();
    let expected = super::super::vpn_flowspec::local_rule(FLOW);
    let prefix = v4_prefix(1);
    for tag in [1, 2, 3] {
        let attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::Communities(vec![tag]),
        ]);
        let (reply, done) = oneshot::channel();
        let update = if family == IP {
            let route = Route {
                prefix: Prefix::V4(prefix),
                peer: PeerId::LOCAL,
                origin_type: rustbgpd_rib::RouteOrigin::Local,
                attributes,
                ..make_route(100)
            };
            RibUpdate::InjectRoute { route, reply }
        } else {
            let route = FlowSpecRoute {
                attributes,
                ..expected.clone()
            };
            RibUpdate::InjectFlowSpec { route, reply }
        };
        tx.send(update).await.unwrap();
        done.await.unwrap().unwrap();
        let change = next_change(&mut sink).await;
        assert_eq!(tokio::time::Instant::now(), start);
        assert!(
            change
                .attributes
                .contains(&PathAttribute::Communities(vec![tag]))
        );
        if family == IP {
            assert_eq!(change.announced, [entry(prefix)]);
        } else {
            assert!(change.attributes.iter().any(|attr| matches!(attr,
                PathAttribute::MpReachNlri(mp) if mp.flowspec_announced.as_slice() == std::slice::from_ref(&expected.rule)
            )));
        }
    }
    actor.abort();
}
