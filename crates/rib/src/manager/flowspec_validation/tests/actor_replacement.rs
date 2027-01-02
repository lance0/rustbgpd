//! A replacement that initially fails must be rechecked when its cover catches up.

use super::*;
use crate::update::OutboundRouteUpdate;

fn routes_received(
    peer: PeerId,
    announced: Vec<Route>,
    flowspec_announced: Vec<FlowSpecRoute>,
) -> RibUpdate {
    RibUpdate::RoutesReceived {
        peer,
        session_id: 0,
        announced,
        withdrawn: Vec::new(),
        flowspec_announced,
        flowspec_withdrawn: Vec::new(),
        evpn_announced: Vec::new(),
        evpn_withdrawn: Vec::new(),
        validated_with: None,
    }
}

fn add_downstream(manager: &mut RibManager) -> mpsc::Receiver<OutboundRouteUpdate> {
    let downstream = PeerId::from_ipv4(Ipv4Addr::new(198, 51, 100, 9));
    let (out_tx, mut out_rx) = mpsc::channel(16);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer: downstream,
        session_id: 0,
        peer_asn: 65002,
        peer_router_id: Ipv4Addr::new(198, 51, 100, 9),
        outbound_tx: out_tx,
        export_policy: None,
        sendable_families: vec![(Afi::Ipv4, Safi::FlowSpec)],
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: Vec::new(),
    });
    while out_rx.try_recv().is_ok() {}
    out_rx
}

async fn check_replacement(
    mut manager: RibManager,
    tx: mpsc::Sender<RibUpdate>,
    flow: FlowSpecRoute,
    cover: Route,
) {
    let mut out_rx = add_downstream(&mut manager);
    // The actor runs one validation slice before taking the first message.
    // Keep the two updates in one distribution window even on a slow host.
    manager.distribution_window_limits.elapsed = Duration::MAX;
    tx.try_send(routes_received(flow.peer, vec![], vec![flow.clone()]))
        .unwrap();
    tx.try_send(routes_received(flow.peer, vec![cover], vec![]))
        .unwrap();
    drop(tx);
    let manager = Box::pin(manager.run_actor()).await;
    let key = flow.selection_key();
    let selected = manager
        .loc_rib
        .get_flowspec(&key)
        .expect("the replacement rule must be selected");
    assert_eq!(selected.attributes, flow.attributes);

    let rows = manager
        .collect_received_flowspec(flow.peer, None, || false)
        .expect("received rows");
    let row = rows
        .iter()
        .find(|row| row.route.selection_key() == key)
        .expect("received row");
    assert_eq!(row.validation, FlowSpecValidationStatus::Feasible);
    assert!(row.reason.is_none());
    assert!(!row.pending);
    assert!(row.selected);

    let mut exported = None;
    while let Ok(update) = out_rx.try_recv() {
        if update.flowspec_withdraw.contains(&key) {
            exported = None;
        }
        for route in update.flowspec_announce {
            if route.selection_key() == key {
                exported = Some(route.attributes);
            }
        }
    }
    assert_eq!(exported, Some(flow.attributes));
}

#[tokio::test]
async fn flowspec_replacement_originator_update_selects_and_reaches_downstream() {
    let (mut manager, tx, mut flow, mut cover) = fixture();
    let old_originator = PathAttribute::OriginatorId(Ipv4Addr::new(10, 0, 0, 1));
    let new_originator = PathAttribute::OriginatorId(Ipv4Addr::new(10, 0, 0, 2));
    flow.origin_type = RouteOrigin::Ibgp;
    flow.attributes = AttrSet::new(vec![path(65001), old_originator.clone()]);
    cover.origin_type = RouteOrigin::Ibgp;
    cover.attributes = AttrSet::new(vec![path(65001), old_originator]);
    {
        let rib = manager.ribs.get_mut(&flow.peer).expect("source rib");
        rib.insert(cover.clone());
        rib.insert_flowspec(flow.clone());
    }
    manager
        .loc_rib
        .recompute(cover.prefix, std::iter::once(&cover));
    manager.recompute_and_distribute_flowspec(&HashSet::from([flow.selection_key()]));
    {
        let rib = manager.ribs.get_mut(&flow.peer).expect("source rib");
        for path_id in 1..=300 {
            rib.insert(child(&cover, path_id, 65001));
        }
    }
    flow.attributes = AttrSet::new(vec![path(65001), new_originator.clone()]);
    cover.attributes = AttrSet::new(vec![path(65001), new_originator]);
    Box::pin(check_replacement(manager, tx, flow, cover)).await;
}

#[tokio::test]
async fn flowspec_replacement_as_path_change_with_many_neighbors_selects_and_exports() {
    const EXTRA_NEIGHBORS: u32 = 300;
    let (mut manager, tx, mut flow, mut cover) = fixture();
    for index in 0..EXTRA_NEIGHBORS {
        let peer = PeerId::from_ipv4(Ipv4Addr::new(
            10,
            1,
            u8::try_from(index / 250).expect("octet"),
            u8::try_from(index % 250 + 1).expect("octet"),
        ));
        manager.ribs.insert(peer, AdjRibIn::new(peer));
    }
    flow.attributes = AttrSet::new(vec![path(65002)]);
    cover.attributes = AttrSet::new(vec![path(65002)]);
    Box::pin(check_replacement(manager, tx, flow, cover)).await;
}
