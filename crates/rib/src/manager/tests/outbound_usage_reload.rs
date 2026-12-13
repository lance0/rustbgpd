//! Outbound prefix usage gauges across a shared export-policy reload.
use super::*;
use crate::manager::tests::outbound_prefix_limits::{announce, apply, limit_config, prepare};
use crate::manager::tests::update_groups::batch_replacements;

fn client(
    manager: &mut RibManager,
    peer: PeerId,
    cap: usize,
    policy: Option<PolicyChain>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, rx) = mpsc::channel(cap);
    manager.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 0,
        peer_asn: 65_100,
        peer_router_id: Ipv4Addr::UNSPECIFIED,
        outbound_tx,
        export_policy: policy,
        sendable_families: ipv4_sendable(),
        is_ebgp: true,
        route_reflector_client: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
        add_path_send_max: 0,
        negotiated_orf_recv: vec![],
        negotiated_llgr_families: vec![],
    });
    rx
}

#[derive(Default)]
struct Wire {
    table: HashSet<Prefix>,
}

impl Wire {
    fn drain(&mut self, rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
        while let Ok(update) = rx.try_recv().map(delivered) {
            for (index, route) in update.announce.iter().enumerate() {
                if update.announces(index) {
                    self.table.insert(route.prefix);
                }
            }
            for (prefix, _) in update.unicast_withdrawals() {
                self.table.remove(prefix);
            }
        }
    }
}

pub(super) fn gauge(metrics: &BgpMetrics, name: &str, peer: PeerId, family: &str) -> Option<f64> {
    let peer = peer.to_string();
    metrics
        .registry()
        .gather()
        .iter()
        .find(|group| group.name() == name)?
        .get_metric()
        .iter()
        .find(|metric| {
            metric
                .get_label()
                .iter()
                .any(|label| label.name() == "peer" && label.value() == peer)
                && metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "family" && label.value() == family)
        })
        .map(|metric| metric.get_gauge().get_value())
}

fn prefix(octet: u8) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::new(203, 0, 130, octet), 32)
}

fn route(prefix: Ipv4Prefix, source: Ipv4Addr) -> Route {
    crate::test_support::make_route(prefix, source)
}

/// A shared reload that adds and removes routes refreshes both clients'
/// usage gauges from the routes they were actually sent.
#[test]
#[expect(
    clippy::too_many_lines,
    reason = "one reload scenario pins the decoded wire and both gauge values together"
)]
fn shared_reload_refreshes_usage_gauges_for_limited_and_unlimited_clients() {
    let metrics = BgpMetrics::new();
    let (_tx, rx) = mpsc::channel(1);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, metrics.clone());
    let member = peer_v4(Ipv4Addr::new(10, 130, 0, 1));
    let sibling = peer_v4(Ipv4Addr::new(10, 130, 0, 2));
    let old_policy = deny_prefixes_chain(&[Prefix::V4(prefix(5))]);
    let mut member_rx = client(&mut manager, member, 32, Some(old_policy.clone()));
    let mut sibling_rx = client(&mut manager, sibling, 32, Some(old_policy));
    prepare(
        &mut manager,
        1,
        limit_config(&[(member, Some(10), None)], &[]),
    )
    .expect("limit preflight");
    apply(&mut manager, 1, true).expect("limit activation");
    let source = Ipv4Addr::new(192, 0, 2, 130);
    announce(
        &mut manager,
        peer_v4(source),
        (1..=5).map(|n| route(prefix(n), source)).collect(),
    );
    let mut member_wire = Wire::default();
    member_wire.drain(&mut member_rx);
    let mut sibling_wire = Wire::default();
    sibling_wire.drain(&mut sibling_rx);
    assert_eq!(
        member_wire.table.len(),
        4,
        "R5 is denied under the old chain"
    );
    assert_eq!(sibling_wire.table, member_wire.table);
    for peer in [member, sibling] {
        assert_eq!(
            gauge(&metrics, "bgp_outbound_prefix_usage", peer, "ipv4_unicast"),
            Some(4.0),
            "{peer} before the reload"
        );
    }

    let new_policy = deny_prefixes_chain(&[Prefix::V4(prefix(2)), Prefix::V4(prefix(4))]);
    let stats_before = manager
        .policy_transition_stats
        .batched_authoritative_batches;
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(
            &[member, sibling],
            &new_policy,
        ))
        .expect("the shared reload commits");
    member_wire.drain(&mut member_rx);
    sibling_wire.drain(&mut sibling_rx);
    let expected: HashSet<Prefix> = [prefix(1), prefix(3), prefix(5)]
        .into_iter()
        .map(Prefix::V4)
        .collect();
    assert_eq!(
        member_wire.table, expected,
        "member wire right after the reload"
    );
    assert_eq!(
        sibling_wire.table, expected,
        "sibling wire right after the reload"
    );
    assert!(
        manager
            .policy_transition_stats
            .batched_authoritative_batches
            > stats_before,
        "the reload must take the shared transition"
    );
    for peer in [member, sibling] {
        assert_eq!(
            gauge(&metrics, "bgp_outbound_prefix_usage", peer, "ipv4_unicast"),
            Some(3.0),
            "{peer} usage right after the reload"
        );
        assert_eq!(
            gauge(
                &metrics,
                "bgp_outbound_prefix_blocking",
                peer,
                "ipv4_unicast"
            ),
            Some(0.0)
        );
    }

    // The next ordinary pass that touches these clients republishes the same
    // values from their sent state.
    announce(
        &mut manager,
        peer_v4(source),
        vec![route(prefix(6), source)],
    );
    member_wire.drain(&mut member_rx);
    sibling_wire.drain(&mut sibling_rx);
    let expected: HashSet<Prefix> = [prefix(1), prefix(3), prefix(5), prefix(6)]
        .into_iter()
        .map(Prefix::V4)
        .collect();
    assert_eq!(
        member_wire.table, expected,
        "member wire after the next pass"
    );
    assert_eq!(
        sibling_wire.table, expected,
        "sibling wire after the next pass"
    );
    for peer in [member, sibling] {
        assert_eq!(
            gauge(&metrics, "bgp_outbound_prefix_usage", peer, "ipv4_unicast"),
            Some(4.0),
            "{peer} usage after the next pass"
        );
    }
}
