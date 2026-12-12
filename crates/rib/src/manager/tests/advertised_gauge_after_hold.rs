//! The advertised-prefix gauge must be published when a dual-family startup
//! hold ends, even when the member had no retained group-admission receipt.

use super::*;
use crate::update::OutboundRouteUpdate;

const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const VPN: (Afi, Safi) = (Afi::Ipv4, Safi::MplsVpn);
const S1: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 81);
const OBS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 82);
const WAITER_V4: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 200);
const WAITER_VPN: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 202);

fn up(
    m: &mut RibManager,
    addr: Ipv4Addr,
    families: Vec<(Afi, Safi)>,
    gr: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(addr);
    m.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id: 1,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_gr_families: gr,
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (outbound_tx, rx) = mpsc::channel(4096);
    m.handle_update(RibUpdate::PeerUp {
        supersedes: None,
        peer,
        session_id: 1,
        peer_asn: 65000,
        peer_router_id: addr,
        outbound_tx,
        export_policy: None,
        sendable_families: families,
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

fn v4(n: u32) -> Ipv4Prefix {
    Ipv4Prefix::new(Ipv4Addr::from(0x1400_0000 + (n << 8)), 24)
}

fn row(n: u32) -> Route {
    make_route_with_lp(v4(n), S1, 100)
}

fn gauge(m: &RibManager) -> f64 {
    let peer = peer_v4(OBS).label();
    let families = m.metrics.registry().gather();
    let Some(family) = families
        .iter()
        .find(|family| family.name() == "bgp_rib_adj_out_prefixes")
    else {
        return 0.0;
    };
    family
        .get_metric()
        .iter()
        .find_map(|metric| {
            let labels = metric.get_label();
            (labels
                .iter()
                .any(|label| label.name() == "peer" && label.value() == peer)
                && labels
                    .iter()
                    .any(|label| label.name() == "family" && label.value() == "ipv4_unicast"))
            .then(|| metric.get_gauge().get_value())
        })
        .unwrap_or(0.0)
}

#[test]
#[expect(
    clippy::cast_precision_loss,
    reason = "the fixture has 240 routes, so the gauge comparison is exact"
)]
fn dual_family_hold_release_publishes_the_advertised_gauge() {
    for budget in [0, 2_000, 1 << 26] {
        let (_tx, rx) = mpsc::channel(16);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: Duration::from_secs(60),
                waiters: vec![
                    SelectionDeferralWaiterConfig {
                        peer: peer_v4(WAITER_V4).into(),
                        families: vec![V4],
                    },
                    SelectionDeferralWaiterConfig {
                        peer: peer_v4(WAITER_VPN).into(),
                        families: vec![VPN],
                    },
                ],
            });
        let _source = up(&mut m, S1, vec![V4, VPN], vec![]);
        let send = |m: &mut RibManager, rows: std::ops::Range<u32>| {
            m.handle_update(super::lifecycle::test_session_routes_received(
                peer_v4(S1),
                1,
                rows.map(row).collect(),
            ));
            drain_route_chunks(m);
        };
        send(&mut m, 0..240);
        m.handle_vpn_routes_received(
            peer_v4(S1),
            (0..10)
                .map(|index| make_vpn_rib_route(S1, index, 100, 100))
                .collect(),
            vec![],
        );
        let _a = up(&mut m, WAITER_V4, vec![V4], vec![V4]);
        let _b = up(&mut m, WAITER_VPN, vec![VPN], vec![VPN]);
        m.pending_group_admitted.set_test_peer_limit(budget);

        let mut rx = up(&mut m, OBS, vec![V4, VPN], vec![]);
        send(&mut m, 0..100);
        let mut wire = std::collections::BTreeSet::new();
        #[expect(
            clippy::items_after_statements,
            reason = "one local drain keeps the wire view beside the test state"
        )]
        fn drain(
            rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
            wire: &mut std::collections::BTreeSet<(Prefix, u32)>,
        ) {
            while let Ok(update) = rx.try_recv() {
                for prefix in update.unicast_withdrawals() {
                    wire.remove(prefix);
                }
                wire.extend(
                    update
                        .announce
                        .iter()
                        .map(|route| (route.prefix, route.path_id)),
                );
            }
        }

        m.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER_V4),
            session_id: 1,
            afi: V4.0,
            safi: V4.1,
        });
        drain_unicast_release(&mut m);
        drain_resync_ticks(&mut m);
        drain(&mut rx, &mut wire);
        assert_eq!(
            gauge(&m),
            wire.len() as f64,
            "budget {budget} after IPv4 release"
        );

        m.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER_VPN),
            session_id: 1,
            afi: VPN.0,
            safi: VPN.1,
        });
        drain_unicast_release(&mut m);
        drain_resync_ticks(&mut m);
        drain(&mut rx, &mut wire);
        assert_eq!(
            gauge(&m),
            wire.len() as f64,
            "budget {budget} after VPN release"
        );
        assert_eq!(wire.len(), 240, "budget {budget}");
    }
}
