//! The advertised-prefix gauge must be published when a dual-family startup
//! hold ends, even when the member had no retained group-admission receipt.
//! A completed resync must publish it too, once the member counts are exact.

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
        peer_restart_time: 120,
        peer_gr_families: preserved(gr),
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
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: vec![],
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
    family_gauge(m, "ipv4_unicast")
}

fn family_gauge(m: &RibManager, name: &str) -> f64 {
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
                    .any(|label| label.name() == "family" && label.value() == name))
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

/// A limit change during the hold, or a withdrawal after it, must neither
/// strand a withheld prefix nor send one past the limit.
#[test]
fn limited_client_keeps_its_limit_and_recovers_across_the_hold() {
    use super::outbound_prefix_limits::{apply, limit_config, prepare};

    for budget in [0, 2_000, 1 << 26] {
        for raise_in_hold in [false, true] {
            let case = format!("budget {budget} raise in hold {raise_in_hold}");
            let (_tx, rx) = mpsc::channel(16);
            let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
                .with_selection_deferral(SelectionDeferralConfig {
                    timeout: Duration::from_secs(60),
                    waiters: [(WAITER_V4, V4), (WAITER_VPN, VPN)]
                        .map(|(peer, family)| SelectionDeferralWaiterConfig {
                            peer: peer_v4(peer).into(),
                            families: vec![family],
                        })
                        .to_vec(),
                });
            let set = |m: &mut RibManager, txn: u64, limit: u32| {
                let config = limit_config(&[(peer_v4(OBS), Some(limit), None)], &[]);
                prepare(m, txn, config).expect("the limit fits");
                apply(m, txn, true).expect("the limit applies");
            };
            let _source = up(&mut m, S1, vec![V4, VPN], vec![]);
            m.handle_update(super::lifecycle::test_session_routes_received(
                peer_v4(S1),
                1,
                (0..240).map(row).collect(),
            ));
            drain_route_chunks(&mut m);
            let _a = up(&mut m, WAITER_V4, vec![V4], vec![V4]);
            let _b = up(&mut m, WAITER_VPN, vec![VPN], vec![VPN]);
            m.pending_group_admitted.set_test_peer_limit(budget);
            set(&mut m, 1, 50);
            let mut rx = up(&mut m, OBS, vec![V4, VPN], vec![]);
            let mut wire = std::collections::BTreeSet::new();
            // Reading an envelope can free the writer for the next one.
            let mut settle = |m: &mut RibManager| {
                for _ in 0..4 {
                    drain_unicast_release(m);
                    drain_resync_ticks(m);
                    while let Ok(update) = rx.try_recv().map(delivered) {
                        for (prefix, _) in update.unicast_withdrawals() {
                            wire.remove(prefix);
                        }
                        wire.extend(update.announce.iter().map(|route| route.prefix));
                    }
                }
                wire.len()
            };
            let release = |m: &mut RibManager, waiter, (afi, safi)| {
                m.handle_update(RibUpdate::EndOfRib {
                    peer: peer_v4(waiter),
                    session_id: 1,
                    afi,
                    safi,
                });
            };
            release(&mut m, WAITER_V4, V4);
            assert_eq!(settle(&mut m), 50, "{case}");
            if raise_in_hold {
                set(&mut m, 2, 60);
            }
            release(&mut m, WAITER_VPN, VPN);
            let limit = if raise_in_hold { 60 } else { 50 };
            assert_eq!(settle(&mut m), limit, "{case}");
            assert!((gauge(&m) - f64::from(u32::try_from(limit).unwrap())).abs() < 0.5);

            set(&mut m, 3, 300);
            assert_eq!(settle(&mut m), 240, "{case}: withheld rows were sent");
            assert!((gauge(&m) - 240.0).abs() < 0.5, "{case}");
        }
    }
}

/// The resync commit publishes an RT-Constrain member's VPN count before the
/// member counter is recomputed. The recomputed value must be published too.
#[test]
fn rtc_resync_publishes_the_recomputed_vpn_gauge() {
    const RTC: (Afi, Safi) = (Afi::Ipv4, Safi::RtConstrain);

    let (_tx, rx) = mpsc::channel(16);
    let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let _source = up(&mut m, S1, vec![VPN], vec![]);
    m.handle_vpn_routes_received(
        peer_v4(S1),
        (0..10)
            .map(|index| make_vpn_rib_route_with_rts(S1, index, vec![rt(100)]))
            .collect(),
        vec![],
    );
    // Refuse the admission record, so the new interest takes a full resync.
    m.pending_group_admitted.set_test_peer_limit(0);
    let mut rx = up(&mut m, OBS, vec![VPN, RTC], vec![]);
    m.handle_update(RibUpdate::RtcRoutesReceived {
        peer: peer_v4(OBS),
        session_id: 1,
        announced: vec![make_rtc_rib_route(OBS, 100, 100)],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut m);
    m.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(OBS),
        session_id: 1,
        afi: RTC.0,
        safi: RTC.1,
    });
    let mut sent = 0;
    for _ in 0..4 {
        drain_resync_ticks(&mut m);
        while let Ok(update) = rx.try_recv().map(delivered) {
            sent += update.vpn_announce.len();
        }
    }
    assert_eq!(sent, 10);
    assert!((family_gauge(&m, "l3vpn_ipv4_unicast") - 10.0).abs() < 0.5);
}
