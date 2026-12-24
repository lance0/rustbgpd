//! `FlowSpec` End-of-RIB with received and injected rules under RFC 9117
//! validation.

use super::*;
use crate::route::FlowSpecRoute;

const FS4: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpec);
const FS6: (Afi, Safi) = (Afi::Ipv6, Safi::FlowSpec);

fn asp(asn: u32) -> Arc<AttrSet> {
    AttrSet::new(vec![rustbgpd_wire::PathAttribute::AsPath(
        rustbgpd_wire::AsPath {
            segments: vec![rustbgpd_wire::AsPathSegment::AsSequence(vec![asn])],
        },
    )])
}

fn addr(peer: PeerId) -> Ipv4Addr {
    match peer.addr() {
        std::net::IpAddr::V4(a) => a,
        std::net::IpAddr::V6(_) => unreachable!(),
    }
}

/// Destination of rule `n`: `198.51.n.0/24` or `2001:db8:n::/48`.
fn dest(v6: bool, n: u8, more: Option<u16>) -> Prefix {
    if v6 {
        let base = format!("2001:db8:{n:x}:{:x}::", more.unwrap_or(0));
        let len = if more.is_some() { 64 } else { 48 };
        Prefix::V6(Ipv6Prefix::new(base.parse().unwrap(), len))
    } else {
        let host = more.map_or(0, |m| u8::try_from(m).unwrap());
        let len = if more.is_some() { 32 } else { 24 };
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, n, host), len))
    }
}

fn rule(peer: PeerId, v6: bool, n: u8) -> FlowSpecRoute {
    let mut route = make_flowspec_route(addr(peer));
    if v6 {
        route.afi = Afi::Ipv6;
    }
    let prefix = match dest(v6, n, None) {
        Prefix::V4(p) => rustbgpd_wire::FlowSpecPrefix::V4(p),
        Prefix::V6(prefix) => {
            rustbgpd_wire::FlowSpecPrefix::V6(rustbgpd_wire::Ipv6PrefixOffset { prefix, offset: 0 })
        }
    };
    route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(prefix)];
    route.attributes = asp(65_001);
    route
}

fn uni(peer: PeerId, prefix: Prefix, asn: u32) -> Route {
    let mut route = match prefix {
        Prefix::V4(p) => make_route(p, addr(peer)),
        Prefix::V6(p) => make_v6_route(p, "2001:db8::1".parse().unwrap()),
    };
    set_peer(&mut route, peer);
    route.attributes = asp(asn);
    route
}

/// A rule injected before the helper's flap and deleted while it is away
/// must be withdrawn from it while `FlowSpec` End-of-RIB is held.
#[tokio::test(start_paused = true)]
async fn deleted_injected_rule_leaves_a_returning_helper_while_end_of_rib_waits() {
    let mut failed = vec![];
    // Which hold is left: FlowSpec's own source, or only unicast.
    for unicast_only in [false, true] {
        for validation in [true, false] {
            let mut m = planned(vec![source(X, &[V4, FS4])]);
            if validation {
                m = m.with_flowspec_validation(65_000);
            }
            let mut out = up(&mut m, HELPER, 1, open(&[V4, FS4]));
            let _x = up(&mut m, X, 1, open(&[V4, FS4]));
            let mut injected = rule(X, false, 1);
            injected.origin_type = crate::RouteOrigin::Local;
            injected.peer = PeerId::LOCAL;
            let key = injected.selection_key();
            let (reply, mut rx) = oneshot::channel();
            m.handle_update(RibUpdate::InjectFlowSpec {
                route: injected,
                reply,
            });
            rx.try_recv().unwrap().unwrap();
            if unicast_only {
                m.handle_update(end_of_rib(X, 1, FS4));
            }
            let mut has = false;
            let mut swept = false;
            let mut settle = |m: &mut RibManager, out: &mut Output| {
                for _ in 0..8 {
                    tick(m);
                    m.resync_dirty_peers_bounded();
                }
                while let Ok(u) = out.try_recv() {
                    if u.flowspec_withdraw.contains(&key) {
                        has = false;
                    }
                    if u.flowspec_announce.iter().any(|r| r.selection_key() == key) {
                        has = true;
                    }
                    if u.end_of_rib.contains(&FS4) {
                        swept = true;
                    }
                }
                (has, std::mem::take(&mut swept))
            };
            assert!(settle(&mut m, &mut out).0);
            m.handle_update(RibUpdate::PeerGracefulRestart {
                peer: HELPER,
                session_id: 1,
                restart_time: 120,
                stale_routes_time: 360,
                gr_families: vec![V4, FS4],
                peer_notification_gr: false,
                peer_llgr_capable: false,
                peer_llgr_families: vec![],
                llgr_stale_time: 0,
            });
            drain_source_departure(&mut m);
            let (reply, mut rx) = oneshot::channel();
            m.handle_withdraw_flowspec(key.clone(), false, "", false, None, reply);
            rx.try_recv().unwrap().unwrap();
            let mut out = up(&mut m, HELPER, 2, open(&[V4, FS4]));
            let (has, eor) = settle(&mut m, &mut out);
            if has && !eor {
                failed.push((unicast_only, validation));
            }
        }
    }
    assert!(
        failed.is_empty(),
        "deleted rule stays at the helper: (unicast_only, validation) = {failed:?}"
    );
}

/// A client with Restart State set does not wait for missing neighbors, but
/// it does wait for unicast selection: rules are validated only after that.
#[tokio::test(start_paused = true)]
async fn restarting_client_waits_for_unicast_selection() {
    let (tx, rx) = mpsc::channel(64);
    let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_flowspec_validation(65_000);
    let actor = tokio::spawn(install(manager, vec![source(X, &[V4, FS4])]).run());
    let restarting = Open {
        restarting: true,
        ..open(&[V4, FS4])
    };
    let (messages, _x) = session(X, 1, open(&[V4, FS4]));
    let (client, mut out) = session(OTHER, 1, restarting);
    for message in messages.into_iter().chain(client) {
        tx.send(message).await.unwrap();
    }
    for (family, expected) in [(FS4, vec![]), (V4, vec![V4, FS4])] {
        tx.send(end_of_rib(X, 1, family)).await.unwrap();
        for _ in 0..10 {
            sync(&tx).await;
            tokio::time::sleep(20 * MS).await;
        }
        let mut sent = queued_eors(&mut out);
        sent.sort_by_key(|&(_, safi)| safi != Safi::Unicast);
        assert_eq!(sent, expected);
    }
    drop(tx);
    actor.await.unwrap();
}

/// In the running actor the source's last End-of-RIB is the unicast one, so
/// validation starts only then. Every rule goes out before End-of-RIB. If the
/// source never sends it, the restart window ends both waits, and the paged
/// unicast release still wakes the one marker.
#[tokio::test(start_paused = true)]
async fn rules_validated_after_selection_precede_end_of_rib() {
    for (rules, more, finished) in [(200, 0, true), (4, 300, true), (4, 1_000, false)] {
        let (tx, rx) = mpsc::channel(64);
        let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_flowspec_validation(65_000);
        let actor = tokio::spawn(install(manager, vec![source(X, &[V6, FS6])]).run());
        let (messages, _x) = session(X, 1, open(&[V6, FS6]));
        let (helper, mut out) = session(HELPER, 1, open(&[V6, FS6]));
        for message in messages.into_iter().chain(helper) {
            tx.send(message).await.unwrap();
        }
        for n in 1..=rules {
            let mut announced = vec![uni(X, dest(true, n, None), 65_001)];
            announced.extend((1..=more).map(|m| uni(X, dest(true, n, Some(m)), 65_001)));
            tx.send(RibUpdate::RoutesReceived {
                peer: X,
                session_id: 1,
                announced,
                withdrawn: vec![],
                flowspec_announced: vec![rule(X, true, n)],
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .await
            .unwrap();
        }
        tx.send(end_of_rib(X, 1, FS6)).await.unwrap();
        if finished {
            tx.send(end_of_rib(X, 1, V6)).await.unwrap();
        } else {
            tokio::time::sleep(MARKER).await;
        }
        let mut sent = 0;
        let mut before_marker = None;
        for _ in 0..50 {
            // Step the clock while the actor works: a paused clock alone
            // moves only when no work is left.
            for _ in 0..50 {
                tokio::time::advance(4 * MS).await;
            }
            sync(&tx).await;
            while let Ok(update) = out.try_recv() {
                sent += update.flowspec_announce.len();
                if update.end_of_rib.contains(&FS6) {
                    assert!(before_marker.replace(sent).is_none(), "two markers");
                }
            }
        }
        drop(tx);
        actor.await.unwrap();
        assert_eq!(sent, usize::from(rules));
        if finished {
            assert_eq!(before_marker, Some(sent), "{more} more-specific routes");
        } else {
            // Validation can end after the window, which bounds the wait.
            assert!(before_marker.is_some());
        }
    }
}
