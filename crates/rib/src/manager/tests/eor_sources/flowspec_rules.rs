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

fn grace_rule(peer: PeerId, port: Option<u64>) -> FlowSpecRoute {
    let mut route = rfc9117_v4_flowspec(addr(peer), 65_001);
    if let Some(port) = port {
        route
            .rule
            .components
            .push(rustbgpd_wire::FlowSpecComponent::DestinationPort(vec![
                rustbgpd_wire::flowspec::NumericMatch {
                    end_of_list: true,
                    and_bit: false,
                    lt: false,
                    gt: false,
                    eq: true,
                    value: port,
                },
            ]));
    }
    route
}

fn pending_rule_fixture() -> (RibManager, Output, FlowSpecRoute) {
    let mut manager = planned(vec![source(X, &[V4, FS4])]).with_flowspec_validation(65_000);
    let mut helper = up(&mut manager, HELPER, 1, open(&[V4, FS4]));
    let _x = up(&mut manager, X, 1, open(&[V4, FS4]));
    let x_addr = addr(X);
    let fs_route = grace_rule(X, None);
    manager.handle_update(feed_unicast(X, 1, vec![rfc9117_v4_cover(x_addr, 65_001)]));
    drain_route_chunks(&mut manager);
    manager.handle_update(end_of_rib(X, 1, V4));
    drain_unicast_release(&mut manager);
    assert_eq!(eors(&mut manager, &mut helper), [V4]);
    manager.handle_update(feed_flowspec(X, 1, vec![fs_route.clone()], vec![]));
    drain_route_chunks(&mut manager);
    manager.handle_update(end_of_rib(X, 1, FS4));
    assert_eq!(drain_flowspec_eors(&mut manager, &mut helper), []);
    (manager, helper, fs_route)
}

/// Count rule announcements and `FlowSpec` EOR updates on a receiver, and
/// whether any announcement followed the first EOR.
fn read_rule_and_eor(out: &mut Output, rule: &rustbgpd_wire::FlowSpecRule) -> (usize, usize, bool) {
    let mut announced = 0usize;
    let mut markers = 0usize;
    let mut after_marker = false;
    while let Ok(update) = out.try_recv() {
        let has_rule = update
            .flowspec_announce
            .iter()
            .any(|route| route.rule == *rule);
        if has_rule {
            if markers > 0 {
                after_marker = true;
            }
            announced += 1;
        }
        markers += update.end_of_rib.iter().filter(|&&f| f == FS4).count();
    }
    (announced, markers, after_marker)
}

fn probe_dest(n: u32, more: Option<u16>) -> Prefix {
    let prefix = match more {
        Some(m) => format!("2001:db8:{n:x}:{m:x}::"),
        None => format!("2001:db8:{n:x}::"),
    };
    Prefix::V6(Ipv6Prefix::new(
        prefix.parse().unwrap(),
        if more.is_some() { 64 } else { 48 },
    ))
}

fn probe_rule(peer: PeerId, n: u32) -> FlowSpecRoute {
    let mut route = make_flowspec_route(addr(peer));
    route.afi = Afi::Ipv6;
    let Prefix::V6(prefix) = probe_dest(n, None) else {
        unreachable!()
    };
    route.rule.components = vec![rustbgpd_wire::FlowSpecComponent::DestinationPrefix(
        rustbgpd_wire::FlowSpecPrefix::V6(rustbgpd_wire::Ipv6PrefixOffset { prefix, offset: 0 }),
    )];
    route.attributes = asp(65_001);
    route
}

fn probe_port_rule(peer: PeerId, n: u64) -> FlowSpecRoute {
    let mut route = probe_rule(peer, 1);
    route
        .rule
        .components
        .push(rustbgpd_wire::FlowSpecComponent::DestinationPort(vec![
            rustbgpd_wire::flowspec::NumericMatch {
                end_of_list: true,
                and_bit: false,
                lt: false,
                gt: false,
                eq: true,
                value: n,
            },
        ]));
    route
}

/// 4, 200 and 5,000 valid received rules must all precede `FlowSpec` EOR when
/// the unicast source never sends its EOR and the restart window expires.
#[tokio::test(start_paused = true)]
async fn flowspec_valid_rules_precede_end_of_rib_after_restart_window() {
    let mut late_counts = Vec::new();
    for (rules, more) in [(4usize, 1000usize), (200, 0), (5000, 0)] {
        let (tx, rx) = mpsc::channel(64);
        let manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_flowspec_validation(65_000);
        let actor = tokio::spawn(install(manager, vec![source(X, &[V6, FS6])]).run());
        let (messages, _x) = session(X, 1, open(&[V6, FS6]));
        let (helper, mut out) = session(HELPER, 1, open(&[V6, FS6]));
        for message in messages.into_iter().chain(helper) {
            tx.send(message).await.unwrap();
        }
        if more > 0 {
            for n in 1..=rules {
                let n = u32::try_from(n).unwrap();
                let mut announced = vec![uni(X, probe_dest(n, None), 65_001)];
                announced.extend(
                    (1..=more)
                        .map(|m| uni(X, probe_dest(n, Some(u16::try_from(m).unwrap())), 65_001)),
                );
                tx.send(RibUpdate::RoutesReceived {
                    peer: X,
                    session_id: 1,
                    announced,
                    withdrawn: vec![],
                    flowspec_announced: vec![probe_rule(X, n)],
                    flowspec_withdrawn: vec![],
                    evpn_announced: vec![],
                    evpn_withdrawn: vec![],
                    validated_with: None,
                })
                .await
                .unwrap();
            }
        } else {
            tx.send(RibUpdate::RoutesReceived {
                peer: X,
                session_id: 1,
                announced: vec![uni(X, probe_dest(1, None), 65_001)],
                withdrawn: vec![],
                flowspec_announced: (1..=rules)
                    .map(|n| probe_port_rule(X, u64::try_from(n).unwrap()))
                    .collect(),
                flowspec_withdrawn: vec![],
                evpn_announced: vec![],
                evpn_withdrawn: vec![],
                validated_with: None,
            })
            .await
            .unwrap();
        }
        tx.send(end_of_rib(X, 1, FS6)).await.unwrap();
        tokio::time::advance(MARKER).await;

        let mut sent = 0usize;
        let mut sent_before_marker = None;
        let mut markers = 0usize;
        for _ in 0..50_000 {
            tokio::time::advance(MS).await;
            while let Ok(update) = out.try_recv() {
                sent += update.flowspec_announce.len();
                if update.end_of_rib.contains(&FS6) {
                    markers += 1;
                    if sent_before_marker.is_none() {
                        sent_before_marker = Some(sent);
                    }
                }
            }
            if markers > 0 && sent >= rules {
                break;
            }
        }
        drop(tx);
        actor.await.unwrap();
        let before = sent_before_marker.expect("FlowSpec End-of-RIB was sent");
        assert_eq!(sent, rules, "rules={rules} more={more}");
        late_counts.push((rules, sent.saturating_sub(before)));
    }
    assert!(
        late_counts.iter().all(|&(_, late)| late == 0),
        "valid FlowSpec rules were announced after End-of-RIB: {late_counts:?}"
    );
}

#[tokio::test(start_paused = true)]
async fn flowspec_grace_ends_at_once_when_validation_finishes() {
    let (mut manager, mut helper, fs_route) = pending_rule_fixture();
    after(&mut manager, MARKER).await;
    assert_eq!(eors(&mut manager, &mut helper), []);
    while manager.process_flowspec_validation_chunk() {}
    tick(&mut manager);
    let (announced, markers, after_marker) = read_rule_and_eor(&mut helper, &fs_route.rule);
    assert_eq!((announced, markers), (1, 1));
    assert!(!after_marker, "valid rule must precede FlowSpec EOR");
    manager.assert_eor_settled();
    assert!(!manager.flowspec_validation_window_open());
}

#[tokio::test(start_paused = true)]
async fn flowspec_grace_releases_at_limit_and_stays_bounded_with_new_rules() {
    let (mut manager, mut helper, _) = pending_rule_fixture();
    after(&mut manager, MARKER).await;
    assert_eq!(eors(&mut manager, &mut helper), []);
    after(&mut manager, Duration::from_secs(5)).await;
    assert_eq!(eors(&mut manager, &mut helper), []);
    let new_rule = grace_rule(X, Some(80));
    manager.handle_update(feed_flowspec(X, 1, vec![new_rule], vec![]));
    drain_route_chunks(&mut manager);
    after(&mut manager, Duration::from_secs(4)).await;
    assert_eq!(eors(&mut manager, &mut helper), []);
    after(&mut manager, Duration::from_secs(1)).await;
    assert_eq!(eors(&mut manager, &mut helper), [FS4]);
    assert!(manager.flowspec_validation_pending_for(Afi::Ipv4));
    after(&mut manager, crate::manager::FLOWSPEC_EOR_VALIDATION_GRACE).await;
    tick(&mut manager);
    assert_eq!(queued_eors(&mut helper), []);
    manager.assert_eor_settled();
}

#[tokio::test(start_paused = true)]
async fn flowspec_grace_releases_once_on_withdrawal_and_source_flap() {
    let (mut manager, mut helper, fs_route) = pending_rule_fixture();
    after(&mut manager, MARKER).await;
    assert_eq!(eors(&mut manager, &mut helper), []);
    manager.handle_update(feed_flowspec(X, 1, vec![], vec![fs_route.selection_key()]));
    drain_route_chunks(&mut manager);
    assert_eq!(eors(&mut manager, &mut helper), [FS4]);
    assert!(!manager.flowspec_validation_pending_for(Afi::Ipv4));
    after(&mut manager, crate::manager::FLOWSPEC_EOR_VALIDATION_GRACE).await;
    tick(&mut manager);
    assert_eq!(queued_eors(&mut helper), []);

    let (mut manager, mut helper, _) = pending_rule_fixture();
    after(&mut manager, MARKER).await;
    assert_eq!(eors(&mut manager, &mut helper), []);
    down(&mut manager, X, 1);
    assert_eq!(eors(&mut manager, &mut helper), [FS4]);
    let _x2 = up(&mut manager, X, 2, open(&[V4, FS4]));
    after(&mut manager, crate::manager::FLOWSPEC_EOR_VALIDATION_GRACE).await;
    tick(&mut manager);
    assert_eq!(queued_eors(&mut helper), []);
    manager.assert_eor_settled();
}

#[tokio::test(start_paused = true)]
async fn flowspec_grace_client_flap_and_join_receive_one_marker_each() {
    let (mut manager, mut old_helper, fs_route) = pending_rule_fixture();
    after(&mut manager, MARKER).await;
    assert_eq!(eors(&mut manager, &mut old_helper), []);
    down(&mut manager, HELPER, 1);
    let mut helper = up(&mut manager, HELPER, 2, open(&[V4, FS4]));
    let mut joined = up(&mut manager, OTHER, 1, open(&[V4, FS4]));
    tick(&mut manager);
    assert!(!queued_eors(&mut helper).contains(&FS4));
    assert!(!queued_eors(&mut joined).contains(&FS4));
    while manager.process_flowspec_validation_chunk() {}
    tick(&mut manager);
    for out in [&mut helper, &mut joined] {
        let (announced, markers, after_marker) = read_rule_and_eor(out, &fs_route.rule);
        assert_eq!(markers, 1);
        assert!(announced <= 1);
        assert!(!after_marker);
    }
    assert_eq!(queued_eors(&mut old_helper), []);
    manager.assert_eor_settled();
}

#[tokio::test(start_paused = true)]
async fn flowspec_grace_is_per_family_and_waits_for_late_unicast_source() {
    let mut manager =
        planned(vec![source(X, &[V4, FS4, V6, FS6])]).with_flowspec_validation(65_000);
    let mut helper = up(&mut manager, HELPER, 1, open(&[V4, FS4, V6, FS6]));
    let _x = up(&mut manager, X, 1, open(&[V4, FS4, V6, FS6]));
    let x_addr = addr(X);
    let fs4 = rfc9117_v4_flowspec(x_addr, 65_001);
    manager.handle_update(feed_unicast(
        X,
        1,
        vec![
            rfc9117_v4_cover(x_addr, 65_001),
            rfc9117_v6_cover(x_addr, 65_001),
        ],
    ));
    drain_route_chunks(&mut manager);
    manager.handle_update(feed_flowspec(X, 1, vec![fs4.clone()], vec![]));
    drain_route_chunks(&mut manager);
    manager.handle_update(end_of_rib(X, 1, FS4));
    manager.handle_update(end_of_rib(X, 1, FS6));
    assert_eq!(eors(&mut manager, &mut helper), []);
    after(&mut manager, MARKER).await;
    manager.expire_selection_deferral();
    drain_unicast_release(&mut manager);
    let markers = drain_flowspec_eors(&mut manager, &mut helper);
    for family in [V4, V6, FS6] {
        assert_eq!(
            markers.iter().filter(|&&marker| marker == family).count(),
            1,
            "{family:?}: {markers:?}"
        );
    }
    assert!(
        !markers.contains(&FS4),
        "IPv4 validation is still pending: {markers:?}"
    );
    manager.handle_update(end_of_rib(X, 1, V4));
    manager.handle_update(end_of_rib(X, 1, V6));
    assert_eq!(drain_flowspec_eors(&mut manager, &mut helper), []);
    while manager.process_flowspec_validation_chunk() {}
    let mut announced = 0usize;
    let mut markers = 0usize;
    let mut after_marker = false;
    for step in 0..64 {
        while let Ok(update) = helper.try_recv() {
            let has_rule = update.flowspec_announce.iter().any(|r| r.rule == fs4.rule);
            if has_rule {
                if markers > 0 {
                    after_marker = true;
                }
                announced += 1;
            }
            markers += update.end_of_rib.iter().filter(|&&f| f == FS4).count();
        }
        if step == 0 || manager.marker_release_pending() || manager.owing_runnable() {
            tick(&mut manager);
            if manager.owing_runnable() {
                manager.resync_dirty_peers_bounded();
            }
        } else {
            break;
        }
    }
    while let Ok(update) = helper.try_recv() {
        let has_rule = update.flowspec_announce.iter().any(|r| r.rule == fs4.rule);
        if has_rule {
            if markers > 0 {
                after_marker = true;
            }
            announced += 1;
        }
        markers += update.end_of_rib.iter().filter(|&&f| f == FS4).count();
    }
    assert_eq!((announced, markers), (1, 1));
    assert!(!after_marker);
    manager.assert_eor_settled();
}

#[tokio::test(start_paused = true)]
async fn flowspec_grace_does_not_send_on_shutdown_or_leak_into_a_new_restart() {
    let (mut manager, mut helper, _) = pending_rule_fixture();
    after(&mut manager, MARKER).await;
    assert_eq!(eors(&mut manager, &mut helper), []);
    run_shutdown(manager, super::super::ShutdownSignal::BeginClose, vec![]);
    assert_eq!(
        queued_eors(&mut helper),
        [],
        "shutdown released held FlowSpec EOR"
    );
    let mut next = planned(vec![source(X, &[V4, FS4])]).with_flowspec_validation(65_000);
    let mut next_helper = up(&mut next, HELPER, 2, open(&[V4, FS4]));
    let _x = up(&mut next, X, 2, open(&[V4, FS4]));
    assert_eq!(eors(&mut next, &mut next_helper), []);
    assert_eq!(queued_eors(&mut helper), []);
}
