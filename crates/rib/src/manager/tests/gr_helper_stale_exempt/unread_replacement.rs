//! A learned replacement was admitted, but the helper never read it. Its
//! source withdraws while the helper is away: no other candidate remains.

use super::*;

const FLOW: (Afi, Safi) = (Afi::Ipv4, Safi::FlowSpec);

#[derive(Clone, Copy)]
enum Window {
    Grace,
    Selection,
    /// A neighbor that has not returned after a planned restart.
    Sources,
}

fn backup(manager: &mut RibManager, family: (Afi, Safi), prefix: Ipv4Prefix, add: bool) {
    if family == FAMILY {
        if add {
            announce(manager, [prefix]);
        } else {
            withdraw_received(manager, prefix);
        }
        return;
    }
    let route = make_flowspec_route(SOURCE);
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 81,
        announced: vec![],
        withdrawn: vec![],
        flowspec_withdrawn: (!add).then(|| route.selection_key()).into_iter().collect(),
        flowspec_announced: add.then_some(route).into_iter().collect(),
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

fn local(manager: &mut RibManager, family: (Afi, Safi), prefix: Ipv4Prefix, add: bool) {
    if family == FAMILY {
        if add {
            inject_rtbh(manager, prefix);
        } else {
            delete(manager, prefix);
        }
        return;
    }
    let mut rule = make_flowspec_route(SOURCE);
    if add {
        rule.peer = crate::PeerId::LOCAL;
        rule.origin_type = crate::route::RouteOrigin::Local;
        rule.peer_router_id = Ipv4Addr::UNSPECIFIED;
        rule.attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::LocalPref(200),
        ]);
        let (reply, mut result) = oneshot::channel();
        manager.handle_inject_flowspec(rule, reply);
        result.try_recv().unwrap().unwrap();
    } else {
        let (reply, mut result) = oneshot::channel();
        manager.handle_withdraw_flowspec(rule.selection_key(), false, "", false, None, reply);
        assert!(result.try_recv().unwrap().unwrap().removed);
    }
}

fn setup(family: (Afi, Safi), window: Window, deadline: tokio::time::Instant) -> RibManager {
    let mut manager = RibManager::new(
        mpsc::channel(8).1,
        dummy_query_rx(),
        None,
        Some(Ipv4Addr::new(10, 255, 0, 254)),
        BgpMetrics::new(),
    );
    // Only startup neighbors are in the selection roster. For grace,
    // release selection on the helper's first marker. For a late hold the
    // source and helper joined after startup, before the first waiter.
    let waiter = match window {
        Window::Grace | Window::Sources => OBSERVER,
        Window::Selection => WAITER,
    };
    manager = manager.with_selection_deferral(SelectionDeferralConfig {
        timeout: Duration::from_secs(60),
        waiters: vec![SelectionDeferralWaiterConfig {
            peer: peer_v4(waiter).into(),
            families: vec![family],
        }],
    });
    match window {
        Window::Grace => manager.with_eor_grace(crate::EorGraceConfig {
            peers: vec![crate::EorGracePeerConfig {
                peer: peer_v4(OBSERVER).into(),
                deadline,
                families: vec![family],
            }],
            replay_owners: vec![],
        }),
        Window::Sources => {
            let start = tokio::time::Instant::now();
            let missing = SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![family],
            };
            manager.with_eor_source_wait([missing], start, deadline)
        }
        Window::Selection => manager,
    }
}

fn last(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> Option<PeerId> {
    std::iter::from_fn(|| rx.try_recv().ok())
        .filter_map(|update| {
            update
                .announce
                .first()
                .map(|r| r.peer)
                .or_else(|| update.flowspec_announce.first().map(|r| r.peer))
        })
        .last()
}

#[derive(Clone, Copy, PartialEq)]
enum Loss {
    WhileAway,
    AfterReturn,
    SecondFlap,
}

fn replacement(family: (Afi, Safi), window: Window, loss: Loss) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    let mut manager = setup(family, window, deadline);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let _source = connect_waiter_for(&mut manager, SOURCE, &[family]);
    let mut old = if family == FAMILY && loss == Loss::SecondFlap {
        register(&mut manager, 82, false, false).1
    } else {
        connect_waiter_for(&mut manager, OBSERVER, &[family])
    };
    if !matches!(window, Window::Selection) {
        assert!(manager.selection_deferred(family));
        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(OBSERVER),
            session_id: 82,
            afi: family.0,
            safi: family.1,
        });
        assert!(manager.eor_withheld(peer_v4(OBSERVER), family));
        drain_resync_ticks(&mut manager);
    }
    assert!(!manager.selection_deferred(family));
    backup(&mut manager, family, prefix, true);
    drain_resync_ticks(&mut manager);
    assert_eq!(last(&mut old), Some(peer_v4(SOURCE)));
    local(&mut manager, family, prefix, true);
    drain_resync_ticks(&mut manager);
    assert_eq!(last(&mut old), Some(crate::PeerId::LOCAL));
    local(&mut manager, family, prefix, false);
    drain_resync_ticks(&mut manager);
    flowspec::end_session(&mut manager, family);
    // Inspect the discarded queue without applying it to the helper.
    assert_eq!(last(&mut old), Some(peer_v4(SOURCE)));
    if loss == Loss::SecondFlap {
        let mut middle = connect_waiter_for(&mut manager, OBSERVER, &[family]);
        drain_resync_ticks(&mut manager);
        flowspec::end_session(&mut manager, family);
        assert_eq!(last(&mut middle), Some(peer_v4(SOURCE)));
    }
    if loss != Loss::AfterReturn {
        backup(&mut manager, family, prefix, false);
    }
    let _waiter = matches!(window, Window::Selection)
        .then(|| connect_waiter_for(&mut manager, WAITER, &[family]));
    let mut new = connect_waiter_for(&mut manager, OBSERVER, &[family]);
    assert!(manager.eor_withheld(peer_v4(OBSERVER), family));
    if loss == Loss::AfterReturn {
        drain_resync_ticks(&mut manager);
        while let Ok(update) = new.try_recv() {
            assert!(update.unicast_withdrawals().next().is_none());
            assert_eq!(update.flowspec_withdraw, []);
            assert!(update.announce.is_empty() && update.flowspec_announce.is_empty());
            assert!(!update.end_of_rib.contains(&family));
        }
        assert!(!manager.resync_tick_pending());
        backup(&mut manager, family, prefix, false);
    }
    check_return(&mut manager, new, family, prefix, window, deadline);
}

fn check_return(
    manager: &mut RibManager,
    mut new: mpsc::Receiver<OutboundRouteUpdate>,
    family: (Afi, Safi),
    prefix: Ipv4Prefix,
    window: Window,
    deadline: tokio::time::Instant,
) {
    let mut stale = true;
    let mut markers = 0;
    let mut drain = |manager: &mut RibManager, stale: &mut bool| {
        for _ in 0..8 {
            while let Ok(update) = new.try_recv() {
                assert!(update.announce.is_empty() && update.flowspec_announce.is_empty());
                if update
                    .unicast_withdrawals()
                    .any(|k| *k == (Prefix::V4(prefix), 0))
                    || update
                        .flowspec_withdraw
                        .contains(&make_flowspec_route(SOURCE).selection_key())
                {
                    *stale = false;
                }
                if update.end_of_rib.contains(&family) {
                    markers += 1;
                    *stale = false;
                }
            }
            if !manager.resync_tick_pending() {
                return markers;
            }
            manager.resync_dirty_peers_bounded();
        }
        panic!("retry did not settle");
    };
    assert_eq!(drain(manager, &mut stale), 0);
    let before_marker = stale;
    match window {
        Window::Grace | Window::Sources => manager.expire_eor_holds(deadline),
        Window::Selection => {
            assert!(manager.selection_deferred(family));
            manager.handle_update(RibUpdate::EndOfRib {
                peer: peer_v4(WAITER),
                session_id: 83,
                afi: family.0,
                safi: family.1,
            });
        }
    }
    assert_eq!(drain(manager, &mut stale), 1);
    assert!(!stale);
    assert!(
        !before_marker,
        "deleted injection survived until End-of-RIB"
    );
}

#[test]
fn unicast_grace() {
    replacement(FAMILY, Window::Grace, Loss::WhileAway);
    replacement(FAMILY, Window::Grace, Loss::SecondFlap);
}
#[test]
fn unicast_selection() {
    replacement(FAMILY, Window::Selection, Loss::WhileAway);
    replacement(FAMILY, Window::Selection, Loss::AfterReturn);
}
#[test]
fn flowspec_grace() {
    replacement(FLOW, Window::Grace, Loss::WhileAway);
    replacement(FLOW, Window::Grace, Loss::SecondFlap);
}
#[test]
fn flowspec_selection() {
    replacement(FLOW, Window::Selection, Loss::WhileAway);
    replacement(FLOW, Window::Selection, Loss::AfterReturn);
}

#[test]
fn unicast_awaited_source() {
    replacement(FAMILY, Window::Sources, Loss::WhileAway);
    replacement(FAMILY, Window::Sources, Loss::SecondFlap);
}
#[test]
fn flowspec_awaited_source() {
    replacement(FLOW, Window::Sources, Loss::WhileAway);
    replacement(FLOW, Window::Sources, Loss::SecondFlap);
}
