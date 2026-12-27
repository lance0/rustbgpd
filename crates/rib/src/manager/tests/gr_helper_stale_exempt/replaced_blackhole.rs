//! A deleted blackhole must leave a GR helper whose session is replaced by a
//! second session and then returns on a third session.

use super::*;

const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeleteAt {
    BeforeRegister,
    AfterRegister,
    AfterSecondInitial,
    AfterOldEnd,
    AfterSecondEnd,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OldEnd {
    Clean,
    PeerDown,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SecondEnd {
    Clean,
    PeerDown,
}

fn manager_for(family: (Afi, Safi)) -> RibManager {
    let (_tx, rx) = mpsc::channel(16);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new()).with_selection_deferral(
        SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![family],
            }],
        },
    )
}

fn register_family(
    manager: &mut RibManager,
    session_id: u64,
    grouped: bool,
    family: (Afi, Safi),
) -> (
    mpsc::Sender<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let observer = peer_v4(OBSERVER);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: observer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([family]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(observer, session_id, tx.clone());
    if let RibUpdate::PeerUp {
        sendable_families,
        export_policy,
        ..
    } = &mut up
    {
        *sendable_families = vec![family];
        if !grouped {
            *export_policy = Some(private_policy(None));
        }
    }
    manager.handle_update(up);
    assert_eq!(manager.grouped_member_of(observer).is_some(), grouped);
    (tx, rx)
}

fn delete_prefix(manager: &mut RibManager, prefix: Prefix) {
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix,
        path_id: 0,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    assert!(result.try_recv().unwrap().unwrap().removed);
}

#[derive(Default)]
struct Wire {
    rows: BTreeMap<(Prefix, u32), bool>,
    markers: usize,
}

impl Wire {
    fn apply(&mut self, rx: &mut mpsc::Receiver<OutboundRouteUpdate>, family: (Afi, Safi)) {
        while let Ok(update) = rx.try_recv() {
            for key in update.unicast_withdrawals() {
                self.rows.remove(key);
            }
            for route in update.announce.iter() {
                self.rows.insert((route.prefix, route.path_id), false);
            }
            if update.end_of_rib.contains(&family) {
                self.markers += 1;
                self.rows.retain(|_, stale| !*stale);
            }
        }
    }
}

fn inject_family_blackhole(manager: &mut RibManager, family: (Afi, Safi)) -> Prefix {
    let prefix = if family == FAMILY {
        Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32))
    } else {
        Prefix::V6(Ipv6Prefix::new("2001:db8:1::2".parse().unwrap(), 128))
    };
    if family == FAMILY {
        let Prefix::V4(v4) = prefix else {
            unreachable!()
        };
        inject_rtbh(manager, v4);
    } else {
        let Prefix::V6(v6) = prefix else {
            unreachable!()
        };
        let mut route = make_route(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 9), 32), SOURCE);
        set_peer(&mut route, crate::PeerId::LOCAL);
        route.origin_type = crate::route::RouteOrigin::Local;
        route.prefix = Prefix::V6(v6);
        route.next_hop = "2001:db8::81".parse().unwrap();
        route.attributes = AttrSet::new(vec![
            PathAttribute::Origin(Origin::Igp),
            PathAttribute::AsPath(AsPath { segments: vec![] }),
            PathAttribute::Communities(vec![rustbgpd_wire::COMMUNITY_BLACKHOLE]),
        ]);
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectRoute { route, reply });
        result.try_recv().unwrap().unwrap();
    }
    prefix
}

fn run_case(
    family: (Afi, Safi),
    grouped: bool,
    delete_at: DeleteAt,
    old_end: OldEnd,
    second_end: SecondEnd,
) -> Result<(), String> {
    let mut manager = manager_for(family);
    let _source = connect_waiter_for(&mut manager, SOURCE, &[family]);
    let observer = peer_v4(OBSERVER);
    let (old_tx, mut old_rx) = register_family(&mut manager, 82, grouped, family);
    let prefix = inject_family_blackhole(&mut manager, family);
    let key = (prefix, 0);
    let mut wire = Wire::default();
    wire.apply(&mut old_rx, family);
    assert!(
        wire.rows.contains_key(&key),
        "old session got the blackhole"
    );

    let mut deleted = false;
    let mut delete = |manager: &mut RibManager| {
        if !deleted {
            delete_prefix(manager, prefix);
            deleted = true;
        }
    };
    if delete_at == DeleteAt::BeforeRegister {
        delete(&mut manager);
    }
    let (_second_tx, mut second_rx) = register_family(&mut manager, 182, grouped, family);
    for stale in wire.rows.values_mut() {
        *stale = true;
    }
    if delete_at == DeleteAt::AfterRegister {
        delete(&mut manager);
    }
    if delete_at == DeleteAt::AfterSecondInitial {
        wire.apply(&mut second_rx, family);
        delete(&mut manager);
    }
    match old_end {
        OldEnd::Clean => clean_end_of(&mut manager, OBSERVER, 82),
        OldEnd::PeerDown => manager.handle_update(RibUpdate::PeerDown {
            peer: observer,
            session_id: 82,
        }),
        OldEnd::None => {}
    }
    drop(old_tx);
    drop(old_rx);
    for _ in 0..4 {
        manager.distribute_resync_request();
        manager.resync_dirty_peers_bounded();
    }
    if delete_at == DeleteAt::AfterOldEnd {
        delete(&mut manager);
    }
    match second_end {
        SecondEnd::Clean => clean_end_of(&mut manager, OBSERVER, 182),
        SecondEnd::PeerDown => manager.handle_update(RibUpdate::PeerDown {
            peer: observer,
            session_id: 182,
        }),
    }
    if delete_at == DeleteAt::AfterSecondEnd {
        delete(&mut manager);
    }
    let _waiter = connect_waiter_for(&mut manager, WAITER, &[family]);
    assert!(manager.selection_deferred(family));
    let (_third_tx, mut third_rx) = register_family(&mut manager, 283, grouped, family);
    wire.apply(&mut third_rx, family);
    for _ in 0..8 {
        manager.resync_dirty_peers_bounded();
        wire.apply(&mut third_rx, family);
    }
    if wire.rows.contains_key(&key) {
        return Err(format!(
            "family={family:?} grouped={grouped} delete={delete_at:?} old_end={old_end:?} second_end={second_end:?}: client keeps deleted blackhole; markers={}",
            wire.markers
        ));
    }
    Ok(())
}

#[test]
fn deleted_blackhole_leaves_after_session_replacement() {
    let mut failures = Vec::new();
    let mut total = 0;
    for family in [FAMILY, V6] {
        for grouped in [false, true] {
            for delete_at in [
                DeleteAt::BeforeRegister,
                DeleteAt::AfterRegister,
                DeleteAt::AfterSecondInitial,
                DeleteAt::AfterOldEnd,
                DeleteAt::AfterSecondEnd,
            ] {
                for old_end in [OldEnd::Clean, OldEnd::PeerDown, OldEnd::None] {
                    for second_end in [SecondEnd::Clean, SecondEnd::PeerDown] {
                        total += 1;
                        if let Err(failure) =
                            run_case(family, grouped, delete_at, old_end, second_end)
                        {
                            failures.push(failure);
                        }
                    }
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} of {total} cases leave a deleted blackhole:\n{}",
        failures.len(),
        failures.join("\n")
    );
}
