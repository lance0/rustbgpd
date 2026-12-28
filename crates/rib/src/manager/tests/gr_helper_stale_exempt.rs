//! A receiver that is a GR helper keeps our routes stale after a clean
//! session end (RFC 4724 §4.2) and drops them only at our End-of-RIB, which
//! a selection hold defers until release. An exempt row deleted before the
//! new session re-sends it must still be withdrawn inside the hold.

use std::collections::BTreeMap;

use super::selection_deferral_dirty_rtbh::{connect, manager_with_dormant_waiter, private_policy};
use super::*;
use crate::update::OutboundRouteUpdate;

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 81);
const OBSERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 82);
const WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 83);

/// The peer's view: each key and whether it is a stale leftover from the
/// session that ended.
type PeerRib = BTreeMap<(Prefix, u32), bool>;

/// Applies every queued update; `keep` must stay on the peer after each one.
fn apply(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    rib: &mut PeerRib,
    keep: Option<(Prefix, u32)>,
) -> usize {
    apply_observing(rx, rib, keep, |_, _| {})
}

/// Observe the receiver after applying the rows and before processing its family marker.
fn apply_observing(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    rib: &mut PeerRib,
    keep: Option<(Prefix, u32)>,
    mut observe: impl FnMut(&OutboundRouteUpdate, &PeerRib),
) -> usize {
    let mut markers = 0;
    while let Ok(update) = rx.try_recv() {
        assert!(
            (update.unicast_withdrawals().next().is_none() && update.announce.is_empty())
                || update.exact_export_snapshot.is_some(),
            "the transport resets a session on a route-bearing envelope without its export snapshot"
        );
        for key in update.unicast_withdrawals() {
            rib.remove(key);
        }
        for route in update.announce.iter() {
            rib.insert((route.prefix, route.path_id), false);
        }
        observe(&update, rib);
        if update.end_of_rib.contains(&FAMILY) {
            markers += 1;
            rib.retain(|_, stale| !*stale);
        }
        assert!(
            keep.is_none_or(|key| rib.contains_key(&key)),
            "a kept row (a live RTBH or a rightly stale one) never leaves the peer, even briefly"
        );
    }
    markers
}

type Session = (
    mpsc::Sender<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
    Vec<mpsc::OwnedPermit<OutboundRouteUpdate>>,
);

/// Registers a session; `full` occupies its writer before `PeerUp`, so the
/// initial table waits for a later resync.
fn register(manager: &mut RibManager, session_id: u64, grouped: bool, full: bool) -> Session {
    register_peer(manager, OBSERVER, session_id, grouped, full, false)
}

/// [`register`] for any receiver; `add_path` negotiates Add-Path send.
fn register_peer(
    manager: &mut RibManager,
    address: Ipv4Addr,
    session_id: u64,
    grouped: bool,
    full: bool,
    add_path: bool,
) -> Session {
    register_with(manager, address, session_id, grouped, full, add_path, false)
}

/// [`register_peer`]; `orf` negotiates Address Prefix ORF receive, which
/// holds the initial table until the peer sends its ORF.
#[expect(
    clippy::fn_params_excessive_bools,
    reason = "each flag is one independent session property of the fixture"
)]
fn register_with(
    manager: &mut RibManager,
    address: Ipv4Addr,
    session_id: u64,
    grouped: bool,
    full: bool,
    add_path: bool,
    orf: bool,
) -> Session {
    let observer = peer_v4(address);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: observer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, rx) = mpsc::channel(64);
    let occupied: Vec<_> = if full {
        std::iter::from_fn(|| tx.clone().try_reserve_owned().ok()).collect()
    } else {
        Vec::new()
    };
    let mut up = super::lifecycle::test_peer_up(observer, session_id, tx.clone());
    if let RibUpdate::PeerUp {
        sendable_families,
        export_policy,
        per_client_best,
        add_path_send_families,
        negotiated_orf_recv,
        ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY];
        if orf {
            *negotiated_orf_recv = vec![FAMILY];
        }
        if !grouped {
            *export_policy = Some(private_policy(None));
        }
        if add_path {
            *per_client_best = true;
            *add_path_send_families = add_path_limits([FAMILY], 2);
        }
    }
    manager.handle_update(up);
    // A deferred registration joins its group when the run loop completes it.
    if manager.pending_initial_registrations.contains(&observer) {
        assert!(manager.grouped_member_of(observer).is_none());
    } else {
        assert_eq!(manager.grouped_member_of(observer).is_some(), grouped);
    }
    (tx, rx, occupied)
}

pub(super) fn inject_rtbh(manager: &mut RibManager, prefix: Ipv4Prefix) {
    inject_with_communities(manager, prefix, vec![rustbgpd_wire::COMMUNITY_BLACKHOLE]);
}

fn inject_with_communities(manager: &mut RibManager, prefix: Ipv4Prefix, communities: Vec<u32>) {
    let mut route = make_route(prefix, SOURCE);
    set_peer(&mut route, crate::PeerId::LOCAL);
    route.origin_type = crate::route::RouteOrigin::Local;
    route.attributes = AttrSet::new(vec![
        PathAttribute::Origin(Origin::Igp),
        PathAttribute::AsPath(AsPath { segments: vec![] }),
        PathAttribute::Communities(communities),
    ]);
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    result.try_recv().unwrap().unwrap();
}

fn delete(manager: &mut RibManager, prefix: Ipv4Prefix) {
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix: Prefix::V4(prefix),
        path_id: 0,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    assert!(result.try_recv().unwrap().unwrap().removed);
}

fn clean_end(manager: &mut RibManager, session_id: u64) {
    clean_end_of(manager, OBSERVER, session_id);
}

fn clean_end_of(manager: &mut RibManager, address: Ipv4Addr, session_id: u64) {
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer: peer_v4(address),
        session_id,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![FAMILY],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    // The actor finishes private retirement before it admits the next session.
    drain_source_departure(manager);
}

/// `stuck_withdraw`: the delete happens before the session ends, behind a
/// full writer. Otherwise the new session registers behind a full writer
/// and the delete lands before its initial table is admitted. The new
/// session may reuse the ended session's id; its channel is always new.
fn assert_deleted_exempt_leaves_helper_within_hold(
    grouped: bool,
    stuck_withdraw: bool,
    new_session: u64,
    aggregate: bool,
) {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (old_tx, mut old_rx, _) = register(&mut manager, 82, grouped, false);
    let mut peer_rib = PeerRib::new();
    apply(&mut old_rx, &mut peer_rib, None);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    // A BLACKHOLE aggregate is exempt by its community, a host by length.
    let rtbh = if aggregate {
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)
    } else {
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32)
    };
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, kept);
    apply(&mut old_rx, &mut peer_rib, None);
    let key = (Prefix::V4(rtbh), 0);
    let kept_key = (Prefix::V4(kept), 0);
    assert!(peer_rib.contains_key(&key));

    if stuck_withdraw {
        let occupied: Vec<_> =
            std::iter::from_fn(|| old_tx.clone().try_reserve_owned().ok()).collect();
        delete(&mut manager, rtbh);
        drop(occupied);
    }
    // Clean end toward a GR helper: the peer keeps every row stale.
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in peer_rib.values_mut() {
        *stale = true;
    }

    let (_new_tx, mut new_rx, occupied) =
        register(&mut manager, new_session, grouped, !stuck_withdraw);
    if !stuck_withdraw {
        delete(&mut manager, rtbh);
        drop(occupied);
        // The resync tick runs while the writer is free but the new table
        // has not been resent; nothing may be withdrawn before it is.
        assert!(manager.dirty_peers.contains(&peer_v4(OBSERVER)));
        manager.resync_dirty_peers_bounded();
        apply(&mut new_rx, &mut peer_rib, Some(kept_key));
    }
    let mut markers = 0;
    for _ in 0..4 {
        // The resync timer is the only driver while nothing else changes.
        manager.resync_dirty_peers_bounded();
        markers += apply(&mut new_rx, &mut peer_rib, Some(kept_key));
    }
    assert!(manager.selection_deferred(FAMILY), "still inside the hold");
    assert_eq!(markers, 0, "End-of-RIB stays deferred until release");
    assert!(
        !peer_rib.contains_key(&key),
        "the deleted RTBH leaves the helper inside the hold; peer {peer_rib:?}"
    );
    assert_eq!(
        peer_rib.get(&kept_key),
        Some(&false),
        "the live RTBH is re-sent and never withdrawn"
    );
    assert!(manager.helper_stale_exempt.is_empty());

    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: u64::from(WAITER.octets()[3]),
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    let mut markers = apply(&mut new_rx, &mut peer_rib, Some(kept_key));
    for _ in 0..4 {
        manager.distribute_resync_request();
        manager.resync_dirty_peers_bounded();
        markers += apply(&mut new_rx, &mut peer_rib, Some(kept_key));
    }
    assert!(!manager.selection_deferred(FAMILY));
    assert_eq!(markers, 1, "release sends the deferred End-of-RIB once");
    assert_eq!(
        peer_rib.into_iter().collect::<Vec<_>>(),
        [(kept_key, false)],
        "the peer converges on the live table"
    );
}

#[test]
fn private_helper_drops_rtbh_deleted_behind_a_full_writer_before_the_flap() {
    assert_deleted_exempt_leaves_helper_within_hold(false, true, 182, false);
}

#[test]
fn private_helper_drops_stale_rtbh_when_the_new_session_reuses_its_id() {
    assert_deleted_exempt_leaves_helper_within_hold(false, true, 82, false);
    assert_deleted_exempt_leaves_helper_within_hold(false, false, 82, false);
}

#[test]
fn private_helper_drops_rtbh_deleted_before_the_new_table_is_admitted() {
    assert_deleted_exempt_leaves_helper_within_hold(false, false, 182, false);
}

#[test]
fn grouped_helper_drops_rtbh_deleted_behind_a_full_writer_before_the_flap() {
    assert_deleted_exempt_leaves_helper_within_hold(true, true, 182, false);
}

fn count_withdrawals(
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    rib: &mut PeerRib,
    target: (Prefix, u32),
) -> (usize, usize) {
    let mut withdrawals = 0;
    let markers = apply_observing(rx, rib, None, |update, _| {
        withdrawals += update
            .unicast_withdrawals()
            .filter(|k| **k == target)
            .count();
    });
    (withdrawals, markers)
}

fn assert_withheld_and_kept_withdraw_once(
    manager: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    peer_rib: &mut PeerRib,
    kept: Ipv4Prefix,
    withheld: Ipv4Prefix,
    label: &str,
) {
    let observer = peer_v4(OBSERVER);
    let (kept_key, withheld_key) = ((Prefix::V4(kept), 0), (Prefix::V4(withheld), 0));

    manager.resync_dirty_peers_bounded();
    apply(rx, peer_rib, Some(kept_key));
    let carried = &manager.helper_stale_exempt[&observer].keys;
    assert!(
        !carried.contains(&kept_key.into()) && carried.contains(&withheld_key.into()),
        "{label}: carry={carried:?}"
    );

    delete(manager, withheld);
    let (mut w_withheld, mut markers) = (0, 0);
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        let (w, m) = count_withdrawals(rx, peer_rib, withheld_key);
        w_withheld += w;
        markers += m;
    }
    assert!(manager.selection_deferred(FAMILY), "{label}");
    assert_eq!((w_withheld, markers), (1, 0), "{label}");
    assert!(!peer_rib.contains_key(&withheld_key), "{label}");
    assert!(manager.helper_stale_exempt.is_empty(), "{label}");

    // Counterpart: deleting the re-advertised key sends exactly one withdrawal.
    delete(manager, kept);
    let (mut w_kept, mut markers_after) = count_withdrawals(rx, peer_rib, kept_key);
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        let (w, m) = count_withdrawals(rx, peer_rib, kept_key);
        w_kept += w;
        markers_after += m;
    }
    assert_eq!((w_kept, markers_after), (1, 0), "{label}");
    assert!(!peer_rib.contains_key(&kept_key), "{label}");
}

#[test]
fn limited_helper_withdraws_deleted_withheld_rtbh_and_readvertised_once() {
    use super::outbound_prefix_limits::{apply as apply_limits, limit_config, prepare};

    for grouped in [false, true] {
        let mut manager = manager_with_dormant_waiter();
        let _source = connect(&mut manager, SOURCE, 64, false, false);
        let (_old_tx, mut old_rx, _) = register(&mut manager, 82, grouped, false);
        let mut peer_rib = PeerRib::new();
        apply(&mut old_rx, &mut peer_rib, None);
        let _waiter = connect(&mut manager, WAITER, 64, true, false);
        assert!(manager.selection_deferred(FAMILY));

        let p1 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
        let p2 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
        let (k1, k2) = ((Prefix::V4(p1), 0), (Prefix::V4(p2), 0));
        inject_rtbh(&mut manager, p1);
        inject_rtbh(&mut manager, p2);
        apply(&mut old_rx, &mut peer_rib, None);

        clean_end(&mut manager, 82);
        drop(old_rx);
        for stale in peer_rib.values_mut() {
            *stale = true;
        }
        prepare(
            &mut manager,
            1,
            limit_config(&[(peer_v4(OBSERVER), Some(1), None)], &[]),
        )
        .unwrap();
        apply_limits(&mut manager, 1, true).unwrap();

        let (_new_tx, mut new_rx, _) = register(&mut manager, 182, grouped, false);
        assert_eq!(apply(&mut new_rx, &mut peer_rib, None), 0);
        assert!(
            manager
                .pending_group_admitted
                .get(&peer_v4(OBSERVER))
                .is_none()
        );
        let (admitted_prefix, withheld_prefix) = match (peer_rib.get(&k1), peer_rib.get(&k2)) {
            (Some(false), Some(true)) => (p1, p2),
            (Some(true), Some(false)) => (p2, p1),
            other => panic!("grouped={grouped}: expected 1 admitted + 1 withheld: {other:?}"),
        };
        assert_withheld_and_kept_withdraw_once(
            &mut manager,
            &mut new_rx,
            &mut peer_rib,
            admitted_prefix,
            withheld_prefix,
            &format!("grouped={grouped}"),
        );
    }
}

#[test]
fn grouped_helper_withdraws_deleted_rtbh_suppressed_by_per_client_rules() {
    #[derive(Clone, Copy, Debug)]
    enum Reason {
        RsControl,
        Unexportable,
    }
    let observer = peer_v4(OBSERVER);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 10), 32);
    let withheld = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 11), 32);
    let (kept_key, withheld_key) = ((Prefix::V4(kept), 0), (Prefix::V4(withheld), 0));

    for reason in [Reason::RsControl, Reason::Unexportable] {
        let mut manager = manager_with_dormant_waiter();
        let _source = connect(&mut manager, SOURCE, 64, false, false);
        let (_old_tx, mut old_rx, _) = if matches!(reason, Reason::RsControl) {
            register_rs_client(&mut manager, 82, true)
        } else {
            register(&mut manager, 82, true, false)
        };
        let mut peer_rib = PeerRib::new();
        apply(&mut old_rx, &mut peer_rib, None);
        let _waiter = connect(&mut manager, WAITER, 64, true, false);
        inject_rtbh(&mut manager, kept);
        inject_rtbh(&mut manager, withheld);
        apply(&mut old_rx, &mut peer_rib, None);
        assert_eq!(peer_rib.get(&withheld_key), Some(&false), "{reason:?}");

        clean_end(&mut manager, 82);
        drop(old_rx);
        for stale in peer_rib.values_mut() {
            *stale = true;
        }
        match reason {
            Reason::RsControl => suppress_member_rtbh(&mut manager, withheld),
            Reason::Unexportable => {
                let enc = super::exportability::MockExactExportEncoder::accepting(1);
                enc.set_profile(2, [ExactExportKey::Unicast(Prefix::V4(withheld), 0)]);
                manager.handle_update(RibUpdate::SetPeerExportEncoder {
                    peer: observer,
                    session_id: 182,
                    encoder: enc,
                });
            }
        }
        let (_new_tx, mut new_rx, _) = if matches!(reason, Reason::RsControl) {
            register_rs_client(&mut manager, 182, true)
        } else {
            register(&mut manager, 182, true, false)
        };
        assert_eq!(apply(&mut new_rx, &mut peer_rib, None), 0, "{reason:?}");
        assert!(manager.grouped_member_of(observer).is_some(), "{reason:?}");
        assert!(
            manager.pending_group_admitted.get(&observer).is_none(),
            "{reason:?}"
        );
        assert_eq!(peer_rib.get(&kept_key), Some(&false), "{reason:?}");
        assert_eq!(peer_rib.get(&withheld_key), Some(&true), "{reason:?}");

        assert_withheld_and_kept_withdraw_once(
            &mut manager,
            &mut new_rx,
            &mut peer_rib,
            kept,
            withheld,
            &format!("{reason:?}"),
        );
    }
}

#[test]
fn private_limited_helper_stale_exempt_withdrawals_before_and_after_eor() {
    use super::outbound_prefix_limits::{apply as apply_limits, limit_config, prepare};

    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut peer_rib = PeerRib::new();
    apply(&mut old_rx, &mut peer_rib, None);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));

    let prefixes = [1_u8, 2, 3].map(|h| Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, h), 32));
    for p in prefixes {
        inject_rtbh(&mut manager, p);
    }
    apply(&mut old_rx, &mut peer_rib, None);
    assert_eq!(peer_rib.len(), 3);

    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in peer_rib.values_mut() {
        *stale = true;
    }
    prepare(
        &mut manager,
        1,
        limit_config(&[(peer_v4(OBSERVER), Some(1), None)], &[]),
    )
    .unwrap();
    apply_limits(&mut manager, 1, true).unwrap();

    let (_new_tx, mut new_rx, _) = register(&mut manager, 182, false, false);
    let mut markers = apply(&mut new_rx, &mut peer_rib, None);
    assert_eq!(markers, 0);
    let admitted = *prefixes
        .iter()
        .find(|&&p| peer_rib.get(&(Prefix::V4(p), 0)) == Some(&false))
        .expect("one route admitted");
    let withheld: Vec<_> = prefixes
        .iter()
        .copied()
        .filter(|&p| p != admitted)
        .collect();
    assert_eq!(withheld.len(), 2);
    let admitted_key = (Prefix::V4(admitted), 0);

    // Before End-of-RIB: while both withheld routes stay in Loc-RIB, no withdrawal goes out.
    manager.resync_dirty_peers_bounded();
    markers += apply(&mut new_rx, &mut peer_rib, Some(admitted_key));
    assert_eq!(markers, 0);
    for &w in &withheld {
        assert_eq!(peer_rib.get(&(Prefix::V4(w), 0)), Some(&true));
    }

    // Deleting one withheld route inside the hold withdraws it before End-of-RIB.
    delete(&mut manager, withheld[0]);
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        markers += apply(&mut new_rx, &mut peer_rib, Some(admitted_key));
    }
    assert_eq!(markers, 0);
    assert!(!peer_rib.contains_key(&(Prefix::V4(withheld[0]), 0)));
    assert_eq!(peer_rib.get(&(Prefix::V4(withheld[1]), 0)), Some(&true));

    // Releasing the hold sends exactly one End-of-RIB, purging the remaining stale route.
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: u64::from(WAITER.octets()[3]),
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    markers += apply(&mut new_rx, &mut peer_rib, Some(admitted_key));
    for _ in 0..4 {
        manager.distribute_resync_request();
        manager.resync_dirty_peers_bounded();
        markers += apply(&mut new_rx, &mut peer_rib, Some(admitted_key));
    }
    let row = manager
        .outbound_prefix_limit_rows(peer_v4(OBSERVER))
        .swap_remove(0);
    assert_eq!(
        (markers, row.usage, row.limit, row.blocking),
        (1, 1, Some(1), true)
    );
    assert_eq!(
        peer_rib.into_iter().collect::<Vec<_>>(),
        [(admitted_key, false)]
    );
    assert!(manager.helper_stale_exempt.is_empty());
}

#[test]
fn grouped_helper_drops_rtbh_deleted_before_the_new_table_is_admitted() {
    assert_deleted_exempt_leaves_helper_within_hold(true, false, 182, false);
}

#[test]
fn helper_drops_rtbh_aggregate_deleted_behind_a_full_writer_before_the_flap() {
    for grouped in [false, true] {
        assert_deleted_exempt_leaves_helper_within_hold(grouped, true, 182, true);
        assert_deleted_exempt_leaves_helper_within_hold(grouped, false, 182, true);
    }
}

/// The resync tick hides the dirty peers it does not attempt in a slice.
/// A receiver withheld that way has not resent its table, so it must keep
/// its carried live RTBH until it has. Two receivers reconnect behind full
/// writers; the tick resends one per slice.
#[test]
fn withheld_receiver_keeps_its_live_rtbh_until_its_table_is_resent() {
    const SECOND: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 84);
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let mut ribs = [PeerRib::new(), PeerRib::new()];
    let mut old = [
        register_peer(&mut manager, OBSERVER, 82, false, false, false),
        register_peer(&mut manager, SECOND, 84, false, false, false),
    ];
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    let key = (Prefix::V4(kept), 0);
    inject_rtbh(&mut manager, kept);
    for ((_, rx, _), rib) in old.iter_mut().zip(&mut ribs) {
        apply(rx, rib, None);
        assert!(rib.contains_key(&key));
    }
    for ((address, session), rib) in [(OBSERVER, 82), (SECOND, 84)].into_iter().zip(&mut ribs) {
        clean_end_of(&mut manager, address, session);
        for stale in rib.values_mut() {
            *stale = true;
        }
    }
    drop(old);
    let mut new = [
        register_peer(&mut manager, OBSERVER, 182, false, true, false),
        register_peer(&mut manager, SECOND, 184, false, true, false),
    ];
    for (_, _, occupied) in &mut new {
        occupied.clear();
    }
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        for ((_, rx, _), rib) in new.iter_mut().zip(&mut ribs) {
            apply(rx, rib, Some(key));
        }
    }
    for rib in &ribs {
        assert_eq!(
            rib.get(&key),
            Some(&false),
            "each receiver re-sent the live RTBH"
        );
    }
}

/// A replacement session without Add-Path re-advertises the live host as
/// path ID 0, and a withdrawal carries no path ID there: the stale key of an
/// Add-Path session must be compared as path ID 0, or its withdrawal removes
/// the live host.
#[test]
fn add_path_change_across_the_flap_keeps_the_live_rtbh() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register_peer(&mut manager, OBSERVER, 82, false, false, true);
    let mut ended = PeerRib::new();
    apply(&mut old_rx, &mut ended, None);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    inject_rtbh(&mut manager, kept);
    apply(&mut old_rx, &mut ended, None);
    assert!(
        ended.contains_key(&(Prefix::V4(kept), 1)),
        "Add-Path rank 1"
    );
    clean_end(&mut manager, 82);
    drop(old_rx);
    let (_new_tx, mut new_rx, _) = register_peer(&mut manager, OBSERVER, 182, false, false, false);
    // The new session encodes no path IDs: every key it names is the
    // prefix's one row.
    let mut live = PeerRib::new();
    let key = (Prefix::V4(kept), 0);
    let mut announced = false;
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        while let Ok(update) = new_rx.try_recv() {
            for &(prefix, _) in update.unicast_withdrawals() {
                live.remove(&(prefix, 0));
            }
            for route in update.announce.iter() {
                live.insert((route.prefix, 0), false);
            }
            announced |= live.contains_key(&key);
            assert!(
                !announced || live.contains_key(&key),
                "the re-sent live host is never withdrawn"
            );
        }
    }
    assert!(announced);
}

/// End-of-RIB waits for a neighbor that has not returned, with no selection
/// hold and no replay grace window: an RTBH deleted while the helper is
/// away, or whose queued withdrawal is lost with its session, still leaves
/// it inside that wait, and nothing is carried once the wait is over.
#[tokio::test(start_paused = true)]
async fn deleted_rtbh_leaves_a_returning_helper_inside_the_source_wait() {
    for (grouped, unread) in [(false, false), (false, true), (true, false), (true, true)] {
        let case = format!("grouped {grouped}, unread {unread}");
        let start = tokio::time::Instant::now();
        let deadline = start + Duration::from_secs(120);
        let (_tx, rx) = mpsc::channel(16);
        let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_eor_source_wait(
                [SelectionDeferralWaiterConfig {
                    peer: peer_v4(WAITER).into(),
                    families: vec![FAMILY],
                }],
                start,
                deadline,
            );
        let (_old_tx, mut old_rx, _) = register(&mut manager, 82, grouped, false);
        let mut rib = PeerRib::new();
        let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
        let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
        inject_rtbh(&mut manager, rtbh);
        inject_rtbh(&mut manager, kept);
        assert_eq!(apply(&mut old_rx, &mut rib, None), 0, "{case}");
        assert_eq!(rib.len(), 2);
        if unread {
            delete(&mut manager, rtbh);
        }
        clean_end(&mut manager, 82);
        drop(old_rx);
        for stale in rib.values_mut() {
            *stale = true;
        }
        if !unread {
            delete(&mut manager, rtbh);
        }
        let (_new_tx, mut new_rx, _) = register(&mut manager, 182, grouped, false);
        let kept_key = (Prefix::V4(kept), 0);
        let mut markers = 0;
        for _ in 0..4 {
            manager.resync_dirty_peers_bounded();
            markers += apply(&mut new_rx, &mut rib, Some(kept_key));
        }
        assert_eq!(markers, 0, "{case}: End-of-RIB waits");
        assert_eq!(rib, PeerRib::from([(kept_key, false)]), "{case}");

        manager.expire_eor_sources(deadline);
        manager.resync_dirty_peers_bounded();
        assert_eq!(apply(&mut new_rx, &mut rib, Some(kept_key)), 1, "{case}");
        assert!(manager.helper_stale_exempt.is_empty(), "{case}");
        assert!(manager.hold_exempt_withdrawn.is_empty(), "{case}");
    }
}

/// The peer's permit-all Address Prefix ORF, which lifts the initial gate.
fn permit_all_orf(manager: &mut RibManager, session_id: u64) {
    use rustbgpd_wire::{AddressPrefixOrf, OrfAction, OrfMatch, WhenToRefresh};
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::PeerOrfUpdate {
        peer: peer_v4(OBSERVER),
        session_id,
        afi: FAMILY.0,
        safi: FAMILY.1,
        when: WhenToRefresh::Immediate,
        groups: vec![vec![AddressPrefixOrf {
            action: OrfAction::Add,
            match_: OrfMatch::Permit,
            sequence: 1,
            min_len: 0,
            max_len: 32,
            prefix: Some(Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0))),
        }]],
        reply,
    });
    response.try_recv().unwrap().unwrap();
}

/// An ORF-gated reconnect registers clean but holds its initial table until
/// the peer sends its ORF, so it keeps the carried live RTBH until then.
#[test]
fn orf_gated_reconnect_keeps_its_live_rtbh_until_the_initial_table() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) =
        register_with(&mut manager, OBSERVER, 82, false, false, false, true);
    permit_all_orf(&mut manager, 82);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    let key = (Prefix::V4(kept), 0);
    inject_rtbh(&mut manager, kept);
    apply(&mut old_rx, &mut rib, None);
    assert!(rib.contains_key(&key));
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    let (_new_tx, mut new_rx, _) =
        register_with(&mut manager, OBSERVER, 182, false, false, false, true);
    assert!(!manager.dirty_peers.contains(&peer_v4(OBSERVER)));
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        apply(&mut new_rx, &mut rib, Some(key));
    }
    assert_eq!(
        rib.get(&key),
        Some(&true),
        "still the stale row, never withdrawn"
    );
    permit_all_orf(&mut manager, 182);
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        apply(&mut new_rx, &mut rib, Some(key));
    }
    assert_eq!(
        rib.get(&key),
        Some(&false),
        "the ORF lifts the gate and re-sends it"
    );
}

/// The stale RTBH `rtbh` must leave the peer inside the hold once the new
/// session `session` (on `rx`) has been driven by the resync timer, while
/// the live `kept` RTBH never leaves.
fn assert_withdrawn_inside_hold(
    manager: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    rib: &mut PeerRib,
    rtbh: Ipv4Prefix,
    kept: Ipv4Prefix,
) {
    let kept_key = (Prefix::V4(kept), 0);
    let mut markers = 0;
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        markers += apply(rx, rib, Some(kept_key));
    }
    assert!(manager.selection_deferred(FAMILY), "still inside the hold");
    assert_eq!(markers, 0, "End-of-RIB stays deferred until release");
    assert!(
        !rib.contains_key(&(Prefix::V4(rtbh), 0)),
        "the deleted RTBH leaves the helper inside the hold; peer {rib:?}"
    );
    assert_eq!(rib.get(&kept_key), Some(&false), "the live RTBH is re-sent");
}

/// A queued withdrawal is not a delivered one: a session that ends before
/// the peer reads its queue leaves the deleted RTBH stale at the helper,
/// while the Adj-RIB-Out no longer names it. Red proof: without the hold's
/// queued-withdrawal ledger the RTBH stays until release.
#[test]
fn queued_rtbh_withdrawal_dropped_at_session_end_is_resent() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, kept);
    apply(&mut old_rx, &mut rib, None);
    // The withdrawal is queued, and the session ends before the peer reads it.
    delete(&mut manager, rtbh);
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    assert!(rib.contains_key(&(Prefix::V4(rtbh), 0)));
    let (_new_tx, mut new_rx, _) = register(&mut manager, 182, false, false);
    assert_withdrawn_inside_hold(&mut manager, &mut new_rx, &mut rib, rtbh, kept);
}

/// A private receiver holds an ordinary route; an RTBH over the same key is
/// committed to its Adj-RIB-Out but still queued when the session ends, so
/// the helper keeps the ordinary row stale while the RTBH key is carried.
/// The RTBH is then deleted and the ordinary route is desired again but
/// held: the stale row is the right one and stays. Red proof: without the
/// desired-prefix check the flush withdraws it.
#[test]
fn private_helper_keeps_its_stale_ordinary_row_under_a_dropped_rtbh() {
    assert_helper_keeps_its_stale_ordinary_row_under_a_dropped_rtbh(false);
}

/// The grouped receiver's twin: the RTBH replaces the ordinary row in the
/// group's table.
#[test]
fn grouped_helper_keeps_its_stale_ordinary_row_under_a_dropped_rtbh() {
    assert_helper_keeps_its_stale_ordinary_row_under_a_dropped_rtbh(true);
}

fn assert_helper_keeps_its_stale_ordinary_row_under_a_dropped_rtbh(grouped: bool) {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, grouped, false);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let key = (Prefix::V4(prefix), 0);
    announce(&mut manager, [prefix]);
    apply(&mut old_rx, &mut rib, None);
    assert!(rib.contains_key(&key), "the ordinary row reaches the peer");
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    // Queued over the ordinary row, never read: the session ends first.
    inject_rtbh(&mut manager, prefix);
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    assert!(
        manager
            .helper_stale_exempt
            .get(&peer_v4(OBSERVER))
            .is_some_and(|carried| carried.keys.contains(&key.into())),
        "the queued RTBH's key is carried"
    );
    delete(&mut manager, prefix);
    let (_new_tx, mut new_rx, _) = register(&mut manager, 182, grouped, false);
    assert_stale_ordinary_row_kept_then_replaced(&mut manager, &mut new_rx, &mut rib, key);
}

/// The transport closes the channel before the RIB learns the session
/// ended. A grouped receiver's withdrawal then fails on the closed writer,
/// and the group table no longer names the RTBH. The receiver's own record
/// does, since a refused send does not change it.
#[test]
fn grouped_rtbh_withdrawn_in_the_closed_channel_window_is_resent() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, true, false);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, kept);
    apply(&mut old_rx, &mut rib, None);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut manager, rtbh);
    clean_end(&mut manager, 82);
    let (_new_tx, mut new_rx, _) = register(&mut manager, 182, true, false);
    assert_withdrawn_inside_hold(&mut manager, &mut new_rx, &mut rib, rtbh, kept);
}

/// A replacement session can register before the RIB learns that the
/// previous one ended; that ending is then discarded as superseded. Red
/// proof: without the carry on the replacement path the RTBH stays.
#[test]
fn replacement_session_carries_the_superseded_sessions_stale_rtbh() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, kept);
    apply(&mut old_rx, &mut rib, None);
    let occupied: Vec<_> = std::iter::from_fn(|| old_tx.clone().try_reserve_owned().ok()).collect();
    delete(&mut manager, rtbh);
    drop(occupied);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    let (_new_tx, mut new_rx, _) = register(&mut manager, 182, false, false);
    // The ended session's own teardown arrives late and is discarded.
    clean_end(&mut manager, 82);
    assert_withdrawn_inside_hold(&mut manager, &mut new_rx, &mut rib, rtbh, kept);
}

type TwoFamilyFlap = (
    RibManager,
    PeerRib,
    mpsc::Sender<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
    Ipv4Prefix,
    (Prefix, u32),
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
);

/// A private receiver with IPv4 and IPv6 whose IPv4 initial table an ORF
/// gate holds: a host RTBH in each family, a clean flap toward a GR helper,
/// the IPv6 RTBH deleted (and the IPv4 one when `delete_v4`), then the new
/// session session 182 driven by the resync timer.
#[expect(
    clippy::too_many_lines,
    reason = "one two-family transcript arms the hold and flaps the session"
)]
fn two_family_orf_flap(delete_v4: bool) -> TwoFamilyFlap {
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![FAMILY, V6],
            }],
        });
    let source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let register_both = |manager: &mut RibManager, session_id: u64| {
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer: observer,
            session_id,
            peer_restart_state: false,
            peer_gr_helper: true,
            peer_restart_time: 120,
            peer_gr_families: preserved([FAMILY, V6]),
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        let (tx, rx) = mpsc::channel(64);
        let mut up = super::lifecycle::test_peer_up(observer, session_id, tx.clone());
        if let RibUpdate::PeerUp {
            sendable_families,
            export_policy,
            negotiated_orf_recv,
            ..
        } = &mut up
        {
            *sendable_families = vec![FAMILY, V6];
            *export_policy = Some(private_policy(None));
            *negotiated_orf_recv = vec![FAMILY];
        }
        manager.handle_update(up);
        (tx, rx)
    };
    let (_old_tx, mut old_rx) = register_both(&mut manager, 82);
    permit_all_orf(&mut manager, 82);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    // The waiter establishes for both families, which arms the hold.
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: peer_v4(WAITER),
        session_id: 83,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY, V6]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (waiter_tx, waiter_rx) = mpsc::channel(64);
    let mut waiter_up = super::lifecycle::test_peer_up(peer_v4(WAITER), 83, waiter_tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut waiter_up
    {
        *sendable_families = vec![FAMILY, V6];
    }
    manager.handle_update(waiter_up);
    assert!(manager.selection_deferred(FAMILY) && manager.selection_deferred(V6));
    let v4 = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let mut v6 = make_route(v4, SOURCE);
    set_peer(&mut v6, crate::PeerId::LOCAL);
    v6.origin_type = crate::route::RouteOrigin::Local;
    v6.prefix = Prefix::V6(Ipv6Prefix::new("2001:db8:1::2".parse().unwrap(), 128));
    v6.next_hop = "2001:db8::81".parse().unwrap();
    let v6_key = (v6.prefix, 0);
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route: v6, reply });
    result.try_recv().unwrap().unwrap();
    inject_rtbh(&mut manager, v4);
    apply(&mut old_rx, &mut rib, None);
    assert!(rib.contains_key(&v6_key) && rib.contains_key(&(Prefix::V4(v4), 0)));
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix: v6_key.0,
        path_id: 0,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    assert!(result.try_recv().unwrap().unwrap().removed);
    if delete_v4 {
        delete(&mut manager, v4);
    }
    let keep = (!delete_v4).then_some((Prefix::V4(v4), 0));
    let (new_tx, mut new_rx) = register_both(&mut manager, 182);
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        apply(&mut new_rx, &mut rib, keep);
    }
    (
        manager,
        rib,
        new_tx,
        new_rx,
        v4,
        v6_key,
        vec![source, waiter_rx],
    )
}

/// An ORF gate holds only its own family's initial table: the other
/// family's carried keys are withdrawn, and the gated family's wait in the
/// carried set until the peer's ORF lifts the gate.
#[test]
fn orf_gate_holds_back_only_its_own_family() {
    let (manager, rib, _new_tx, _new_rx, v4, v6_key, _peers) = two_family_orf_flap(false);
    let observer = peer_v4(OBSERVER);
    assert!(
        !rib.contains_key(&v6_key),
        "the ungated family's deleted RTBH leaves inside the hold; peer {rib:?}"
    );
    assert_eq!(
        rib.get(&(Prefix::V4(v4), 0)),
        Some(&true),
        "the gated family's live RTBH stays stale until its table"
    );
    assert!(
        manager
            .helper_stale_exempt
            .get(&observer)
            .is_some_and(|carried| carried.keys.contains(&(Prefix::V4(v4), 0).into())),
        "the gated family's key waits in the carried set"
    );
}

fn announce(manager: &mut RibManager, prefixes: impl IntoIterator<Item = Ipv4Prefix>) {
    announce_from(manager, SOURCE, 100, prefixes);
}

fn announce_from(
    manager: &mut RibManager,
    source: Ipv4Addr,
    local_pref: u32,
    prefixes: impl IntoIterator<Item = Ipv4Prefix>,
) {
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(source),
        session_id: u64::from(source.octets()[3]),
        announced: prefixes
            .into_iter()
            .map(|prefix| make_route_with_lp(prefix, source, local_pref))
            .collect(),
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

fn host(block: u8, index: usize) -> Ipv4Prefix {
    let [high, low] = u16::try_from(index).unwrap().to_be_bytes();
    Ipv4Prefix::new(Ipv4Addr::new(10, block, high, low), 32)
}

/// `8 * size` deleted RTBH keys wait at a helper because each prefix still
/// has an ordinary route the hold defers; then `size` updates change other
/// prefixes. A settled set is re-checked only for the prefixes a pass
/// changed, so the flush work grows with keys plus passes, not their
/// product.
fn settled_helper_flush(size: usize) -> super::work_scaling::Work {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 4096, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let keys = 8 * size;
    announce(&mut manager, (0..keys).map(|index| host(1, index)));
    let mut peer_rib = PeerRib::new();
    for index in 0..keys {
        inject_rtbh(&mut manager, host(1, index));
        apply(&mut old_rx, &mut peer_rib, None);
    }
    assert_eq!(peer_rib.len(), keys, "setup, size {size}");
    clean_end(&mut manager, 82);
    drop(old_rx);
    for index in 0..keys {
        delete(&mut manager, host(1, index));
    }
    let work = super::work_scaling::checkpoints_in(|| {
        let (_new_tx, mut new_rx, _) = register(&mut manager, 182, false, false);
        for index in 0..size {
            announce(&mut manager, [host(2, index)]);
            manager.resync_dirty_peers_bounded();
        }
        apply(&mut new_rx, &mut peer_rib, None);
    });
    assert!(manager.selection_deferred(FAMILY));
    assert_eq!(
        manager.helper_stale_exempt[&peer_v4(OBSERVER)].keys.len(),
        keys,
        "every key still waits for its prefix's ordinary route, size {size}"
    );
    work
}

#[test]
fn settled_helper_flush_work_is_linear() {
    super::work_scaling::assert_linear(
        "settled helper stale flush",
        &["helper_stale_exempt"],
        settled_helper_flush,
    );
}

/// Fill a session's writer; dropping the permits frees it.
fn occupy(tx: &mpsc::Sender<OutboundRouteUpdate>) -> Vec<mpsc::OwnedPermit<OutboundRouteUpdate>> {
    std::iter::from_fn(|| tx.clone().try_reserve_owned().ok()).collect()
}

fn withdraw_received(manager: &mut RibManager, prefix: Ipv4Prefix) {
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: u64::from(SOURCE.octets()[3]),
        announced: vec![],
        withdrawn: vec![(Prefix::V4(prefix), 0)],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

/// The resync timer as the actor runs it: one tick per arm, re-armed only
/// while it reports pending work. The stale RTBH `rtbh` must then be gone
/// inside the hold, with `kept` never absent.
fn assert_timer_withdraws(
    manager: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    rib: &mut PeerRib,
    rtbh: Ipv4Prefix,
    kept: Option<Ipv4Prefix>,
) {
    let keep = kept.map(|kept| (Prefix::V4(kept), 0));
    apply(rx, rib, keep);
    for _ in 0..8 {
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
        apply(rx, rib, keep);
    }
    assert!(
        manager.selection_convergence_held(FAMILY),
        "our End-of-RIB is still held"
    );
    assert!(
        !rib.contains_key(&(Prefix::V4(rtbh), 0)),
        "the deleted RTBH leaves the helper inside the hold; peer {rib:?}"
    );
    if let Some(keep) = keep {
        assert_eq!(rib.get(&keep), Some(&false), "the live RTBH is re-sent");
    }
}

/// A private receiver whose carried RTBH key waits because a received
/// ordinary route the hold defers still covers its prefix; the set is
/// settled. Returns the live RTBH kept on the wire.
fn settled_waiting_key() -> (
    RibManager,
    PeerRib,
    Session,
    Ipv4Prefix,
    Ipv4Prefix,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let mut manager = manager_with_dormant_waiter();
    let source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    let waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    announce(&mut manager, [rtbh]);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, kept);
    apply(&mut old_rx, &mut rib, None);
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut manager, rtbh);
    let mut session = register(&mut manager, 182, false, false);
    assert_timer_withdraws_nothing(&mut manager, &mut session.1, &mut rib, kept);
    let key = (Prefix::V4(rtbh), 0);
    assert!(
        manager
            .helper_stale_exempt
            .get(&peer_v4(OBSERVER))
            .is_some_and(|carried| carried.settled && carried.keys.contains(&key.into())),
        "the key waits in a settled set"
    );
    assert_eq!(
        rib.get(&key),
        Some(&true),
        "the helper still holds it stale"
    );
    (manager, rib, session, rtbh, kept, vec![source, waiter])
}

#[test]
fn a_release_rechecks_touched_helper_carries_after_its_own_family_seals() {
    let (mut manager, mut rib, mut session, rtbh, kept, _registrations) = settled_waiting_key();
    let peer = peer_v4(OBSERVER);
    let prefix = Prefix::V4(rtbh);
    let needs_retry = |manager: &RibManager| {
        manager.helper_stale_needs_rescan(peer, &manager.helper_stale_exempt[&peer])
    };
    let sibling = (Afi::Ipv6, Safi::Unicast);
    manager.set_owed_release_open(sibling, true);
    manager.set_owed_release_open(FAMILY, true);
    manager.note_release_helper_stale_change(peer, &HashSet::from([Prefix::V4(host(2, 4))]));
    manager.set_owed_release_open(FAMILY, false);
    assert!(
        !needs_retry(&manager),
        "an unrelated batch walked the carry"
    );

    manager.set_owed_release_open(FAMILY, true);
    assert!(
        manager
            .ribs
            .get_mut(&peer_v4(SOURCE))
            .unwrap()
            .withdraw(&prefix, 0)
    );
    manager.note_release_helper_stale_change(peer, &HashSet::from([prefix]));
    assert!(
        !needs_retry(&manager),
        "the incomplete family woke the full helper scan"
    );
    manager.set_owed_release_open(FAMILY, false);
    assert!(
        needs_retry(&manager),
        "IPv6 must not delay the IPv4 helper retry"
    );
    assert_timer_withdraws(&mut manager, &mut session.1, &mut rib, rtbh, Some(kept));
}

#[test]
fn departure_leaves_unsettled_helper_rows_for_the_retry() {
    let (mut manager, mut rib, mut session, rtbh, kept, _registrations) = settled_waiting_key();
    let peer = peer_v4(OBSERVER);
    let changed = HashSet::from([Prefix::V4(rtbh)]);
    assert!(
        manager
            .ribs
            .get_mut(&peer_v4(SOURCE))
            .unwrap()
            .withdraw(&Prefix::V4(rtbh), 0)
    );
    // A stale wire row and its carried proof agree for every seeded key.
    let carried = manager.helper_stale_exempt.get_mut(&peer).unwrap();
    for n in 0..257 {
        let key = (Prefix::V4(host(7, n)), 0);
        assert!(carried.keys.insert(key.into()));
        assert!(rib.insert(key, true).is_none());
    }
    manager.start_source_departure(
        peer_v4(SOURCE),
        changed.clone(),
        changed.clone(),
        &HashSet::new(),
    );
    assert!(manager.source_departure.is_some());
    manager.flush_departure_helper_stale(peer, &HashSet::from([Prefix::V4(host(8, 0))]));
    assert!(manager.helper_stale_exempt[&peer].settled);

    manager.helper_stale_exempt.get_mut(&peer).unwrap().settled = false;
    let work = super::work_scaling::checkpoints_in(|| {
        manager.flush_departure_helper_stale(peer, &changed);
        // The ordinary flush used by an interleaved UPDATE must also defer.
        manager.flush_helper_stale_exempt(&HashSet::from([Prefix::V4(host(8, 1))]));
    });
    assert_eq!(work.get("helper_stale_exempt").copied().unwrap_or(0), 0);
    manager.helper_stale_exempt.get_mut(&peer).unwrap().settled = true;
    manager.flush_departure_helper_stale(peer, &changed);
    assert!(!manager.helper_stale_exempt[&peer].settled);
    assert!(
        session.1.try_recv().is_err(),
        "a departure page flushed the carry"
    );
    while manager.source_departure.is_some() {
        manager.advance_source_departure();
    }
    assert!(
        manager.resync_tick_pending(),
        "the helper retry must be armed"
    );
    assert_timer_withdraws(&mut manager, &mut session.1, &mut rib, rtbh, Some(kept));
    assert_eq!(rib, PeerRib::from([((Prefix::V4(kept), 0), false)]));
    assert!(!manager.helper_stale_exempt.contains_key(&peer));
}

fn assert_timer_withdraws_nothing(
    manager: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    rib: &mut PeerRib,
    kept: Ipv4Prefix,
) {
    let keep = Some((Prefix::V4(kept), 0));
    apply(rx, rib, keep);
    for _ in 0..8 {
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
        apply(rx, rib, keep);
    }
}

/// A settled key becomes withdrawable while the writer is full. Red proof:
/// leaving the set settled on a full send strands the key until release.
#[test]
fn full_writer_unsettles_a_withdrawable_carried_key() {
    let (mut manager, mut rib, (tx, mut rx, _), rtbh, kept, _peers) = settled_waiting_key();
    let occupied = occupy(&tx);
    withdraw_received(&mut manager, rtbh);
    drop(occupied);
    assert_timer_withdraws(&mut manager, &mut rx, &mut rib, rtbh, Some(kept));
}

/// The GR-helper producer's credit preflight (T5's eighth arm): with the
/// receiver's ordinary credit spent, a withdrawable carried key is walked
/// by no flush and the whole set is kept, the receiver not marked dirty;
/// once the credit drains the timer withdraws it. The refusal is counted as
/// an `outbound_credit` commit refusal. Red without the preflight: each
/// flush builds the candidates before the send is refused; red without the
/// count: the refusal is invisible.
#[test]
fn spent_credit_keeps_the_carried_set_unwalked() {
    let (mut manager, mut rib, (_tx, mut rx, _), rtbh, kept, _peers) = settled_waiting_key();
    let observer = peer_v4(OBSERVER);
    let charge = crate::OutboundCharge::new(
        &manager.outbound_credit_handle(observer),
        manager.outbound_row_credit(),
    );
    let stagings = manager.outbound_stagings(observer);
    let refusals = |manager: &RibManager| -> f64 {
        manager
            .metrics
            .registry()
            .gather()
            .into_iter()
            .filter(|family| family.name() == "bgp_outbound_commit_refusals_total")
            .flat_map(|family| family.get_metric().to_vec())
            .filter(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|label| label.name() == "reason" && label.value() == "outbound_credit")
            })
            .map(|metric| metric.get_counter().get_value())
            .sum()
    };
    let refused = refusals(&manager);
    withdraw_received(&mut manager, rtbh);
    for _ in 0..3 {
        manager.resync_dirty_peers_bounded();
    }
    assert_eq!(
        manager.outbound_stagings(observer),
        stagings,
        "nothing walked"
    );
    assert!(refusals(&manager) > refused, "the refused flush is counted");
    assert!(!manager.dirty_peers.contains(&observer));
    assert!(
        manager.helper_stale_exempt[&observer]
            .keys
            .contains(&(Prefix::V4(rtbh), 0).into()),
        "the whole set is kept"
    );
    drop(charge);
    assert_timer_withdraws(&mut manager, &mut rx, &mut rib, rtbh, Some(kept));
}

/// A helper flush refused by a full writer keeps its set for the next
/// tick: it is not a route drop. Red with the drop counted for anything but
/// a credit refusal.
#[test]
fn a_full_writer_helper_flush_is_not_a_route_drop() {
    let (mut manager, mut rib, (tx, mut rx, _), rtbh, kept, _peers) = settled_waiting_key();
    let drops = |manager: &RibManager| -> f64 {
        manager
            .metrics
            .registry()
            .gather()
            .into_iter()
            .filter(|family| family.name() == "bgp_outbound_route_drops_total")
            .flat_map(|family| family.get_metric().to_vec())
            .map(|metric| metric.get_counter().get_value())
            .sum()
    };
    let before = drops(&manager);
    let occupied = occupy(&tx);
    withdraw_received(&mut manager, rtbh);
    assert_eq!(drops(&manager), before, "a retried flush drops nothing");
    drop(occupied);
    assert_timer_withdraws(&mut manager, &mut rx, &mut rib, rtbh, Some(kept));
}

/// A settled key's last covering route goes while its receiver is dirty
/// and not caught up, so the flush skips it. Red proof: without unsettling
/// the skipped set, the recovered session never re-checks the key.
#[test]
fn skipped_dirty_receiver_rechecks_its_settled_key() {
    let (mut manager, mut rib, (tx, mut rx, _), rtbh, kept, _peers) = settled_waiting_key();
    let occupied = occupy(&tx);
    // A new live RTBH waits behind the full writer. Explicitly require
    // dirty recovery so this fixture exercises the skipped helper flush.
    let fresh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 4), 32);
    inject_rtbh(&mut manager, fresh);
    manager.mark_outbound_dirty(peer_v4(OBSERVER));
    assert!(manager.dirty_peers.contains(&peer_v4(OBSERVER)));
    withdraw_received(&mut manager, rtbh);
    drop(occupied);
    assert_timer_withdraws(&mut manager, &mut rx, &mut rib, rtbh, Some(kept));
    assert_eq!(rib.get(&(Prefix::V4(fresh), 0)), Some(&false));
}

/// A reconnected session queues the helper withdrawal and ends again before
/// the peer reads it; its Adj-RIB-Out never held the row. Red proof:
/// without recording the flush's withdrawal in the hold ledger the third
/// session never withdraws it.
#[test]
fn helper_withdrawal_dropped_by_a_second_flap_is_resent() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, kept);
    apply(&mut old_rx, &mut rib, None);
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut manager, rtbh);
    let (_second_tx, second_rx, _) = register(&mut manager, 182, false, false);
    manager.resync_dirty_peers_bounded();
    assert!(
        !manager.helper_stale_exempt.contains_key(&peer_v4(OBSERVER)),
        "the second session queued the withdrawal"
    );
    // The peer never reads the second session's queue.
    clean_end(&mut manager, 182);
    drop(second_rx);
    assert!(rib.contains_key(&(Prefix::V4(rtbh), 0)));
    let (_third_tx, mut third_rx, _) = register(&mut manager, 283, false, false);
    assert_timer_withdraws(&mut manager, &mut third_rx, &mut rib, rtbh, Some(kept));
}

/// The ORF gate the last waiting key held on opens while the writer is
/// full; the resync timer catches the receiver up and must still flush.
/// Red proof: without the released ORF wait in the timer's pending check
/// the timer stops and the deleted RTBH stays until release.
#[test]
fn orf_opened_behind_a_full_writer_keeps_the_timer_armed() {
    let (mut manager, mut rib, new_tx, mut new_rx, v4, v6_key, _peers) = two_family_orf_flap(true);
    assert!(!rib.contains_key(&v6_key));
    assert!(
        manager
            .helper_stale_exempt
            .get(&peer_v4(OBSERVER))
            .is_some_and(|carried| carried.settled && !carried.orf_blocked.is_empty()),
        "the gated key waits in a settled set"
    );
    let occupied = occupy(&new_tx);
    permit_all_orf(&mut manager, 182);
    drop(occupied);
    assert_timer_withdraws(&mut manager, &mut new_rx, &mut rib, v4, None);
}

/// The transport closes a grouped receiver's channel before the RIB learns
/// its session ended, so the group's RTBH withdrawal fails on the closed
/// writer and only the receiver's own record still names the RTBH. A new
/// export policy then moves the receiver to another group before the session
/// end arrives, and the new group's table never held the row. The record
/// goes with the receiver, and the RTBH leaves inside the hold.
#[test]
fn a_refused_withdrawal_follows_a_receiver_into_another_group() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, true, false);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    let first = manager.grouped_member_of(observer);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, kept);
    apply(&mut old_rx, &mut rib, None);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut manager, rtbh);
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
        expected_registration: None,
        peer: observer,
        export_policy: Some(super::update_groups::community_chain(0xFC00_0001)),
        reply,
    });
    response.try_recv().unwrap().unwrap();
    let second = manager.grouped_member_of(observer);
    assert!(
        second.is_some() && second != first,
        "moved to another group"
    );
    clean_end(&mut manager, 82);
    assert!(rib.contains_key(&(Prefix::V4(rtbh), 0)));
    let (_new_tx, mut new_rx, _) = register_peer(&mut manager, OBSERVER, 182, true, false, false);
    assert_timer_withdraws(&mut manager, &mut new_rx, &mut rib, rtbh, Some(kept));
}

/// Collecting the carry visits every local provenance entry of the ended
/// session's table, ordinary ones included, under a readiness checkpoint.
/// Red proof: checkpointing only the exempt entries counts none here.
#[test]
fn carry_collection_checkpoints_every_provenance_entry() {
    const AGGREGATES: usize = 48;
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    // Ordinary aggregates admitted before the hold sit in the Adj-RIB-Out
    // with local provenance; none is exempt.
    for index in 0..AGGREGATES {
        let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 9, u8::try_from(index).unwrap(), 0), 24);
        let mut route = make_route(prefix, SOURCE);
        set_peer(&mut route, crate::PeerId::LOCAL);
        route.origin_type = crate::route::RouteOrigin::Local;
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectRoute { route, reply });
        result.try_recv().unwrap().unwrap();
        apply(&mut old_rx, &mut rib, None);
    }
    assert_eq!(rib.len(), AGGREGATES);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let work = super::work_scaling::checkpoints_in(|| clean_end(&mut manager, 82));
    assert!(
        work.get("helper_stale_carry").copied().unwrap_or(0) >= AGGREGATES,
        "every provenance entry is checkpointed: {work:?}"
    );
}

/// A full set takes no more keys, but a key it already holds never costs a
/// new one its place. Red proof: counting incoming keys against the room
/// left drops the new key behind a duplicate.
#[test]
fn bounded_insert_skips_duplicates_before_the_limit() {
    let key = |index: usize| {
        let [a, b, c, d] = u32::try_from(index).unwrap().to_be_bytes();
        super::ExemptKey::Unicast(
            Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(a, b, c, d), 32)),
            0,
        )
    };
    let limit = super::HELPER_STALE_EXEMPT_LIMIT;
    let mut set: std::collections::BTreeSet<_> = (0..limit - 1).map(key).collect();
    super::peer_lifecycle::insert_bounded(&mut set, [key(0), key(limit)], &mut || {});
    assert!(set.contains(&key(limit)), "the new key is kept");
    assert_eq!(set.len(), limit);
    super::peer_lifecycle::insert_bounded(&mut set, [key(limit + 1)], &mut || {});
    assert_eq!(set.len(), limit, "a full set takes no more");
}

/// Collision failback stages selection while the gate deferring our
/// End-of-RIB still waits for the surviving session's route refresh. A
/// reconnected helper whose writer frees then must still withdraw the
/// carried deleted RTBH. Red proof: retiring keys once selection stops
/// being deferred drops it.
#[test]
fn staged_selection_still_withdraws_a_carried_rtbh() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, kept);
    apply(&mut old_rx, &mut rib, None);
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut manager, rtbh);
    let (_new_tx, mut new_rx, occupied) = register(&mut manager, 182, false, true);
    let metrics = BgpMetrics::new();
    let waiter = peer_v4(WAITER);
    let session = u64::from(WAITER.octets()[3]);
    let transitions = {
        let selection = manager.selection_deferral.as_mut().unwrap();
        selection.session_down(waiter, session, &metrics);
        selection
            .await_collision_failback_refresh(
                waiter,
                session,
                false,
                &std::collections::HashSet::from([FAMILY]),
                true,
                &metrics,
            )
            .unwrap()
    };
    manager.apply_selection_deferral_transitions(transitions, "test collision failback stage");
    assert!(
        !manager.selection_deferred(FAMILY) && manager.selection_convergence_held(FAMILY),
        "selection staged, End-of-RIB still held"
    );
    drop(occupied);
    assert_timer_withdraws(&mut manager, &mut new_rx, &mut rib, rtbh, Some(kept));
}

/// Before any hold arms, a helper teardown carries its exempt keys, and the
/// carry retires once the next session has sent its table, End-of-RIB
/// included, still outside a hold. Red proof: without retiring a synced
/// session's carry outside the hold it outlives the session's End-of-RIB.
#[test]
fn pre_hold_carry_retires_once_the_next_session_is_synced() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    inject_rtbh(&mut manager, rtbh);
    apply(&mut old_rx, &mut rib, None);
    assert!(!manager.selection_deferred(FAMILY), "no hold has armed");
    clean_end(&mut manager, 82);
    drop(old_rx);
    assert!(
        manager.helper_stale_exempt.contains_key(&observer),
        "a helper teardown before the hold carries its exempt keys"
    );
    let (_new_tx, mut new_rx, _) = register(&mut manager, 182, false, false);
    let markers = apply(&mut new_rx, &mut rib, Some((Prefix::V4(rtbh), 0)));
    assert_eq!(markers, 1, "the new session's End-of-RIB is sent");
    // The resync timer, armed while it reports work.
    for _ in 0..4 {
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
    }
    assert!(!manager.resync_tick_pending(), "no work is left to spin on");
    assert!(
        !manager.helper_stale_exempt.contains_key(&observer),
        "the carry retires once the new session is synced"
    );
}

/// Without selection deferral no hold can defer our End-of-RIB, so a
/// helper teardown builds no carry.
#[test]
fn helper_teardown_without_selection_deferral_carries_nothing() {
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut rib = PeerRib::new();
    inject_rtbh(
        &mut manager,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32),
    );
    apply(&mut old_rx, &mut rib, None);
    clean_end(&mut manager, 82);
    assert!(manager.helper_stale_exempt.is_empty());
}

/// When a GR helper flaps relative to a selection hold while replay grace
/// holds our End-of-RIB toward it.
#[derive(Clone, Copy, PartialEq, Eq)]
enum GraceFlap {
    /// Before the hold arms; the RTBH is deleted while the session is down.
    BeforeHold,
    /// Inside the hold, its new table behind a full writer until after the
    /// hold releases; the RTBH is deleted in the hold.
    InHoldReleasedEarly,
    /// After the hold released, still inside grace; the RTBH is deleted
    /// while the session is down.
    AfterRelease,
    /// [`Self::AfterRelease`], but the RTBH's withdrawal is queued before
    /// the flap and the RTBH injected again: the P1 pin for a ledger key in
    /// grace.
    AfterReleaseReinjected,
}

/// A selection hold and a replay grace window on the helper receiver,
/// whose deadline outlasts the hold. Returns the manager, the peer view,
/// the new session's receiver, the RTBH and live RTBH, the grace deadline
/// and the receivers that must stay open.
fn grace_flap(
    shape: GraceFlap,
) -> (
    RibManager,
    PeerRib,
    mpsc::Receiver<OutboundRouteUpdate>,
    Ipv4Prefix,
    Ipv4Prefix,
    tokio::time::Instant,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (_tx, rx) = mpsc::channel(16);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(600),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![FAMILY],
            }],
        })
        .with_eor_grace(crate::EorGraceConfig {
            peers: vec![crate::EorGracePeerConfig {
                peer: peer_v4(OBSERVER).into(),
                deadline,
                families: vec![FAMILY],
            }],
            replay_owners: vec![],
        });
    let source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut rib = PeerRib::new();
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, kept);
    apply(&mut old_rx, &mut rib, None);
    let mut peers = vec![source];
    let release = |manager: &mut RibManager| {
        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER),
            session_id: u64::from(WAITER.octets()[3]),
            afi: FAMILY.0,
            safi: FAMILY.1,
        });
        assert!(
            !manager.selection_convergence_held(FAMILY),
            "the hold released"
        );
    };
    if shape != GraceFlap::BeforeHold {
        peers.push(connect(&mut manager, WAITER, 64, true, false));
    }
    if matches!(
        shape,
        GraceFlap::AfterRelease | GraceFlap::AfterReleaseReinjected
    ) {
        release(&mut manager);
    }
    if shape == GraceFlap::AfterReleaseReinjected {
        // Queued to the ending session, never read, then injected again.
        delete(&mut manager, rtbh);
        inject_rtbh(&mut manager, rtbh);
    }
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    if matches!(shape, GraceFlap::BeforeHold | GraceFlap::AfterRelease) {
        delete(&mut manager, rtbh);
    }
    let full = shape == GraceFlap::InHoldReleasedEarly;
    let (_new_tx, new_rx, occupied) = register(&mut manager, 182, false, full);
    if full {
        delete(&mut manager, rtbh);
        release(&mut manager);
        drop(occupied);
    }
    (manager, rib, new_rx, rtbh, kept, deadline, peers)
}

/// Drive the resync timer as the actor does, applying every update with
/// `keep` on the wire throughout; returns the End-of-RIB markers seen.
fn run_timer(
    manager: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    rib: &mut PeerRib,
    keep: Option<(Prefix, u32)>,
) -> usize {
    let mut markers = apply(rx, rib, keep);
    for _ in 0..8 {
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
        markers += apply(rx, rib, keep);
    }
    assert!(!manager.resync_tick_pending(), "the timer goes idle");
    markers
}

/// The deleted RTBH leaves the helper while replay grace still holds our
/// End-of-RIB, and the carry retires at grace end.
fn assert_withdrawn_under_grace(shape: GraceFlap) {
    let (mut manager, mut rib, mut rx, rtbh, kept, deadline, _peers) = grace_flap(shape);
    let keep = Some((Prefix::V4(kept), 0));
    let markers = run_timer(&mut manager, &mut rx, &mut rib, keep);
    assert_eq!(markers, 0, "replay grace still holds the End-of-RIB");
    assert!(
        !rib.contains_key(&(Prefix::V4(rtbh), 0)),
        "the deleted RTBH leaves while grace holds our End-of-RIB; peer {rib:?}"
    );
    assert_eq!(rib.get(&(Prefix::V4(kept), 0)), Some(&false));
    manager.expire_eor_grace(deadline);
    assert_eq!(apply(&mut rx, &mut rib, keep), 1, "grace end sends it");
    assert!(
        manager.helper_stale_exempt.is_empty(),
        "the carry is retired"
    );
    // Ledgers outlive grace only while a selection gate can still arm.
    let selection_may_hold = manager
        .selection_deferral
        .as_ref()
        .is_some_and(super::super::selection_deferral::SelectionDeferral::may_hold);
    assert_eq!(shape == GraceFlap::BeforeHold, selection_may_hold);
    assert!(selection_may_hold || manager.hold_exempt_withdrawn.is_empty());
}

/// Before any hold arms. Red proof: withdrawing only while a selection
/// gate holds leaves the RTBH until grace ends.
#[test]
fn grace_held_end_of_rib_withdraws_a_stale_rtbh_before_any_hold() {
    assert_withdrawn_under_grace(GraceFlap::BeforeHold);
}

/// The hold releases before the new session catches up. Red proof: retiring
/// carries at selection release leaves the RTBH until grace ends.
#[test]
fn grace_outlasting_the_hold_keeps_the_carry() {
    assert_withdrawn_under_grace(GraceFlap::InHoldReleasedEarly);
}

/// A flap after the hold released, inside grace. Red proof: carrying only
/// while selection may hold builds nothing, and the RTBH stays.
#[test]
fn flap_after_release_within_grace_withdraws_a_stale_rtbh() {
    assert_withdrawn_under_grace(GraceFlap::AfterRelease);
}

/// A ledger key from before a flap in grace whose RTBH is live again stays
/// on the wire.
#[test]
fn grace_ledger_key_of_a_reinjected_rtbh_keeps_it_live() {
    let (mut manager, mut rib, mut rx, rtbh, _kept, deadline, _peers) =
        grace_flap(GraceFlap::AfterReleaseReinjected);
    let key = (Prefix::V4(rtbh), 0);
    run_timer(&mut manager, &mut rx, &mut rib, Some(key));
    assert_eq!(rib.get(&key), Some(&false), "the live RTBH is re-sent");
    manager.expire_eor_grace(deadline);
    apply(&mut rx, &mut rib, Some(key));
    assert_eq!(rib.get(&key), Some(&false));
}

/// A peer that never returns leaves its carry and ledger behind; grace end,
/// with the hold already released, retires them. Red proof: without
/// retiring at the grace release they stay.
#[test]
fn grace_expiry_retires_a_carry_whose_peer_never_returns() {
    let (_tx, rx) = mpsc::channel(16);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_eor_grace(crate::EorGraceConfig {
            peers: vec![crate::EorGracePeerConfig {
                peer: peer_v4(OBSERVER).into(),
                deadline,
                families: vec![FAMILY],
            }],
            replay_owners: vec![],
        });
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut rib = PeerRib::new();
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(
        &mut manager,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32),
    );
    apply(&mut old_rx, &mut rib, None);
    // A withdrawal queued in grace is in the receiver's ledger.
    delete(&mut manager, rtbh);
    assert!(
        !manager.hold_exempt_withdrawn.is_empty(),
        "a ledger is recorded"
    );
    clean_end(&mut manager, 82);
    assert!(manager.helper_stale_exempt.contains_key(&observer));
    manager.expire_eor_grace(deadline);
    assert!(manager.helper_stale_exempt.is_empty(), "the carry retires");
    assert!(manager.hold_exempt_withdrawn.is_empty(), "and every ledger");
}

/// With selection released and grace ended, nothing can hold our
/// End-of-RIB: a helper teardown carries nothing and never enters the
/// carry collection. Red proof: carrying while any grace was configured
/// walks the table and keeps a carry.
#[test]
fn helper_teardown_after_release_and_grace_carries_nothing() {
    let (mut manager, mut rib, mut rx, _rtbh, kept, deadline, _peers) =
        grace_flap(GraceFlap::AfterRelease);
    run_timer(&mut manager, &mut rx, &mut rib, Some((Prefix::V4(kept), 0)));
    manager.expire_eor_grace(deadline);
    apply(&mut rx, &mut rib, None);
    assert!(manager.helper_stale_exempt.is_empty());
    let work = super::work_scaling::checkpoints_in(|| clean_end(&mut manager, 182));
    assert_eq!(
        work.get("helper_stale_carry"),
        None,
        "no carry collection: {work:?}"
    );
    assert!(manager.helper_stale_exempt.is_empty());
    assert!(manager.hold_exempt_withdrawn.is_empty());
}

/// When the RTBH is deleted around a flap before the hold arms.
#[derive(Clone, Copy, PartialEq, Eq)]
enum PreHoldDelete {
    /// Inside the hold, after the flap.
    InHold,
    /// Before the flap: the withdrawal is queued and the session end drops
    /// it.
    Queued,
    /// Before the flap, after the transport closed the channel: the send
    /// fails and only the hold ledger names the row.
    ClosedChannel,
    /// Queued before the flap and then injected again, so the ledger names
    /// a key whose RTBH is live: the P1 pin for ledger keys from before the
    /// hold.
    QueuedThenReinjected,
}

/// A helper flaps before any hold arms and its next registration defers
/// behind queued actor work, the production path for a session whose
/// table is not yet sent when a waiter arms the hold. The deferred dump in
/// the hold re-sends only exempt rows, so the stale RTBH must be withdrawn
/// from the carry.
fn pre_hold_flap_into_deferred_registration(grouped: bool, deleted: PreHoldDelete) {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![FAMILY],
            }],
        });
    let observer = peer_v4(OBSERVER);
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, grouped, false);
    let mut rib = PeerRib::new();
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, kept);
    apply(&mut old_rx, &mut rib, None);
    match deleted {
        PreHoldDelete::InHold => {}
        PreHoldDelete::Queued => delete(&mut manager, rtbh),
        PreHoldDelete::ClosedChannel => {
            old_rx.close();
            delete(&mut manager, rtbh);
        }
        PreHoldDelete::QueuedThenReinjected => {
            delete(&mut manager, rtbh);
            assert!(
                manager
                    .hold_exempt_withdrawn
                    .get(&observer)
                    .is_some_and(|ledger| ledger.contains(&(Prefix::V4(rtbh), 0).into())),
                "the queued withdrawal is in the ledger"
            );
            inject_rtbh(&mut manager, rtbh);
        }
    }
    assert!(!manager.selection_deferred(FAMILY), "no hold has armed");
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    // Queued actor work defers an expensive initial dump to the run loop.
    manager.initial_dump_defer_min_routes = 0;
    let (reply, _queued) = oneshot::channel();
    tx.try_send(RibUpdate::QueryLocRibCount { reply }).unwrap();
    let (_new_tx, mut new_rx, _) = register(&mut manager, 182, grouped, false);
    assert!(manager.pending_initial_registrations.contains(&observer));
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(
        manager.selection_deferred(FAMILY),
        "the waiter arms the hold"
    );
    if deleted == PreHoldDelete::InHold {
        delete(&mut manager, rtbh);
    }
    for _ in 0..4 {
        if manager.pending_initial_registrations.is_empty() {
            break;
        }
        manager.advance_pending_initial_registration();
    }
    assert!(manager.pending_initial_registrations.is_empty());
    assert_eq!(manager.grouped_member_of(observer).is_some(), grouped);
    if deleted == PreHoldDelete::QueuedThenReinjected {
        // The live RTBH is never withdrawn, even briefly.
        let key = (Prefix::V4(rtbh), 0);
        apply(&mut new_rx, &mut rib, Some(key));
        for _ in 0..8 {
            if !manager.resync_tick_pending() {
                break;
            }
            manager.resync_dirty_peers_bounded();
            apply(&mut new_rx, &mut rib, Some(key));
        }
        assert!(manager.selection_convergence_held(FAMILY));
        assert_eq!(rib.get(&key), Some(&false), "the live RTBH is re-sent");
        return;
    }
    assert_timer_withdraws(&mut manager, &mut new_rx, &mut rib, rtbh, Some(kept));
}

/// Red proof: carrying only inside a hold leaves the RTBH stale.
#[test]
fn deferred_registration_into_the_hold_withdraws_a_pre_hold_stale_rtbh() {
    for grouped in [false, true] {
        pre_hold_flap_into_deferred_registration(grouped, PreHoldDelete::InHold);
    }
}

/// Red proof: recording queued exempt withdrawals only inside a hold drops
/// this one, and the RTBH stays stale.
#[test]
fn pre_hold_queued_rtbh_withdrawal_dropped_at_session_end_is_resent() {
    for grouped in [false, true] {
        pre_hold_flap_into_deferred_registration(grouped, PreHoldDelete::Queued);
    }
}

/// A ledger key recorded before the hold whose RTBH is injected again
/// stays on the wire.
#[test]
fn pre_hold_ledger_key_of_a_reinjected_rtbh_keeps_it_live() {
    for grouped in [false, true] {
        pre_hold_flap_into_deferred_registration(grouped, PreHoldDelete::QueuedThenReinjected);
    }
}

/// Red proof: recording a group's exempt withdrawals only inside a hold
/// drops one that failed on a closed channel before the hold armed.
#[test]
fn pre_hold_grouped_rtbh_withdrawn_in_the_closed_channel_window_is_resent() {
    pre_hold_flap_into_deferred_registration(true, PreHoldDelete::ClosedChannel);
}

/// A peer that never returns leaves its carry behind; when the deadline
/// releases families that never armed, no completion runs. Red proof:
/// without retiring after the timer's transitions, the carry stays.
#[test]
fn deadline_release_retires_a_carry_whose_peer_never_returns() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut rib = PeerRib::new();
    inject_rtbh(
        &mut manager,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32),
    );
    apply(&mut old_rx, &mut rib, None);
    // A second receiver stays up; a withdrawal queued to it before the hold
    // is in its ledger.
    let (_other_tx, mut other_rx, _) = register_peer(
        &mut manager,
        Ipv4Addr::new(192, 0, 2, 85),
        85,
        false,
        false,
        false,
    );
    let other_rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 9), 32);
    inject_rtbh(&mut manager, other_rtbh);
    delete(&mut manager, other_rtbh);
    while other_rx.try_recv().is_ok() {}
    assert!(
        !manager.hold_exempt_withdrawn.is_empty(),
        "a ledger is recorded"
    );
    clean_end(&mut manager, 82);
    assert!(manager.helper_stale_exempt.contains_key(&observer));
    manager.expire_selection_deferral();
    assert!(
        !manager
            .selection_deferral
            .as_ref()
            .is_some_and(super::super::selection_deferral::SelectionDeferral::may_hold),
        "every family is released"
    );
    assert!(manager.helper_stale_exempt.is_empty(), "the carry retires");
    assert!(manager.hold_exempt_withdrawn.is_empty(), "and every ledger");
}

/// Once every family is released no hold can defer our End-of-RIB again,
/// so a helper teardown carries nothing and never enters the carry
/// collection. Red proof: carrying regardless of the deferral state walks
/// the table and keeps a carry.
#[test]
fn helper_teardown_after_release_carries_nothing() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut rib = PeerRib::new();
    inject_rtbh(
        &mut manager,
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32),
    );
    apply(&mut old_rx, &mut rib, None);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: u64::from(WAITER.octets()[3]),
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    assert!(
        !manager
            .selection_deferral
            .as_ref()
            .is_some_and(super::super::selection_deferral::SelectionDeferral::may_hold),
        "every family is released"
    );
    let work = super::work_scaling::checkpoints_in(|| clean_end(&mut manager, 82));
    assert_eq!(
        work.get("helper_stale_carry"),
        None,
        "no carry collection: {work:?}"
    );
    assert!(manager.helper_stale_exempt.is_empty());
}

/// Register the private dual-stack receiver, a GR helper for both
/// families, on a writer of `capacity` envelopes.
fn register_dual_stack(
    manager: &mut RibManager,
    session_id: u64,
    capacity: usize,
) -> (
    mpsc::Sender<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    register_dual_stack_with(manager, session_id, capacity, false, None)
}

/// [`register_dual_stack`]; `orf_v4` negotiates Address Prefix ORF receive
/// for IPv4, which holds its initial table until the peer's ORF, and
/// `export_policy` replaces the private permit-all policy.
fn register_dual_stack_with(
    manager: &mut RibManager,
    session_id: u64,
    capacity: usize,
    orf_v4: bool,
    export: Option<rustbgpd_policy::PolicyChain>,
) -> (
    mpsc::Sender<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    let observer = peer_v4(OBSERVER);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: observer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY, V6]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, rx) = mpsc::channel(capacity);
    let mut up = super::lifecycle::test_peer_up(observer, session_id, tx.clone());
    if let RibUpdate::PeerUp {
        sendable_families,
        export_policy,
        negotiated_orf_recv,
        ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY, V6];
        *export_policy = Some(export.unwrap_or_else(|| private_policy(None)));
        if orf_v4 {
            *negotiated_orf_recv = vec![FAMILY];
        }
    }
    manager.handle_update(up);
    (tx, rx)
}

fn inject_v6_rtbh(manager: &mut RibManager, address: &str) -> (Prefix, u32) {
    let mut route = make_route(Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 9), 32), SOURCE);
    set_peer(&mut route, crate::PeerId::LOCAL);
    route.origin_type = crate::route::RouteOrigin::Local;
    route.prefix = Prefix::V6(Ipv6Prefix::new(address.parse().unwrap(), 128));
    route.next_hop = "2001:db8::81".parse().unwrap();
    let key = (route.prefix, 0);
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    result.try_recv().unwrap().unwrap();
    key
}

/// Establish `address` as a waiter whose OPEN lists `families`.
fn connect_waiter_for(
    manager: &mut RibManager,
    address: Ipv4Addr,
    families: &[(Afi, Safi)],
) -> mpsc::Receiver<OutboundRouteUpdate> {
    connect_client(manager, address, families, false)
}

/// [`connect_waiter_for`], also for a client that gets the best route of the
/// others where its own is the best.
fn connect_client(
    manager: &mut RibManager,
    address: Ipv4Addr,
    families: &[(Afi, Safi)],
    best_of_others: bool,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let peer = peer_v4(address);
    let session_id = u64::from(address.octets()[3]);
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved(families.to_vec()),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(peer, session_id, tx);
    if let RibUpdate::PeerUp {
        sendable_families,
        per_client_best,
        ..
    } = &mut up
    {
        *sendable_families = families.to_vec();
        *per_client_best = best_of_others;
    }
    manager.handle_update(up);
    rx
}

/// A dual-stack helper flaps before any hold arms, and replay grace holds
/// its next session's IPv4 End-of-RIB. The IPv6 waiter arms its hold while
/// the IPv4 gate stays dormant, as separate per-family sessions to one
/// upstream do. Our IPv4 End-of-RIB is held, so the deleted IPv4 RTBH
/// leaves the helper now instead of waiting for either gate. Red proof:
/// retiring every key whose selection gate is not armed drops it, and it
/// stays until grace ends.
#[test]
fn grace_held_family_withdraws_while_its_gate_is_dormant() {
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    const V6_WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 86);
    let (_tx, rx) = mpsc::channel(16);
    let start = tokio::time::Instant::now();
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![
                SelectionDeferralWaiterConfig {
                    peer: peer_v4(WAITER).into(),
                    families: vec![FAMILY],
                },
                SelectionDeferralWaiterConfig {
                    peer: peer_v4(V6_WAITER).into(),
                    families: vec![V6],
                },
            ],
        })
        .with_eor_grace(crate::EorGraceConfig {
            peers: vec![crate::EorGracePeerConfig {
                peer: peer_v4(OBSERVER).into(),
                deadline: start + Duration::from_secs(300),
                families: vec![FAMILY],
            }],
            replay_owners: vec![],
        });
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx) = register_dual_stack(&mut manager, 82, 64);
    let mut rib = PeerRib::new();
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, kept);
    apply(&mut old_rx, &mut rib, None);
    assert!(rib.contains_key(&(Prefix::V4(rtbh), 0)));
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut manager, rtbh);
    let (_new_tx, mut new_rx) = register_dual_stack(&mut manager, 182, 64);
    let _v6_waiter = connect_waiter_for(&mut manager, V6_WAITER, &[V6]);
    assert!(manager.selection_deferred(V6) && !manager.selection_deferred(FAMILY));
    let keep = Some((Prefix::V4(kept), 0));
    let mut markers = apply(&mut new_rx, &mut rib, keep);
    for _ in 0..4 {
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
        markers += apply(&mut new_rx, &mut rib, keep);
    }
    assert_eq!(markers, 0, "replay grace still holds the IPv4 End-of-RIB");
    assert!(
        !manager.selection_deferred(FAMILY),
        "the IPv4 gate is dormant"
    );
    assert!(
        !rib.contains_key(&(Prefix::V4(rtbh), 0)),
        "the deleted IPv4 RTBH leaves while its End-of-RIB is held; peer {rib:?}"
    );
    assert_eq!(rib.get(&(Prefix::V4(kept), 0)), Some(&false));
}

/// A registered session without an exact export encoder fails closed: its
/// carried set can never be flushed, so the resync timer must not keep
/// re-arming for it. Red proof: a runnable check that ignores the encoder
/// leaves the timer pending every tick until the hold ends.
#[test]
fn fail_closed_session_leaves_the_resync_timer_idle() {
    let (mut manager, _rib, (_tx, _rx, _), rtbh, _kept, _peers) = settled_waiting_key();
    let observer = peer_v4(OBSERVER);
    assert!(manager.selection_deferred(FAMILY));
    manager.peer_export_encoders.remove(&observer);
    // The covering route goes, and the skipped set is marked to re-walk.
    withdraw_received(&mut manager, rtbh);
    assert!(
        manager
            .helper_stale_exempt
            .get(&observer)
            .is_some_and(|carried| !carried.settled),
        "the skipped set waits for a re-walk"
    );
    assert!(
        !manager.resync_tick_pending(),
        "nothing the timer can do for a session without an encoder"
    );
}

/// A dual-stack helper flaps while only the IPv6 gate is armed; its next
/// session's IPv4 End-of-RIB goes out at once, which purges the deleted
/// IPv4 RTBH the helper kept. The IPv4 keys retire then and nothing is
/// withdrawn for them. Red proof: retiring a dormant family's keys only at
/// its release keeps them waiting for a gate that has nothing left to do.
#[test]
fn dormant_family_keys_retire_once_its_end_of_rib_is_sent() {
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    const V6_WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 86);
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: vec![
                SelectionDeferralWaiterConfig {
                    peer: peer_v4(WAITER).into(),
                    families: vec![FAMILY],
                },
                SelectionDeferralWaiterConfig {
                    peer: peer_v4(V6_WAITER).into(),
                    families: vec![V6],
                },
            ],
        });
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (_old_tx, mut old_rx) = register_dual_stack(&mut manager, 82, 64);
    let mut rib = PeerRib::new();
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let key = (Prefix::V4(rtbh), 0);
    inject_rtbh(&mut manager, rtbh);
    apply(&mut old_rx, &mut rib, None);
    let _v6_waiter = connect_waiter_for(&mut manager, V6_WAITER, &[V6]);
    assert!(manager.selection_deferred(V6) && !manager.selection_deferred(FAMILY));
    clean_end(&mut manager, 82);
    drop(old_rx);
    assert!(
        manager
            .helper_stale_exempt
            .get(&observer)
            .is_some_and(|carried| carried.keys.contains(&key.into())),
        "the IPv4 key is carried"
    );
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut manager, rtbh);
    let (_new_tx, mut new_rx) = register_dual_stack(&mut manager, 182, 64);
    let mut drain = |rib: &mut PeerRib| {
        let mut markers = 0;
        while let Ok(update) = new_rx.try_recv() {
            assert!(
                update.unicast_withdrawals().next().is_none(),
                "nothing is withdrawn"
            );
            for route in update.announce.iter() {
                rib.insert((route.prefix, route.path_id), false);
            }
            if update.end_of_rib.contains(&FAMILY) {
                markers += 1;
                rib.retain(|_, stale| !*stale);
            }
        }
        markers
    };
    let mut markers = drain(&mut rib);
    for _ in 0..4 {
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
        markers += drain(&mut rib);
    }
    assert_eq!(
        markers, 1,
        "the IPv4 End-of-RIB goes out while IPv6 is held"
    );
    assert!(!rib.contains_key(&key), "and purges the stale RTBH");
    assert!(
        !manager
            .helper_stale_exempt
            .get(&observer)
            .is_some_and(|carried| carried.keys.contains(&key.into())),
        "the IPv4 key retires"
    );
    assert!(manager.selection_deferred(V6), "still inside the IPv6 hold");
}

/// A dual-stack helper whose IPv4 is ORF-gated flaps before any hold. Its
/// IPv6 keys let the next session run, so its IPv4 keys wait: our IPv4
/// End-of-RIB is deferred behind the ORF table, neither held nor sent. The
/// IPv4 waiter then arms while the ORF gate is still up, and the peer's
/// ORF lifts it. The deleted IPv4 RTBH must leave inside the hold. Red
/// proof: without re-walking a waiting family once a hold covers it, the
/// ORF lift never revisits the key and the RTBH stays until release.
#[test]
fn orf_gated_family_waits_then_withdraws_once_its_hold_arms() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (_old_tx, mut old_rx) = register_dual_stack_with(&mut manager, 82, 64, true, None);
    permit_all_orf(&mut manager, 82);
    let mut rib = PeerRib::new();
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    inject_rtbh(&mut manager, rtbh);
    let v6_key = inject_v6_rtbh(&mut manager, "2001:db8:1::2");
    apply(&mut old_rx, &mut rib, None);
    let key = (Prefix::V4(rtbh), 0);
    assert!(rib.contains_key(&key) && rib.contains_key(&v6_key));
    assert!(!manager.selection_deferred(FAMILY), "no hold has armed");
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut manager, rtbh);
    let (_new_tx, mut new_rx) = register_dual_stack_with(&mut manager, 182, 64, true, None);
    run_timer(&mut manager, &mut new_rx, &mut rib, None);
    let waiting = |manager: &RibManager| {
        manager
            .helper_stale_exempt
            .get(&observer)
            .is_some_and(|carried| carried.settled && carried.keys.contains(&key.into()))
    };
    assert!(
        waiting(&manager),
        "the IPv4 key waits in a settled set behind the ORF-deferred End-of-RIB"
    );
    assert!(
        rib.contains_key(&key),
        "nothing withdrawn while it is not held"
    );
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    run_timer(&mut manager, &mut new_rx, &mut rib, None);
    assert!(waiting(&manager), "arming the hold does not touch the key");
    permit_all_orf(&mut manager, 182);
    run_timer(&mut manager, &mut new_rx, &mut rib, None);
    assert!(
        manager.selection_convergence_held(FAMILY),
        "still inside the hold"
    );
    assert!(
        !rib.contains_key(&key),
        "the deleted RTBH leaves inside the hold; peer {rib:?}"
    );
}

/// A session that is clean and caught up while its unicast End-of-RIB is
/// queued but not held: the receiver's mixed initial table fills the writer.
/// Its current EVPN feed makes the ensuing refusal a marker-only retry.
/// The carried key must wait for the hold, not retire as if the End-of-RIB
/// had gone out. Red proof: retiring regardless of a queued End-of-RIB
/// drops it, and the RTBH stays until release.
#[test]
fn queued_unheld_end_of_rib_keeps_the_carry_for_the_hold() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (_old_tx, mut old_rx) = register_dual_stack(&mut manager, 82, 64);
    let mut rib = PeerRib::new();
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, kept);
    apply(&mut old_rx, &mut rib, None);
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut manager, rtbh);
    // The new session joins an existing group with a complete EVPN table.
    // The old session's retained unicast rows still belong to the helper.
    let keeper = peer_v4(Ipv4Addr::new(192, 0, 2, 84));
    let (tx, _keeper_rx) = mpsc::channel(8);
    super::evpn_group_storage::register(&mut manager, keeper, tx);
    let group = manager.grouped_member_of(keeper).unwrap();
    manager
        .group_ribs
        .get_mut(&group)
        .unwrap()
        .set_evpn_ownership_for_test(true);
    super::evpn_group_storage::stage(
        &mut manager,
        group,
        &super::evpn_group_storage::received(100),
    );
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: observer,
        session_id: 7,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    let (tx, mut new_rx) = mpsc::channel(1);
    super::evpn_group_storage::register(&mut manager, observer, tx);
    assert!(manager.evpn_feed_is_current(observer));
    assert!(!manager.dirty_peers.contains(&observer));
    assert!(manager.marker_retry_pending());
    assert!(
        manager.eor_pending(observer).contains(&FAMILY),
        "the IPv4 End-of-RIB is queued"
    );
    manager.flush_helper_stale_exempt(&HashSet::new());
    let key = (Prefix::V4(rtbh), 0);
    assert!(
        manager
            .helper_stale_exempt
            .get(&observer)
            .is_some_and(|carried| carried.keys.contains(&key.into())),
        "the key waits: the End-of-RIB is queued, not sent"
    );
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    assert_timer_withdraws(&mut manager, &mut new_rx, &mut rib, rtbh, Some(kept));
}

/// A carried IPv4 key waits under replay grace because its prefix still has
/// a candidate route, one this receiver's export policy denies, while an
/// unrelated IPv6 selection gate stays dormant. Grace then ends and our
/// IPv4 End-of-RIB goes out, purging the helper's stale row. The settled
/// carry must retire that key then, without a withdrawal. Red proof:
/// without re-walking a set whose family retired, the obsolete key stays
/// in the bounded carry until the IPv6 gate releases.
#[test]
fn settled_carry_retires_its_family_once_its_end_of_rib_goes_out() {
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    const V6_WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 86);
    let (_tx, rx) = mpsc::channel(16);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(600),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(V6_WAITER).into(),
                families: vec![V6],
            }],
        })
        .with_eor_grace(crate::EorGraceConfig {
            peers: vec![crate::EorGracePeerConfig {
                peer: peer_v4(OBSERVER).into(),
                deadline,
                families: vec![FAMILY],
            }],
            replay_owners: vec![],
        });
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let key = (Prefix::V4(rtbh), 0);
    // The receiver never gets the eBGP route at the RTBH's prefix.
    let mut deny_external = deny_prefixes_chain(&[Prefix::V4(rtbh)]);
    deny_external.policies[0].policy.entries[0].match_route_type =
        Some(rustbgpd_policy::RouteType::External);
    let (_old_tx, mut old_rx) =
        register_dual_stack_with(&mut manager, 82, 64, false, Some(deny_external.clone()));
    announce(&mut manager, [rtbh]);
    inject_rtbh(&mut manager, rtbh);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    assert!(rib.contains_key(&key));
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut manager, rtbh);
    let (_new_tx, mut new_rx) =
        register_dual_stack_with(&mut manager, 182, 64, false, Some(deny_external));
    assert_eq!(run_timer(&mut manager, &mut new_rx, &mut rib, None), 0);
    assert!(
        manager
            .helper_stale_exempt
            .get(&observer)
            .is_some_and(|carried| carried.settled && carried.keys.contains(&key.into())),
        "the key waits in a settled set: its prefix still has a candidate"
    );
    manager.expire_eor_grace(deadline);
    let mut markers = 0;
    for _ in 0..8 {
        while let Ok(update) = new_rx.try_recv() {
            assert!(
                update.unicast_withdrawals().next().is_none(),
                "nothing is withdrawn"
            );
            if update.end_of_rib.contains(&FAMILY) {
                markers += 1;
                rib.retain(|_, stale| !*stale);
            }
        }
        if !manager.resync_tick_pending() {
            break;
        }
        manager.resync_dirty_peers_bounded();
    }
    assert_eq!(markers, 1, "grace end sends the IPv4 End-of-RIB");
    assert!(!rib.contains_key(&key), "which purges the stale row");
    assert!(
        manager
            .selection_deferral
            .as_ref()
            .is_some_and(super::super::selection_deferral::SelectionDeferral::may_hold),
        "the IPv6 gate can still hold"
    );
    assert!(
        !manager
            .helper_stale_exempt
            .get(&observer)
            .is_some_and(|carried| carried.keys.contains(&key.into())),
        "the obsolete IPv4 key retires"
    );
}

/// `size` private receivers, each with its own grace window and its own
/// recorded ledger, plus a later window that keeps grace open past their
/// deadline when `keep_open`. Returns the manager, that deadline and the
/// receivers that must stay open.
fn grace_ledgers(
    size: usize,
    keep_open: bool,
) -> (
    RibManager,
    tokio::time::Instant,
    Vec<mpsc::Receiver<OutboundRouteUpdate>>,
) {
    let (_tx, rx) = mpsc::channel(16);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    let address = |index: usize| {
        let [high, low] = u16::try_from(index).unwrap().to_be_bytes();
        Ipv4Addr::new(192, 0, 3 + high, low)
    };
    let mut peers: Vec<_> = (0..size)
        .map(|index| crate::EorGracePeerConfig {
            peer: peer_v4(address(index)).into(),
            deadline,
            families: vec![FAMILY],
        })
        .collect();
    if keep_open {
        peers.push(crate::EorGracePeerConfig {
            peer: peer_v4(Ipv4Addr::new(192, 0, 2, 99)).into(),
            deadline: deadline + Duration::from_secs(1),
            families: vec![FAMILY],
        });
    }
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_eor_grace(crate::EorGraceConfig {
            peers,
            replay_owners: vec![],
        });
    let source = connect(&mut manager, SOURCE, 64, false, false);
    let mut receivers: Vec<_> = (0..size)
        .map(|index| {
            let (_tx, rx, _) = register_peer(
                &mut manager,
                address(index),
                u64::try_from(index).unwrap() + 1,
                false,
                false,
                false,
            );
            rx
        })
        .collect();
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    inject_rtbh(&mut manager, rtbh);
    // Each receiver's queued withdrawal is recorded in its own ledger.
    delete(&mut manager, rtbh);
    for rx in &mut receivers {
        while rx.try_recv().is_ok() {}
    }
    assert_eq!(peer_ledgers(&manager), size, "setup, size {size}");
    receivers.push(source);
    (manager, deadline, receivers)
}

fn peer_ledgers(manager: &RibManager) -> usize {
    manager.hold_exempt_withdrawn.len()
}

/// Releasing many grace windows at one deadline retires carries and
/// ledgers once for the batch, so the work grows with windows plus owners.
/// Red proof: a retirement per released window rescans every remaining
/// owner, a windows x owners term.
fn grace_batch_release(size: usize) -> super::work_scaling::Work {
    let (mut manager, deadline, _receivers) = grace_ledgers(size, true);
    let work = super::work_scaling::checkpoints_in(|| manager.expire_eor_grace(deadline));
    assert_eq!(
        peer_ledgers(&manager),
        0,
        "every released peer's ledger retires"
    );
    work
}

#[test]
fn grace_batch_release_retires_linearly() {
    super::work_scaling::assert_linear(
        "grace batch release",
        &["helper_stale_retire"],
        grace_batch_release,
    );
}

/// Retirement after grace runs under a readiness owner and checkpoints
/// every owner it inspects or drops: the walk when grace stays open, the
/// final clear when it does not. Red proof: retiring without an owner
/// services no readiness query, and a clear without per-owner checkpoints
/// drops every ledger in one step.
#[test]
fn grace_retirement_checkpoints_under_a_readiness_owner() {
    const SIZE: usize = 16;
    for keep_open in [true, false] {
        let (mut manager, deadline, _receivers) = grace_ledgers(SIZE, keep_open);
        let visits = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        manager.replacement_readiness_test_hook = Some(Arc::new({
            let visits = visits.clone();
            move |seam| {
                if seam == "helper_stale_retire" {
                    visits.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                }
            }
        }));
        manager.expire_eor_grace(deadline);
        assert_eq!(peer_ledgers(&manager), 0);
        let visits = visits.load(std::sync::atomic::Ordering::SeqCst);
        // The walk inspects and then drops every peer ledger; the clear
        // drops each owner.
        let floor = if keep_open { 2 * SIZE } else { SIZE };
        assert!(
            visits >= floor,
            "keep_open={keep_open}: {visits} serviced checkpoints, at least {floor}"
        );
    }
}

/// Under an unreleased selection gate every peer's End-of-RIB may be held,
/// so nothing can retire: unrelated updates with a carry and many ledgers
/// in place do no retirement walk at all. Red proof: walking the owners on
/// every distribution pass is an updates x owners term.
#[test]
fn unrelated_updates_do_not_walk_the_owners_under_a_hold() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut receivers: Vec<_> = (0..16_u8)
        .map(|index| {
            let (_tx, rx, _) = register_peer(
                &mut manager,
                Ipv4Addr::new(192, 0, 4, index),
                u64::from(index) + 200,
                false,
                false,
                false,
            );
            rx
        })
        .collect();
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let other = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 3), 32);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, other);
    delete(&mut manager, other);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    for rx in &mut receivers {
        while rx.try_recv().is_ok() {}
    }
    assert!(
        peer_ledgers(&manager) >= 16,
        "every receiver records a ledger"
    );
    // The helper's session ends and does not return: its carry stays.
    clean_end(&mut manager, 82);
    assert!(manager.helper_stale_exempt.contains_key(&observer));
    let work = super::work_scaling::checkpoints_in(|| {
        for index in 0..32 {
            announce(&mut manager, [host(5, index)]);
        }
    });
    assert_eq!(
        work.get("helper_stale_retire"),
        None,
        "no retirement walk: {work:?}"
    );
}

/// Listing the carried families steps from one to the next, which holds while
/// each family's keys are contiguous and [`super::ExemptKey::past`] sorts
/// between two of them. A reordered or added variant fails here.
#[test]
fn carried_keys_are_grouped_by_family() {
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    let last_v4 = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::BROADCAST, 32));
    let first_v6 = Prefix::V6(Ipv6Prefix::new("::".parse().unwrap(), 0));
    assert!(last_v4 < first_v6);
    // Two keys a family, in family order.
    let mut keys = vec![
        (Prefix::V4(Ipv4Prefix::new(Ipv4Addr::UNSPECIFIED, 0)), 3).into(),
        (last_v4, 7).into(),
        (first_v6, 0).into(),
        (first_v6, 1).into(),
    ];
    for family in 0..4 {
        for rd in [None, Some(rustbgpd_wire::RouteDistinguisher([0xff; 8]))] {
            let rule = make_flowspec_route(SOURCE).rule;
            keys.push(super::ExemptKey::FlowSpec(
                family,
                Arc::new((rd, rule)),
                rd.is_some(),
            ));
        }
    }
    assert!(keys.is_sorted());
    let families = [vec![FAMILY, V6], super::EXEMPT_FLOWSPEC.to_vec()].concat();
    // Every subset of families is listed once each, in order.
    for subset in 0..1_u32 << families.len() {
        let present = |index: usize| subset & (1 << index) != 0;
        let carried = (0..keys.len())
            .filter(|index| present(index / 2))
            .map(|index| keys[index].clone())
            .collect();
        let expected: Vec<_> = (0..families.len())
            .filter(|&index| present(index))
            .map(|index| families[index])
            .collect();
        assert_eq!(
            super::peer_lifecycle::carried_families(&carried).collect::<Vec<_>>(),
            expected
        );
    }
}

/// A grace window ends while a selection gate can still hold every peer's
/// End-of-RIB: the request it makes is consumed by the early return, and
/// the carry and ledgers stay. The later selection release retires them.
/// Red proof: without a request at the selection transition they outlive
/// every hold.
#[test]
fn grace_end_under_a_selection_gate_defers_retirement_to_its_release() {
    let (_tx, rx) = mpsc::channel(16);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(600),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![FAMILY],
            }],
        })
        .with_eor_grace(crate::EorGraceConfig {
            peers: vec![crate::EorGracePeerConfig {
                peer: peer_v4(OBSERVER).into(),
                deadline,
                families: vec![FAMILY],
            }],
            replay_owners: vec![],
        });
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let (_other_tx, mut other_rx, _) = register_peer(
        &mut manager,
        Ipv4Addr::new(192, 0, 2, 85),
        85,
        false,
        false,
        false,
    );
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let other = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 9), 32);
    inject_rtbh(&mut manager, rtbh);
    inject_rtbh(&mut manager, other);
    delete(&mut manager, other);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    while other_rx.try_recv().is_ok() {}
    clean_end(&mut manager, 82);
    assert!(manager.helper_stale_exempt.contains_key(&observer));
    assert!(peer_ledgers(&manager) > 0);
    manager.expire_eor_grace(deadline);
    assert!(
        manager.helper_stale_exempt.contains_key(&observer) && peer_ledgers(&manager) > 0,
        "the selection gate can still hold: nothing retires at grace end"
    );
    manager.expire_selection_deferral();
    assert!(
        !manager
            .selection_deferral
            .as_ref()
            .is_some_and(super::super::selection_deferral::SelectionDeferral::may_hold),
        "every family is released"
    );
    assert!(
        manager.helper_stale_exempt.is_empty(),
        "the carry retires at release"
    );
    assert!(manager.hold_exempt_withdrawn.is_empty(), "and every ledger");
}

/// With grace still open and many ledgers in place, a deadline that
/// releases no grace window (the shared hold timer also serves RTC and ORF
/// holds), a deleted neighbor without a window and an unknown interface
/// retirement do no retirement walk. Red proof: requesting a pass whether
/// or not a window ended walks every owner each time.
#[test]
fn unrelated_hold_events_do_not_walk_the_owners() {
    let (mut manager, deadline, _receivers) = grace_ledgers(16, true);
    let work = super::work_scaling::checkpoints_in(|| {
        manager.expire_eor_grace(deadline - Duration::from_secs(1));
        manager.eor_grace_peer_deleted(peer_v4(Ipv4Addr::new(192, 0, 2, 77)), false);
        manager.retire_eor_grace_interface(Arc::from("eth-unknown"));
    });
    assert_eq!(work.get("helper_stale_retire"), None, "no walk: {work:?}");
    assert_eq!(peer_ledgers(&manager), 16, "nothing retired");
}

#[test]
fn missing_evpn_selection_feed_checks_only_its_own_helper_carry() {
    use super::evpn_complete_feed::{release_staged_evpn, stage_evpn_with_waiter};
    use super::evpn_group_storage::{fixture, received, stage};
    const EVPN: (Afi, Safi) = (Afi::L2Vpn, Safi::Evpn);
    let (manager, peer, gid, mut output) = fixture();
    let route = received(100);
    let mut manager = stage_evpn_with_waiter(manager, route.peer, true);

    // End these helpers' sessions after they have received a local RTBH.
    // The sibling selection gate keeps their carried keys through EVPN release.
    let helpers: Vec<_> = (1..=16)
        .map(|index| {
            let address = Ipv4Addr::new(192, 0, 4, index);
            let id = u64::from(index);
            let (_, rx, _) = register_peer(&mut manager, address, id, false, false, false);
            (address, id, rx)
        })
        .collect();
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    inject_rtbh(&mut manager, rtbh);
    for (address, id, mut rx) in helpers {
        let mut rib = PeerRib::new();
        apply(&mut rx, &mut rib, None);
        assert!(rib.contains_key(&(Prefix::V4(rtbh), 0)));
        clean_end_of(&mut manager, address, id);
    }
    assert_eq!(manager.helper_stale_exempt.len(), 16);
    while output.try_recv().map(delivered).is_ok() {}

    assert!(manager.capture_private_evpn_admitted(peer));
    stage(&mut manager, gid, &route);
    manager.owe_eor(peer, EVPN);
    assert!(!manager.evpn_feed_is_current(peer));
    let builds = manager.evpn_complete_feed_builds;
    let work =
        super::work_scaling::checkpoints_in(|| release_staged_evpn(&mut manager, route.peer));
    assert_eq!(manager.evpn_complete_feed_builds, builds + 1);
    assert_eq!(work.get("helper_stale_candidate"), Some(&1));
    assert_eq!(manager.helper_stale_exempt.len(), 16);

    let mut announcements = Vec::new();
    let mut markers = 0;
    while let Ok(update) = output.try_recv().map(delivered) {
        announcements.extend(update.evpn_announce.iter().map(EvpnRibRoute::key));
        if update.end_of_rib.contains(&EVPN) {
            assert_eq!(announcements, [route.key()]);
            markers += 1;
        }
    }
    assert_eq!(announcements, [route.key()]);
    assert_eq!(markers, 1);
}

/// Registers OBSERVER as a GR-helper per-client-best route-server client of
/// AS65004 that enforces RFC 7947 control communities.
fn register_rs_client(manager: &mut RibManager, session_id: u64, grouped: bool) -> Session {
    let observer = peer_v4(OBSERVER);
    manager.test_force_ungrouped = !grouped;
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer: observer,
        session_id,
        peer_restart_state: false,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved([FAMILY]),
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    });
    manager.handle_update(RibUpdate::SetPeerRsControl {
        peer: observer,
        session_id,
        rs_control_asn: Some(65000),
    });
    let (tx, rx) = mpsc::channel(64);
    let mut up = super::lifecycle::test_peer_up(observer, session_id, tx.clone());
    if let RibUpdate::PeerUp {
        sendable_families,
        per_client_best,
        peer_asn,
        is_ebgp,
        ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY];
        *per_client_best = true;
        *peer_asn = 65004;
        *is_ebgp = true;
    }
    manager.handle_update(up);
    assert_eq!(manager.grouped_member_of(observer).is_some(), grouped);
    (tx, rx, Vec::new())
}

/// The route stays in the group table but 0:65004 suppresses it toward OBSERVER.
fn suppress_member_rtbh(manager: &mut RibManager, prefix: Ipv4Prefix) {
    inject_with_communities(
        manager,
        prefix,
        vec![rustbgpd_wire::COMMUNITY_BLACKHOLE, 65004],
    );
}

#[test]
fn member_suppression_withdraws_a_live_rtbh() {
    let mut manager = manager_with_dormant_waiter();
    let (_, mut rx, _) = register_rs_client(&mut manager, 82, true);
    let prefix = host(8, 1);
    let key = (Prefix::V4(prefix), 0);
    inject_rtbh(&mut manager, prefix);
    let mut rib = PeerRib::new();
    apply(&mut rx, &mut rib, None);
    assert_eq!(rib.get(&key), Some(&false));

    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    suppress_member_rtbh(&mut manager, prefix);
    let mut withdrawals = 0;
    let markers = apply_observing(&mut rx, &mut rib, None, |update, _| {
        assert!(update.announce.iter().all(|r| r.prefix != key.0));
        withdrawals += update.unicast_withdrawals().filter(|k| **k == key).count();
    });
    assert!(manager.selection_deferred(FAMILY));
    assert_eq!((withdrawals, markers), (1, 0));
    assert!(!rib.contains_key(&key));
}

#[test]
fn member_suppression_reconciles_stale_rtbh_at_family_eor() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_, mut old_rx, _) = register_rs_client(&mut manager, 82, true);
    let prefixes = [host(8, 1), host(8, 2), host(8, 3)];
    let [replaced, blocked, control] = prefixes.map(|p| (Prefix::V4(p), 0));
    for prefix in prefixes {
        inject_rtbh(&mut manager, prefix);
    }
    let mut rib = PeerRib::new();
    apply_observing(&mut old_rx, &mut rib, None, |update, _| {
        for route in update.announce.iter() {
            assert!(
                route
                    .communities()
                    .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE)
            );
        }
    });
    assert_eq!(
        rib,
        PeerRib::from([(replaced, false), (blocked, false), (control, false)])
    );
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }

    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    for prefix in &prefixes[..2] {
        suppress_member_rtbh(&mut manager, *prefix);
    }
    // Only the first suppressed key has an eligible ordinary path.
    announce(&mut manager, [prefixes[0]]);
    let (_, mut rx, _) = register_rs_client(&mut manager, 182, true);
    for released in [false, true] {
        if released {
            manager.handle_update(RibUpdate::EndOfRib {
                peer: peer_v4(WAITER),
                session_id: u64::from(WAITER.octets()[3]),
                afi: FAMILY.0,
                safi: FAMILY.1,
            });
        }
        for _ in 0..4 {
            manager.distribute_resync_request();
            manager.resync_dirty_peers_bounded();
        }
        let markers = apply_observing(&mut rx, &mut rib, Some(control), |update, rows| {
            for route in update.announce.iter() {
                assert_ne!(route.prefix, blocked.0, "suppressed RTBH was replayed");
                if route.prefix == replaced.0 {
                    assert_eq!(route.peer, peer_v4(SOURCE));
                    assert!(
                        !route
                            .communities()
                            .contains(&rustbgpd_wire::COMMUNITY_BLACKHOLE)
                    );
                }
            }
            if update.end_of_rib.contains(&FAMILY) {
                assert_eq!(
                    rows.get(&replaced),
                    Some(&false),
                    "ordinary replacement precedes EoR"
                );
                assert_eq!(
                    rows.get(&blocked),
                    Some(&true),
                    "unrefreshed RTBH survives until EoR"
                );
                assert_eq!(
                    rows.get(&control),
                    Some(&false),
                    "control refreshed before EoR"
                );
            }
        });
        assert_eq!(manager.selection_deferred(FAMILY), !released);
        assert_eq!(markers, usize::from(released));
        if released {
            assert_eq!(rib, PeerRib::from([(replaced, false), (control, false)]));
        } else {
            assert_eq!(
                rib,
                PeerRib::from([(replaced, true), (blocked, true), (control, false)])
            );
        }
    }
}

/// A route-server client holds a local RTBH route as its fallback below a
/// received best path suppressed toward it (`0:65004`). It ends its
/// session as a GR helper; while it is away the RTBH route and the
/// received path both disappear. When it reconnects inside a selection
/// hold, the stale RTBH row is withdrawn before the deferred End-of-RIB,
/// grouped or not: the carry records the member's own exempt slot, not
/// only the shared winner's provenance.
#[test]
fn rs_client_fallback_rtbh_deleted_while_away_leaves_the_helper_in_the_hold() {
    for grouped in [true, false] {
        let mut manager = manager_with_dormant_waiter();
        let _source = connect(&mut manager, SOURCE, 64, false, false);
        let (_old_tx, mut old_rx, _) = register_rs_client(&mut manager, 82, grouped);
        let mut peer_rib = PeerRib::new();
        apply(&mut old_rx, &mut peer_rib, None);
        let host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
        let key = (Prefix::V4(host), 0);
        let mut received = make_route_with_lp(host, SOURCE, 100);
        AttrSet::edit(&mut received.attributes, |attributes| {
            attributes.push(PathAttribute::Communities(vec![65004]));
        });
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: u64::from(SOURCE.octets()[3]),
            announced: vec![received],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);
        let mut local = make_route_with_lp(host, SOURCE, 50);
        set_peer(&mut local, crate::PeerId::LOCAL);
        local.origin_type = crate::route::RouteOrigin::Local;
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::InjectRoute {
            route: local,
            reply,
        });
        result.try_recv().unwrap().unwrap();
        apply(&mut old_rx, &mut peer_rib, None);
        assert!(
            peer_rib.contains_key(&key),
            "grouped={grouped}: the client holds its RTBH fallback"
        );

        clean_end(&mut manager, 82);
        drop(old_rx);
        for stale in peer_rib.values_mut() {
            *stale = true;
        }
        let _waiter = connect(&mut manager, WAITER, 64, true, false);
        assert!(manager.selection_deferred(FAMILY));
        delete(&mut manager, host);
        manager.handle_update(RibUpdate::RoutesReceived {
            peer: peer_v4(SOURCE),
            session_id: u64::from(SOURCE.octets()[3]),
            announced: vec![],
            withdrawn: vec![(Prefix::V4(host), 0)],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut manager);

        let (_new_tx, mut new_rx, _) = register_rs_client(&mut manager, 182, grouped);
        let mut markers = 0;
        for _ in 0..4 {
            manager.resync_dirty_peers_bounded();
            markers += apply(&mut new_rx, &mut peer_rib, None);
        }
        assert!(manager.selection_deferred(FAMILY), "still inside the hold");
        assert_eq!(markers, 0, "End-of-RIB stays deferred until release");
        assert!(
            !peer_rib.contains_key(&key),
            "grouped={grouped}: the deleted RTBH fallback leaves the helper inside the hold; \
             peer {peer_rib:?}"
        );
    }
}

// ---------------------------------------------------------------------
// Guards against narrowing the stale-RTBH flush.
//
// While End-of-RIB toward a flapped GR helper is held, the flush withdraws
// a carried, deleted RTBH key only when its prefix has no other route. The
// RIB cannot tell which row the helper keeps at the key: queued updates die
// with the session, and the shared table of an update group, a route-server
// client's fallback slot or an earlier session's carry need not name what
// reached the wire. Each sequence below ends with the helper legitimately
// holding a stale ordinary row at a carried RTBH key while the prefix's
// route waits in the hold. The flush must leave that row, and the route
// must replace it once the hold releases. A deleted RTBH there stays until
// release or End-of-RIB, as documented.
// ---------------------------------------------------------------------

/// Inside the hold the helper keeps its stale ordinary row at `key` through
/// every flush; after release the prefix's route replaces it.
fn assert_stale_ordinary_row_kept_then_replaced(
    manager: &mut RibManager,
    rx: &mut mpsc::Receiver<OutboundRouteUpdate>,
    rib: &mut PeerRib,
    key: (Prefix, u32),
) {
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        apply(rx, rib, Some(key));
    }
    assert!(manager.selection_deferred(FAMILY), "still inside the hold");
    assert_eq!(
        rib.get(&key),
        Some(&true),
        "the helper keeps its stale ordinary row inside the hold"
    );
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: u64::from(WAITER.octets()[3]),
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    for _ in 0..4 {
        manager.distribute_resync_request();
        manager.resync_dirty_peers_bounded();
        apply(rx, rib, Some(key));
    }
    assert!(!manager.selection_deferred(FAMILY));
    assert_eq!(
        rib.get(&key),
        Some(&false),
        "the prefix's route replaces the stale row after release"
    );
}

/// A manager whose selection hold waits on [`WAITER`] and whose replay grace
/// window holds End-of-RIB toward [`OBSERVER`] for five minutes.
fn hold_and_grace_manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(16);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(300);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(600),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![FAMILY],
            }],
        })
        .with_eor_grace(crate::EorGraceConfig {
            peers: vec![crate::EorGracePeerConfig {
                peer: peer_v4(OBSERVER).into(),
                deadline,
                families: vec![FAMILY],
            }],
            replay_owners: vec![],
        })
}

/// The ordinary row reaches the helper; its source then withdraws it and an
/// RTBH lands at the now-empty key, both still queued when the session
/// ends. No table names the ordinary row any more, but the helper keeps it.
fn assert_withdrawn_ordinary_row_stays_under_a_dropped_rtbh(grouped: bool, aggregate: bool) {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, grouped, false);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    let prefix = if aggregate {
        Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)
    } else {
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32)
    };
    let key = (Prefix::V4(prefix), 0);
    announce(&mut manager, [prefix]);
    apply(&mut old_rx, &mut rib, None);
    assert!(rib.contains_key(&key), "the ordinary row reaches the peer");
    withdraw_received(&mut manager, prefix);
    inject_rtbh(&mut manager, prefix);
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    announce(&mut manager, [prefix]);
    delete(&mut manager, prefix);
    let (_new_tx, mut new_rx, _) = register(&mut manager, 182, grouped, false);
    assert_stale_ordinary_row_kept_then_replaced(&mut manager, &mut new_rx, &mut rib, key);
}

#[test]
fn private_helper_keeps_an_ordinary_row_withdrawn_under_a_dropped_rtbh() {
    for aggregate in [false, true] {
        assert_withdrawn_ordinary_row_stays_under_a_dropped_rtbh(false, aggregate);
    }
}

#[test]
fn grouped_helper_keeps_an_ordinary_row_withdrawn_under_a_dropped_rtbh() {
    for aggregate in [false, true] {
        assert_withdrawn_ordinary_row_stays_under_a_dropped_rtbh(true, aggregate);
    }
}

/// An Add-Path session S1 carries `(P, id)`; S2, without Add-Path,
/// withdraws it as `(P, 0)` under replay grace and is then sent an ordinary
/// `(P, 0)`. S2 flaps inside the hold: S3 must keep that ordinary row.
#[test]
fn consecutive_flaps_keep_the_ordinary_row_at_a_normalized_add_path_key() {
    let mut manager = hold_and_grace_manager();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_tx1, mut rx1, _) = register_peer(&mut manager, OBSERVER, 82, false, false, true);
    let mut s1 = PeerRib::new();
    apply(&mut rx1, &mut s1, None);
    let host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    inject_rtbh(&mut manager, host);
    apply(&mut rx1, &mut s1, None);
    let s1_key = *s1.keys().find(|key| key.0 == Prefix::V4(host)).unwrap();
    assert_ne!(s1_key.1, 0, "Add-Path key");
    clean_end(&mut manager, 82);
    drop(rx1);
    delete(&mut manager, host);
    let (_tx2, mut rx2, _) = register_peer(&mut manager, OBSERVER, 182, false, false, false);
    let mut wire = PeerRib::new();
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        apply(&mut rx2, &mut wire, None);
    }
    let key0 = (Prefix::V4(host), 0);
    announce(&mut manager, [host]);
    apply(&mut rx2, &mut wire, None);
    assert!(
        wire.contains_key(&key0),
        "the ordinary row reaches the helper"
    );
    clean_end(&mut manager, 182);
    drop(rx2);
    for stale in wire.values_mut() {
        *stale = true;
    }
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let (_tx3, mut rx3, _) = register_peer(&mut manager, OBSERVER, 283, false, false, false);
    assert_stale_ordinary_row_kept_then_replaced(&mut manager, &mut rx3, &mut wire, key0);
}

fn inject_local(manager: &mut RibManager, prefix: Ipv4Prefix, path_id: u32, lp: u32, tagged: bool) {
    let mut route = make_route_with_lp(prefix, SOURCE, lp);
    set_peer(&mut route, crate::PeerId::LOCAL);
    route.origin_type = crate::route::RouteOrigin::Local;
    route.path_id = path_id;
    if tagged {
        AttrSet::edit(&mut route.attributes, |attributes| {
            attributes.push(PathAttribute::Communities(vec![
                rustbgpd_wire::COMMUNITY_BLACKHOLE,
            ]));
        });
    }
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    result.try_recv().unwrap().unwrap();
}

fn delete_local(manager: &mut RibManager, prefix: Ipv4Prefix, path_id: u32) {
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix: Prefix::V4(prefix),
        path_id,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    assert!(result.try_recv().unwrap().unwrap().removed);
}

/// An rs-control client's slot moves from an ordinary local fallback to a
/// BLACKHOLE local one below an unchanged received winner suppressed toward
/// it, and that replacement is still queued when the session ends. Neither
/// slot is the shared table's; the helper keeps the ordinary fallback.
fn assert_rs_fallback_stays_under_a_dropped_rtbh(grouped: bool) {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register_rs_client(&mut manager, 82, grouped);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    let aggregate = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    let key = (Prefix::V4(aggregate), 0);
    let mut received = make_route_with_lp(aggregate, SOURCE, 100);
    AttrSet::edit(&mut received.attributes, |attributes| {
        attributes.push(PathAttribute::Communities(vec![65004]));
    });
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: u64::from(SOURCE.octets()[3]),
        announced: vec![received],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut manager);
    inject_local(&mut manager, aggregate, 23, 60, false);
    apply(&mut old_rx, &mut rib, None);
    assert!(
        rib.contains_key(&key),
        "grouped={grouped}: the client holds its ordinary fallback"
    );
    inject_local(&mut manager, aggregate, 17, 80, true);
    clean_end(&mut manager, 82);
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    delete_local(&mut manager, aggregate, 17);
    let (_new_tx, mut new_rx, _) = register_rs_client(&mut manager, 182, grouped);
    assert_stale_ordinary_row_kept_then_replaced(&mut manager, &mut new_rx, &mut rib, key);
}

#[test]
fn private_rs_client_keeps_its_ordinary_fallback_under_a_dropped_rtbh() {
    assert_rs_fallback_stays_under_a_dropped_rtbh(false);
}

#[test]
fn grouped_rs_client_keeps_its_ordinary_fallback_under_a_dropped_rtbh() {
    assert_rs_fallback_stays_under_a_dropped_rtbh(true);
}

/// S1 delivers an ordinary row at a key S0's carry still holds, then
/// queues its withdrawal behind a writer that fills, so no flush can retire
/// the key before S1 ends, cleanly or by `PeerDown`. The flap drops the
/// queue: the helper keeps S1's ordinary row. S1 itself sent no exempt row.
fn assert_ordinary_row_behind_a_full_writer_stays(gr_end: bool) {
    let mut manager = hold_and_grace_manager();
    let observer = peer_v4(OBSERVER);
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_tx0, mut rx0, _) = register(&mut manager, 82, false, false);
    let mut rib = PeerRib::new();
    apply(&mut rx0, &mut rib, None);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let key = (Prefix::V4(prefix), 0);
    inject_rtbh(&mut manager, prefix);
    announce(&mut manager, [prefix]);
    apply(&mut rx0, &mut rib, None);
    clean_end(&mut manager, 82);
    drop(rx0);
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut manager, prefix);
    let (tx1, mut rx1, _) = register(&mut manager, 182, false, false);
    apply(&mut rx1, &mut rib, None);
    assert_eq!(rib.get(&key), Some(&false), "S1 sends the ordinary row");
    // All but one writer slot taken: the withdrawal is queued, and the
    // flush's own withdrawal then finds the writer full.
    let mut occupied = occupy(&tx1);
    occupied.pop();
    withdraw_received(&mut manager, prefix);
    if gr_end {
        clean_end(&mut manager, 182);
    } else {
        manager.handle_update(RibUpdate::PeerDown {
            peer: observer,
            session_id: 182,
        });
    }
    drop(occupied);
    drop(rx1);
    // RFC 4724 consecutive restarts: S0's rows S1 did not refresh are gone.
    rib.retain(|_, stale| !*stale);
    for stale in rib.values_mut() {
        *stale = true;
    }
    announce(&mut manager, [prefix]);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let (_tx2, mut rx2, _) = register(&mut manager, 283, false, false);
    assert_stale_ordinary_row_kept_then_replaced(&mut manager, &mut rx2, &mut rib, key);
}

#[test]
fn ordinary_row_whose_withdrawal_a_full_writer_held_stays_after_a_clean_end() {
    assert_ordinary_row_behind_a_full_writer_stays(true);
}

#[test]
fn ordinary_row_whose_withdrawal_a_full_writer_held_stays_after_peer_down() {
    assert_ordinary_row_behind_a_full_writer_stays(false);
}

#[test]
fn closed_writer_keeps_the_admitted_blackhole_when_isolation_follows_a_replacement() {
    let mut m = manager_with_dormant_waiter();
    let _source = connect(&mut m, SOURCE, 64, false, false);
    let (_tx, mut rx, _) = register(&mut m, 82, true, false);
    let target = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24);
    let kept = host(10, 1);
    inject_rtbh(&mut m, target);
    inject_rtbh(&mut m, kept);
    let mut rib = PeerRib::new();
    apply(&mut rx, &mut rib, None);
    assert!(rib.contains_key(&(Prefix::V4(target), 0)));
    drop(rx);
    // The group advances, but the helper never received the ordinary /24.
    inject_with_communities(&mut m, target, vec![]);
    let peer = peer_v4(OBSERVER);
    m.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 82,
        slow: true,
    });
    assert!(m.grouped_member_of(peer).is_none());
    let _waiter = connect(&mut m, WAITER, 64, true, false);
    clean_end(&mut m, 82);
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut m, target);
    let (_new, mut next, _) = register(&mut m, 182, true, false);
    assert_withdrawn_inside_hold(&mut m, &mut next, &mut rib, target, kept);
}

/// The shared policy delta admitted the /32 without making a private copy
/// of its origin. Isolation must preserve that identity across the flap.
#[test]
fn isolated_helper_withdraws_a_local_route_admitted_by_a_shared_policy_change() {
    for blocked in [false, true] {
        isolated_helper_withdrawal(blocked, false);
    }
}

#[test]
fn isolated_helper_withdraws_a_readmitted_blackhole_over_an_old_ordinary_record() {
    isolated_helper_withdrawal(false, true);
}

fn isolated_helper_withdrawal(blocked: bool, readmit: bool) {
    let mut m = manager_with_dormant_waiter();
    let peer = peer_v4(OBSERVER);
    let other = Ipv4Addr::new(192, 0, 2, 84);
    let _source = connect(&mut m, SOURCE, 64, false, false);
    let (tx, mut rx, _) = register(&mut m, 82, true, false);
    let (_mate, mut sibling, _) = register_peer(&mut m, other, 84, true, false, false);
    let target = if readmit {
        Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 0), 24)
    } else {
        host(10, 1)
    };
    let key = (Prefix::V4(target), 0);
    let mut rib = PeerRib::new();
    if readmit {
        announce(&mut m, (0..2049).map(|n| host(1, n)));
        inject_with_communities(&mut m, target, vec![]);
        apply(&mut rx, &mut rib, None);
        assert!(rib.contains_key(&key));
    }
    for deny in [true, false] {
        let (reply, mut ack) = oneshot::channel();
        let policy = deny_prefixes_chain(if deny {
            std::slice::from_ref(&key.0)
        } else {
            &[]
        });
        m.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
            replacements: super::update_groups::batch_replacements(
                &[peer, peer_v4(other)],
                &policy,
            ),
            reply,
        });
        assert_eq!(ack.try_recv().unwrap(), Ok(vec![]));
        if deny {
            if !readmit {
                announce(&mut m, (0..2049).map(|n| host(1, n)));
            }
            inject_rtbh(&mut m, target);
        }
        apply(&mut rx, &mut rib, None);
        while sibling.try_recv().is_ok() {}
        assert_eq!(rib.contains_key(&key), !deny);
    }
    if readmit {
        rx.close();
    }
    let _full = blocked.then(|| tx.try_reserve_many(tx.max_capacity()).unwrap());
    m.initial_member_replays.min_routes = Some(1);
    m.handle_update(RibUpdate::PeerSlowState {
        peer,
        session_id: 82,
        slow: true,
    });
    for _ in 0..32 {
        if !m.slow_handoff_runnable() {
            break;
        }
        m.advance_slow_handoff();
    }
    assert!(m.grouped_member_of(peer).is_none());
    apply(&mut rx, &mut rib, Some(key));

    let _waiter = connect(&mut m, WAITER, 64, true, false);
    assert!(m.selection_deferred(FAMILY));
    clean_end(&mut m, 82);
    drop(rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut m, target);
    let (_new, mut next, _) = register(&mut m, 182, true, false);
    for _ in 0..5 {
        m.resync_dirty_peers_bounded();
        assert_eq!(apply(&mut next, &mut rib, None), 0, "early End-of-RIB");
    }
    assert!(m.selection_deferred(FAMILY));
    assert!(
        !rib.contains_key(&key),
        "deleted {target} still on the helper during the hold"
    );
}

/// A grouped receiver moves to another update group in one authoritative
/// export-policy batch, whose shared delta withdraws its ordinary row; an
/// RTBH then lands at the empty key, and the flap drops both.
#[test]
fn grouped_helper_keeps_its_ordinary_row_across_a_batched_policy_move() {
    let mut manager = manager_with_dormant_waiter();
    let observer = peer_v4(OBSERVER);
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_tx0, mut rx0, _) = register(&mut manager, 82, true, false);
    let first = manager.grouped_member_of(observer);
    let mut rib = PeerRib::new();
    apply(&mut rx0, &mut rib, None);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let key = (Prefix::V4(prefix), 0);
    announce(&mut manager, [prefix]);
    apply(&mut rx0, &mut rib, None);
    assert!(rib.contains_key(&key));
    // The new policy denies received routes; local ones pass.
    let mut deny_external = deny_prefixes_chain(&[Prefix::V4(prefix)]);
    deny_external.policies[0].policy.entries[0].match_route_type =
        Some(rustbgpd_policy::RouteType::External);
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPoliciesAuthoritatively {
        replacements: vec![crate::update::PeerExportPolicyReplacement {
            original_registration: None,
            peer: observer,
            export_policy: Some(deny_external),
        }],
        reply,
    });
    response.try_recv().unwrap().unwrap();
    let second = manager.grouped_member_of(observer);
    assert!(
        second.is_some() && second != first,
        "moved to another group"
    );
    inject_rtbh(&mut manager, prefix);
    clean_end(&mut manager, 82);
    drop(rx0);
    for stale in rib.values_mut() {
        *stale = true;
    }
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    delete(&mut manager, prefix);
    // The next session's export policy admits the route again; the hold
    // defers it.
    let (_tx1, mut rx1, _) = register(&mut manager, 182, true, false);
    assert_stale_ordinary_row_kept_then_replaced(&mut manager, &mut rx1, &mut rib, key);
}

#[derive(Clone, Copy, Debug)]
enum SessionEnd {
    PeerDown,
    Collision,
}

/// S0's RTBH key is carried; S1 re-sends the key as an ordinary row in its
/// initial table, then ends by `PeerDown` or is replaced by S2 in the
/// collision path, so no GR teardown reconciles S0's carry with S1's wire.
/// The helper holds S1's ordinary row, and S2 must keep it.
fn assert_later_sessions_ordinary_row_stays(grouped: bool, end: SessionEnd) {
    let mut manager = hold_and_grace_manager();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_tx0, mut rx0, _) = register(&mut manager, 82, grouped, false);
    let mut rib = PeerRib::new();
    apply(&mut rx0, &mut rib, None);
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    let key = (Prefix::V4(prefix), 0);
    inject_rtbh(&mut manager, prefix);
    announce(&mut manager, [prefix]);
    apply(&mut rx0, &mut rib, None);
    clean_end(&mut manager, 82);
    drop(rx0);
    for stale in rib.values_mut() {
        *stale = true;
    }
    delete(&mut manager, prefix);
    let (_tx1, mut rx1, _) = register(&mut manager, 182, grouped, false);
    apply(&mut rx1, &mut rib, None);
    assert_eq!(rib.get(&key), Some(&false), "S1 sends the ordinary row");
    if matches!(end, SessionEnd::PeerDown) {
        manager.handle_update(RibUpdate::PeerDown {
            peer: peer_v4(OBSERVER),
            session_id: 182,
        });
    }
    drop(rx1);
    rib.retain(|_, stale| !*stale);
    for stale in rib.values_mut() {
        *stale = true;
    }
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let (_tx2, mut rx2, _) = register(&mut manager, 283, grouped, false);
    assert_stale_ordinary_row_kept_then_replaced(&mut manager, &mut rx2, &mut rib, key);
}

#[test]
fn private_helper_keeps_a_later_sessions_ordinary_row_after_peer_down() {
    assert_later_sessions_ordinary_row_stays(false, SessionEnd::PeerDown);
}

#[test]
fn private_helper_keeps_a_later_sessions_ordinary_row_after_a_collision() {
    assert_later_sessions_ordinary_row_stays(false, SessionEnd::Collision);
}

#[test]
fn grouped_helper_keeps_a_later_sessions_ordinary_row_after_peer_down() {
    assert_later_sessions_ordinary_row_stays(true, SessionEnd::PeerDown);
}

#[test]
fn grouped_helper_keeps_a_later_sessions_ordinary_row_after_a_collision() {
    assert_later_sessions_ordinary_row_stays(true, SessionEnd::Collision);
}

/// A carried set larger than the receiver's ordinary credit is withdrawn in
/// row chunks admitted and retired one at a time: each flush admits chunks
/// while the receiver holds less than its credit, the admitted keys leave
/// the set, and the rest wait for the credit the receiver returns. Red when
/// the flush admits the set whole: one admission queues every row past the
/// credit, and a refused flush would retire nothing.
#[test]
fn oversized_carried_set_retires_chunk_by_chunk() {
    use crate::outbound_credit::CHUNK_ROWS;
    let credit = 2 * CHUNK_ROWS;
    let mut manager = manager_with_dormant_waiter();
    manager.outbound_row_credit_override = Some(credit);
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let keys = 3 * CHUNK_ROWS + 100;
    let mut peer_rib = PeerRib::new();
    for index in 0..keys {
        inject_rtbh(&mut manager, host(1, index));
        apply(&mut old_rx, &mut peer_rib, None);
    }
    assert_eq!(peer_rib.len(), keys);
    clean_end(&mut manager, 82);
    drop(old_rx);
    for index in 0..keys {
        delete(&mut manager, host(1, index));
    }
    let (_new_tx, mut new_rx, _) = register(&mut manager, 182, false, false);
    let observer = peer_v4(OBSERVER);
    let carried = |manager: &RibManager| {
        manager
            .helper_stale_exempt
            .get(&observer)
            .map_or(0, |carried| carried.keys.len())
    };
    let mut withdrawn = 0;
    for round in 0..4 {
        // The stalled receiver holds every envelope of this round.
        manager.resync_dirty_peers_bounded();
        let mut held = Vec::new();
        while let Ok(update) = new_rx.try_recv() {
            held.push(update);
        }
        let rows: usize = held
            .iter()
            .map(|update| update.unicast_withdrawals().count())
            .sum();
        assert!(
            held.iter()
                .all(|update| update.unicast_withdrawals().count() <= CHUNK_ROWS),
            "round {round}: every envelope is one chunk"
        );
        assert!(
            rows <= credit,
            "round {round}: {rows} rows admitted against a credit of {credit}"
        );
        withdrawn += rows;
        assert_eq!(
            carried(&manager),
            keys - withdrawn,
            "round {round}: exactly the admitted keys retire"
        );
        assert!(!manager.dirty_peers.contains(&observer));
        // The receiver reads them: their credit returns.
        drop(held);
    }
    assert_eq!(withdrawn, keys, "every carried key is withdrawn");
    assert_eq!(carried(&manager), 0);
}

/// A second session ends before a resync tick, having advertised nothing
/// exempt. The first session's carry must name the second as its ended
/// session, or that end's own pass spends the withdrawal on the dying
/// session and the third session never gets it. A blackhole route that
/// appears afterward and still exists is not withdrawn.
#[test]
fn second_session_loss_keeps_the_stale_blackhole_withdrawal_for_the_third() {
    for grouped in [false, true] {
        for closed in [false, true] {
            for gr_end in [true, false] {
                let case = format!("grouped={grouped} closed={closed} gr_end={gr_end}");
                let mut manager = manager_with_dormant_waiter();
                let _source = connect(&mut manager, SOURCE, 64, false, false);
                let (tx, mut rx, _) = register_rs_client(&mut manager, 82, grouped);
                let mut rib = PeerRib::new();
                apply(&mut rx, &mut rib, None);
                let _waiter = connect(&mut manager, WAITER, 64, true, false);
                let gone = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
                let kept = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
                inject_rtbh(&mut manager, gone);
                apply(&mut rx, &mut rib, None);
                let (gone_key, kept_key) = ((Prefix::V4(gone), 0), (Prefix::V4(kept), 0));
                assert_eq!(rib.len(), 1, "{case}");
                clean_end(&mut manager, 82);
                drop((tx, rx));
                for stale in rib.values_mut() {
                    *stale = true;
                }
                delete(&mut manager, gone);

                // The second session ends before its table is built.
                let (tx, rx, _) = register_rs_client(&mut manager, 182, grouped);
                let receiver = if closed {
                    drop(rx);
                    None
                } else {
                    Some(rx)
                };
                if gr_end {
                    clean_end(&mut manager, 182);
                } else {
                    manager.handle_update(RibUpdate::PeerDown {
                        peer: peer_v4(OBSERVER),
                        session_id: 182,
                    });
                }
                drop((tx, receiver));
                inject_rtbh(&mut manager, kept);

                let (_tx, mut rx, _) = register_rs_client(&mut manager, 282, grouped);
                let mut withdrawn = [0, 0];
                for _ in 0..4 {
                    manager.resync_dirty_peers_bounded();
                    apply_observing(&mut rx, &mut rib, None, |update, _| {
                        for key in update.unicast_withdrawals() {
                            withdrawn[0] += usize::from(*key == gone_key);
                            withdrawn[1] += usize::from(*key == kept_key);
                        }
                    });
                }
                assert!(manager.selection_deferred(FAMILY), "{case}");
                assert_eq!(withdrawn, [1, 0], "{case}: withdrawals of [gone, kept]");
                assert_eq!(
                    rib.keys().copied().collect::<Vec<_>>(),
                    [kept_key],
                    "{case}: only the live blackhole route stays at the helper"
                );
            }
        }
    }
}

mod carry_cap;
/// A client that joins before the awaited neighbor is back has a full queue,
/// so its End-of-RIB and a later route wait for a resync. Until the neighbor
/// registers there is no hold and both go out. From then on both wait for the
/// neighbor's own End-of-RIB.
#[test]
fn what_a_full_queue_kept_back_waits_only_once_the_awaited_neighbor_is_back() {
    let (first, later) = (host(1, 1), host(1, 2));
    for waiter_is_back in [false, true] {
        let mut manager = manager_with_dormant_waiter();
        let _source = connect_waiter_for(&mut manager, SOURCE, &[FAMILY]);
        announce(&mut manager, [first]);

        let peer = peer_v4(OBSERVER);
        let session_id = u64::from(OBSERVER.octets()[3]);
        let (tx, mut client) = mpsc::channel(1);
        let mut up = super::lifecycle::test_peer_up(peer, session_id, tx);
        if let RibUpdate::PeerUp {
            sendable_families, ..
        } = &mut up
        {
            *sendable_families = vec![FAMILY];
        }
        manager.handle_update(up);
        announce(&mut manager, [later]);
        let table = client.try_recv().expect("the first table");
        assert!(table.end_of_rib.is_empty(), "no room for the marker");
        drop(table);
        assert!(manager.dirty_peers.contains(&peer));

        let mut waiter = None;
        if waiter_is_back {
            waiter = Some(connect_waiter_for(&mut manager, WAITER, &[FAMILY]));
        }
        let mut read = |manager: &mut RibManager| {
            let (mut rows, mut ends) = (Vec::new(), 0);
            for _ in 0..8 {
                manager.resync_dirty_peers(true);
                while let Ok(update) = client.try_recv() {
                    rows.extend(update.announce.iter().map(|row| row.prefix));
                    ends += update.end_of_rib.len();
                }
            }
            (rows.contains(&Prefix::V4(later)), ends)
        };
        let expected = if waiter_is_back {
            (false, 0)
        } else {
            (true, 1)
        };
        assert_eq!(read(&mut manager), expected, "back: {waiter_is_back}");
        if waiter_is_back {
            manager.handle_update(RibUpdate::EndOfRib {
                peer: peer_v4(WAITER),
                session_id: u64::from(WAITER.octets()[3]),
                afi: FAMILY.0,
                safi: FAMILY.1,
            });
            assert_eq!(read(&mut manager), (true, 1), "after the release");
        }
        drop(waiter);
    }
}

mod displaced_rtbh;
mod flowspec;
mod held_policy_move;
mod kept_keys;
mod unread_replacement;

mod replaced_blackhole;

/// A helper flush for other receivers leaves this one's carried rows for the
/// pass that reaches it.
#[test]
fn a_helper_flush_for_another_receiver_keeps_the_carried_rows() {
    let mut manager = manager_with_dormant_waiter();
    let _source = connect(&mut manager, SOURCE, 64, false, false);
    let observer = peer_v4(OBSERVER);
    let (_old_tx, mut old_rx, _) = register(&mut manager, 82, false, false);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib, None);
    let rtbh = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 2), 32);
    inject_rtbh(&mut manager, rtbh);
    apply(&mut old_rx, &mut rib, None);
    clean_end(&mut manager, 82);
    drop(old_rx);
    let (_new_tx, mut new_rx, _) = register(&mut manager, 182, false, false);
    apply(&mut new_rx, &mut rib, Some((Prefix::V4(rtbh), 0)));

    let carried = manager.helper_stale_exempt[&observer].keys.clone();
    let targets = std::collections::HashSet::from([peer_v4(WAITER)]);
    manager.flush_helper_stale_exempt_to(&std::collections::HashSet::new(), Some(&targets));
    assert_eq!(manager.helper_stale_exempt[&observer].keys, carried);
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
    }
    assert!(!manager.helper_stale_exempt.contains_key(&observer));
}
