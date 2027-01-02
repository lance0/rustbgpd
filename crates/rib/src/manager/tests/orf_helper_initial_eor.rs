//! A receiver whose ended session advertised Graceful Restart may still hold
//! our routes stale and deletes them at our next End-of-RIB (RFC 4724 §4.2);
//! a GR restarter completes its route selection there (§4.1). An ORF-gated
//! family's table waits for the peer's ROUTE-REFRESH (RFC 5291 §6), so its
//! initial End-of-RIB must follow that table, not precede it, with a bounded
//! fallback for a peer that never refreshes.

use std::collections::BTreeMap;

use super::selection_deferral_dirty_rtbh::private_policy;
use super::*;
use crate::manager::ORF_EOR_HOLD_CAP;
use crate::update::OutboundRouteUpdate;

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const OBSERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 82);
const WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 83);
const WAITER_SESSION: u64 = 83;

/// The peer's view: each key and whether it is stale from an ended session.
type PeerRib = BTreeMap<(Prefix, u32), bool>;

/// The Graceful Restart capability a session's OPEN carried.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Open {
    NoGr,
    /// A capability listing no family: the peer retains our routes only.
    HelperOnly,
    /// A capability listing the family; the session's end is GR retention.
    Gr {
        restarting: bool,
    },
}

fn host() -> (Ipv4Prefix, (Prefix, u32)) {
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
    (prefix, (Prefix::V4(prefix), 0))
}

fn manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(16);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

/// A manager inside a startup selection hold on the family, with its waiter
/// and the sender of its primary queue.
fn held_manager() -> (
    RibManager,
    mpsc::Receiver<OutboundRouteUpdate>,
    mpsc::Sender<RibUpdate>,
) {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(600),
            waiters: vec![SelectionDeferralWaiterConfig {
                peer: peer_v4(WAITER).into(),
                families: vec![FAMILY],
            }],
        });
    let waiter =
        super::selection_deferral_dirty_rtbh::connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_convergence_held(FAMILY));
    (manager, waiter, tx)
}

fn context(session_id: u64, open: Open) -> RibUpdate {
    context_of(OBSERVER, session_id, open)
}

fn context_of(address: Ipv4Addr, session_id: u64, open: Open) -> RibUpdate {
    RibUpdate::SetPeerGracefulRestartContext {
        peer: peer_v4(address),
        session_id,
        peer_restart_state: matches!(open, Open::Gr { restarting: true }),
        peer_gr_helper: open != Open::NoGr,
        peer_restart_time: 120,
        peer_gr_families: if matches!(open, Open::Gr { .. }) {
            preserved([FAMILY])
        } else {
            vec![]
        },
        peer_enhanced_refresh: true,
        peer_llgr_families: vec![],
        local_llgr_stale_time: 0,
    }
}

/// An ORF-receive `PeerUp` on `tx`.
fn peer_up(session_id: u64, tx: mpsc::Sender<OutboundRouteUpdate>) -> RibUpdate {
    peer_up_of(OBSERVER, session_id, tx)
}

fn peer_up_of(
    address: Ipv4Addr,
    session_id: u64,
    tx: mpsc::Sender<OutboundRouteUpdate>,
) -> RibUpdate {
    let mut up = super::lifecycle::test_peer_up(peer_v4(address), session_id, tx);
    if let RibUpdate::PeerUp {
        sendable_families,
        export_policy,
        negotiated_orf_recv,
        ..
    } = &mut up
    {
        *sendable_families = vec![FAMILY];
        *export_policy = Some(private_policy(None));
        *negotiated_orf_recv = vec![FAMILY];
    }
    up
}

fn register(
    manager: &mut RibManager,
    session_id: u64,
    open: Open,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    register_of(manager, OBSERVER, session_id, open, 64).1
}

fn register_of(
    manager: &mut RibManager,
    address: Ipv4Addr,
    session_id: u64,
    open: Open,
    capacity: usize,
) -> (
    mpsc::Sender<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
) {
    let (tx, rx) = mpsc::channel(capacity);
    manager.handle_update(context_of(address, session_id, open));
    manager.handle_update(peer_up_of(address, session_id, tx.clone()));
    (tx, rx)
}

fn inject_host(manager: &mut RibManager) {
    let mut route = make_route(host().0, Ipv4Addr::new(192, 0, 2, 81));
    set_peer(&mut route, crate::PeerId::LOCAL);
    route.origin_type = crate::route::RouteOrigin::Local;
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    result.try_recv().unwrap().unwrap();
}

/// The peer's permit-all Address Prefix ORF, which lifts the initial gate.
fn permit_all_orf(manager: &mut RibManager, session_id: u64) {
    permit_all_orf_of(manager, OBSERVER, session_id);
}

fn permit_all_orf_of(manager: &mut RibManager, address: Ipv4Addr, session_id: u64) {
    permit_all_orf_to(manager, peer_v4(address), session_id);
}

fn permit_all_orf_to(manager: &mut RibManager, peer: PeerId, session_id: u64) {
    use rustbgpd_wire::{AddressPrefixOrf, OrfAction, OrfMatch, WhenToRefresh};
    let (reply, mut response) = oneshot::channel();
    manager.handle_update(RibUpdate::PeerOrfUpdate {
        peer,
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

/// The peer's plain ROUTE-REFRESH, which also lifts the gate.
fn refresh(manager: &mut RibManager, session_id: u64) {
    refresh_of(manager, OBSERVER, session_id);
}

fn refresh_of(manager: &mut RibManager, address: Ipv4Addr, session_id: u64) {
    manager.handle_update(RibUpdate::RouteRefreshRequest {
        queued: Arc::default(),
        peer: peer_v4(address),
        session_id,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
}

/// Applies every queued update as a GR helper does: `table` for an update
/// announcing the host route, then `eor` for one carrying the family's
/// End-of-RIB, which drops every row still stale.
fn apply(rx: &mut mpsc::Receiver<OutboundRouteUpdate>, rib: &mut PeerRib) -> Vec<&'static str> {
    let mut seen = Vec::new();
    while let Ok(update) = rx.try_recv().map(delivered) {
        for key in update.unicast_withdrawals() {
            rib.remove(key);
        }
        for route in update.announce.iter() {
            rib.insert((route.prefix, route.path_id), false);
        }
        if update
            .announce
            .iter()
            .any(|route| route.prefix == host().1.0)
        {
            seen.push("table");
        }
        if update.end_of_rib.contains(&FAMILY) {
            rib.retain(|_, stale| !*stale);
            seen.push("eor");
        }
    }
    seen
}

/// The host route is on the peer when its session with `old` ends: a GR
/// retention end for `Open::Gr` (the peer becomes a restarter), otherwise
/// `PeerDown`. The peer keeps our routes stale unless `old` is `NoGr`. A new
/// ORF-gated session registers (restarting after a GR end, helper-only
/// otherwise). Returns its receiver and the peer's RIB.
fn flapped(manager: &mut RibManager, old: Open) -> (mpsc::Receiver<OutboundRouteUpdate>, PeerRib) {
    let (_tx, rx, rib) = flapped_of(manager, OBSERVER, old, 64);
    (rx, rib)
}

/// [`flapped`] for the peer at `address`, whose new session's channel holds
/// `capacity` updates. Also returns that channel's sender. The host route is
/// injected once, on the first call.
fn flapped_of(
    manager: &mut RibManager,
    address: Ipv4Addr,
    old: Open,
    capacity: usize,
) -> (
    mpsc::Sender<OutboundRouteUpdate>,
    mpsc::Receiver<OutboundRouteUpdate>,
    PeerRib,
) {
    let (_old_tx, mut old_rx) = register_of(manager, address, 82, old, 64);
    permit_all_orf_of(manager, address, 82);
    if manager.loc_rib.get(&host().1.0).is_none() {
        inject_host(manager);
    }
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib);
    assert_eq!(
        rib.get(&host().1),
        Some(&false),
        "the host route reached the peer"
    );
    let peer = peer_v4(address);
    let new = if matches!(old, Open::Gr { .. }) {
        manager.handle_update(RibUpdate::PeerGracefulRestart {
            peer,
            session_id: 82,
            restart_time: 120,
            stale_routes_time: 360,
            gr_families: vec![FAMILY],
            peer_notification_gr: false,
            peer_llgr_capable: false,
            peer_llgr_families: vec![],
            llgr_stale_time: 0,
        });
        Open::Gr { restarting: true }
    } else {
        manager.handle_update(RibUpdate::PeerDown {
            peer,
            session_id: 82,
        });
        Open::HelperOnly
    };
    drop(old_rx);
    drain_source_departure(manager);
    if old == Open::NoGr {
        rib.clear();
    } else {
        for stale in rib.values_mut() {
            *stale = true;
        }
    }
    let (new_tx, new_rx) = register_of(manager, address, 182, new, capacity);
    assert_eq!(
        manager.gr_peers.contains_key(&peer),
        matches!(old, Open::Gr { .. })
    );
    (new_tx, new_rx, rib)
}

/// The ticket's shape. Red proof: keying the deferral on `gr_peers` alone
/// sends the initial End-of-RIB first and the helper drops the host route.
#[test]
fn stale_holding_helper_gets_its_orf_table_before_the_initial_eor() {
    let mut manager = manager();
    let (mut rx, mut rib) = flapped(&mut manager, Open::HelperOnly);
    assert_eq!(apply(&mut rx, &mut rib), Vec::<&str>::new());
    assert_eq!(
        rib.get(&host().1),
        Some(&true),
        "the helper still holds it stale"
    );
    permit_all_orf(&mut manager, 182);
    manager.distribute_resync_request();
    assert_eq!(apply(&mut rx, &mut rib), vec!["table", "eor"]);
    assert_eq!(
        rib.get(&host().1),
        Some(&false),
        "re-announced, never swept"
    );
}

/// T8. The helper's first ROUTE-REFRESH unlocks its ORF table, which goes
/// out before the held initial End-of-RIB, merged into the initial epoch:
/// no BoRR/EoRR. The answer is a whole-table operation, so it goes even
/// with the peer's ordinary credit spent. Red if the answer needed credit
/// (or were deferred behind the initial `EoR`): the `EoR` is held for good or
/// sent without the table.
#[test]
fn first_refresh_of_an_orf_helper_sends_its_table_before_the_eor_without_credit() {
    for spent in [false, true] {
        let mut manager = manager();
        let (mut rx, mut rib) = flapped(&mut manager, Open::HelperOnly);
        assert_eq!(apply(&mut rx, &mut rib), Vec::<&str>::new());
        if spent {
            manager.outbound_row_credit_override = Some(0);
        }
        refresh(&mut manager, 182);
        let updates: Vec<_> = std::iter::from_fn(|| rx.try_recv().ok().map(delivered)).collect();
        assert!(
            updates
                .iter()
                .all(|update| update.refresh_markers.is_empty()),
            "spent={spent}: no BoRR before the initial EoR"
        );
        let (sender, mut queued) = mpsc::channel(updates.len().max(1));
        for update in updates {
            sender.try_send(update).unwrap();
        }
        assert_eq!(
            apply(&mut queued, &mut rib),
            vec!["table", "eor"],
            "spent={spent}"
        );
        assert_eq!(rib.get(&host().1), Some(&false), "spent={spent}");
        assert!(!manager.dirty_peers.contains(&peer_v4(OBSERVER)));
    }
}

/// A peer that never refreshes still gets the End-of-RIB at the cap, and
/// not before it; a later ROUTE-REFRESH still gets the table.
async fn assert_eor_at_the_cap(old: Open) {
    let mut manager = manager();
    let (mut rx, mut rib) = flapped(&mut manager, old);
    let registered = tokio::time::Instant::now();
    assert_eq!(apply(&mut rx, &mut rib), Vec::<&str>::new());
    let deadline = manager
        .next_eor_hold_deadline()
        .expect("the hold arms a timer");
    assert_eq!(deadline, registered + ORF_EOR_HOLD_CAP);
    tokio::time::advance(ORF_EOR_HOLD_CAP.saturating_sub(Duration::from_secs(1))).await;
    manager.expire_eor_holds(tokio::time::Instant::now());
    assert_eq!(
        apply(&mut rx, &mut rib),
        Vec::<&str>::new(),
        "nothing before the cap"
    );
    tokio::time::advance(Duration::from_secs(1)).await;
    manager.expire_eor_holds(deadline);
    assert_eq!(apply(&mut rx, &mut rib), vec!["eor"]);
    assert!(rib.is_empty(), "the peer deletes what we never re-sent");
    assert_eq!(manager.next_eor_hold_deadline(), None);
    permit_all_orf(&mut manager, 182);
    manager.distribute_resync_request();
    assert_eq!(apply(&mut rx, &mut rib).first(), Some(&"table"));
    assert_eq!(rib.get(&host().1), Some(&false));
}

/// Red proof: dropping the hold's expiry leaves the helper waiting.
#[tokio::test(start_paused = true)]
async fn never_refreshing_helper_gets_the_eor_at_the_cap() {
    assert_eor_at_the_cap(Open::HelperOnly).await;
}

/// A GR restarter's ended session always carried GR, so its ORF-gated
/// End-of-RIB has the same cap; its own selection deferral timer would bound
/// the wait anyway (RFC 4724 §4.1). Red proof: as for the helper.
#[tokio::test(start_paused = true)]
async fn never_refreshing_restarter_gets_the_eor_at_the_cap() {
    assert_eor_at_the_cap(Open::Gr { restarting: false }).await;
}

/// A receiver whose ended session had no GR capability dropped our routes,
/// whatever its new OPEN says: it keeps today's immediate honest-empty
/// End-of-RIB. Red proof: recording every ended session as stale-holding
/// defers it.
#[test]
fn non_helper_reconnect_keeps_the_immediate_orf_eor() {
    let mut manager = manager();
    let (mut rx, mut rib) = flapped(&mut manager, Open::NoGr);
    assert_eq!(apply(&mut rx, &mut rib), vec!["eor"]);
    assert_eq!(manager.next_eor_hold_deadline(), None);
}

/// Refusing the first IMMEDIATE changes neither the family's outbound table
/// nor when the peer gets its initial End-of-RIB.
#[tokio::test(start_paused = true)]
async fn first_immediate_capacity_refusal_keeps_the_gate_and_initial_eor_schedule() {
    for old in [Open::NoGr, Open::HelperOnly, Open::Gr { restarting: false }] {
        let mut manager = manager();
        let (mut out_rx, mut rib) = flapped(&mut manager, old);
        let peer = peer_v4(OBSERVER);
        let ordinary = old == Open::NoGr;
        let expected: &[&str] = if ordinary { &["eor"] } else { &[] };
        assert_eq!(apply(&mut out_rx, &mut rib), expected, "at PeerUp");

        super::orf::refuse_first_immediate(&mut manager, peer, 182);
        manager.distribute_resync_request();
        assert!(queued(&manager.peer_orf_pending, peer));
        assert!(matches!(
            out_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));

        tokio::time::advance(ORF_EOR_HOLD_CAP.saturating_sub(Duration::from_millis(1))).await;
        manager.expire_eor_holds(tokio::time::Instant::now());
        assert!(matches!(
            out_rx.try_recv(),
            Err(mpsc::error::TryRecvError::Empty)
        ));
        tokio::time::advance(Duration::from_millis(1)).await;
        manager.expire_eor_holds(tokio::time::Instant::now());
        let expected: &[&str] = if ordinary { &[] } else { &["eor"] };
        assert_eq!(apply(&mut out_rx, &mut rib), expected, "at the cap");
        assert!(rib.is_empty());
        assert_eq!(manager.next_eor_hold_deadline(), None);
        assert!(queued(&manager.peer_orf_pending, peer));
    }
}

/// The held End-of-RIB and its timer belong to the session: a session end
/// drops both, so no cap fires into the next session, and a peer delete
/// forgets that the peer may hold our routes. Red proof: keeping the hold
/// across `clear_outbound_peer_state` leaves its deadline armed.
#[tokio::test(start_paused = true)]
async fn session_end_and_delete_drop_the_held_eor() {
    let mut manager = manager();
    let (rx, _rib) = flapped(&mut manager, Open::HelperOnly);
    let peer = peer_v4(OBSERVER);
    assert!(!manager.eor_behind_orf_table(peer).is_empty());
    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 182,
    });
    drop(rx);
    assert!(manager.eor_behind_orf_table(peer).is_empty());
    assert_eq!(manager.next_eor_hold_deadline(), None);
    // The ended session was a helper too, so the next one would hold.
    assert!(manager.peer_may_hold_stale.contains(&peer));
    manager.handle_update(RibUpdate::PeerDeleted {
        peer,
        label: None,
        keep_series: false,
    });
    assert!(!manager.peer_may_hold_stale.contains(&peer));
    let mut rx = register(&mut manager, 282, Open::HelperOnly);
    assert_eq!(apply(&mut rx, &mut PeerRib::new()), vec!["eor"]);
}

/// An interface-only neighbor's retired binding keeps its handle
/// (`keep_series`), and a rebind to the same endpoint is the same speaker,
/// which may still hold our routes stale: its reconnect's ORF-gated
/// End-of-RIB still waits for the table. Red proof: forgetting the
/// stale-holder state on every deletion sends the End-of-RIB first, and the
/// peer drops the host route.
#[test]
fn retired_binding_rebound_to_its_endpoint_keeps_the_held_eor() {
    let endpoint = || crate::PeerEndpoint::new(IpAddr::V4(OBSERVER), None, None);
    let peer = PeerId::allocate(endpoint());
    let on = |mut update: RibUpdate| {
        match &mut update {
            RibUpdate::SetPeerGracefulRestartContext { peer: target, .. }
            | RibUpdate::PeerUp { peer: target, .. } => *target = peer,
            _ => unreachable!("a session update"),
        }
        update
    };
    let mut manager = manager();
    let (old_tx, mut old_rx) = mpsc::channel(64);
    manager.handle_update(on(context(82, Open::HelperOnly)));
    manager.handle_update(on(peer_up(82, old_tx)));
    permit_all_orf_to(&mut manager, peer, 82);
    inject_host(&mut manager);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib);
    assert_eq!(rib.get(&host().1), Some(&false));
    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 82,
    });
    for stale in rib.values_mut() {
        *stale = true;
    }

    manager.handle_update(RibUpdate::PeerDeleted {
        peer,
        label: None,
        keep_series: true,
    });
    manager.handle_update(RibUpdate::RebindPeer {
        peer,
        endpoint: endpoint(),
    });
    let (tx, mut rx) = mpsc::channel(64);
    manager.handle_update(on(context(182, Open::HelperOnly)));
    manager.handle_update(on(peer_up(182, tx)));
    assert_eq!(apply(&mut rx, &mut rib), Vec::<&str>::new());
    permit_all_orf_to(&mut manager, peer, 182);
    manager.distribute_resync_request();
    assert_eq!(apply(&mut rx, &mut rib), vec!["table", "eor"]);
    assert_eq!(
        rib.get(&host().1),
        Some(&false),
        "re-announced, never swept"
    );
}

/// Inside our startup selection hold the peer's refresh is deferred, and
/// the cap passes before release. Whether the refresh came before or after
/// the cap, release sends the table before the End-of-RIB, so the peer
/// never drops the stale host route.
async fn assert_held_refresh_keeps_table_first(old: Open, refresh_before_cap: bool) {
    let (mut manager, _waiter, _tx) = held_manager();
    let (mut rx, mut rib) = flapped(&mut manager, old);
    let peer = peer_v4(OBSERVER);
    assert!(manager.eor_behind_orf_table(peer).contains(&FAMILY));
    if refresh_before_cap {
        refresh(&mut manager, 182);
    }
    tokio::time::advance(ORF_EOR_HOLD_CAP).await;
    manager.expire_eor_holds(tokio::time::Instant::now());
    if !refresh_before_cap {
        refresh(&mut manager, 182);
    }
    assert_eq!(
        apply(&mut rx, &mut rib),
        Vec::<&str>::new(),
        "nothing before release"
    );
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: WAITER_SESSION,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    drain_unicast_release(&mut manager);
    assert!(!manager.selection_convergence_held(FAMILY));
    manager.resync_dirty_peers_bounded();
    assert_eq!(apply(&mut rx, &mut rib), vec!["table", "eor"]);
    assert_eq!(rib.get(&host().1), Some(&false));
}

/// The control: no stale retention, no cap; the hold alone orders them.
#[tokio::test(start_paused = true)]
async fn held_refresh_without_retention_keeps_table_first() {
    assert_held_refresh_keeps_table_first(Open::NoGr, true).await;
}

/// Red proof: a cap that releases every deferred marker, including one
/// whose refresh the hold queued, sends `["eor", "table"]`.
#[tokio::test(start_paused = true)]
async fn helper_refresh_queued_before_the_cap_keeps_table_first() {
    assert_held_refresh_keeps_table_first(Open::HelperOnly, true).await;
}

/// Red proof: as above.
#[tokio::test(start_paused = true)]
async fn restarter_refresh_queued_before_the_cap_keeps_table_first() {
    assert_held_refresh_keeps_table_first(Open::Gr { restarting: false }, true).await;
}

/// Red proof: without the deferred refresh reclaiming the marker the cap
/// released into the hold, release sends `["eor", "table"]`.
#[tokio::test(start_paused = true)]
async fn helper_refresh_after_the_cap_keeps_table_first() {
    assert_held_refresh_keeps_table_first(Open::HelperOnly, false).await;
}

/// Red proof: as above.
#[tokio::test(start_paused = true)]
async fn restarter_refresh_after_the_cap_keeps_table_first() {
    assert_held_refresh_keeps_table_first(Open::Gr { restarting: false }, false).await;
}

/// A replacement `PeerUp` that supersedes a registration still waiting in
/// `pending_initial_registrations` records that superseded session's GR
/// capability too, so the replacement's End-of-RIB follows its table. Red
/// proof: carrying only an installed outbound session id loses the flag,
/// and the replacement sends the End-of-RIB first.
#[tokio::test]
async fn replacement_of_a_deferred_registration_keeps_the_hold() {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    inject_host(&mut manager);
    manager.initial_dump_defer_min_routes = 0;
    let (old_tx, _old_rx) = mpsc::channel(16);
    let (new_tx, mut new_rx) = mpsc::channel(16);
    for update in [
        context(82, Open::HelperOnly),
        peer_up(82, old_tx),
        context(182, Open::HelperOnly),
        peer_up(182, new_tx),
    ] {
        tx.try_send(update).unwrap();
    }
    let peer = peer_v4(OBSERVER);
    for _ in 0..32 {
        let current = manager
            .live_sessions
            .get(&peer)
            .and_then(|sessions| sessions.last())
            .map(|record| record.session_id);
        if current == Some(182) {
            break;
        }
        assert!(manager.drain_ready_updates().await);
    }
    assert!(manager.pending_initial_registrations.contains(&peer));
    assert!(manager.orf_eor_hold.contains_key(&peer));
    while !manager.pending_initial_registrations.is_empty() {
        manager.advance_pending_initial_registration();
    }
    let mut rib = PeerRib::new();
    assert_eq!(apply(&mut new_rx, &mut rib), Vec::<&str>::new());
    permit_all_orf(&mut manager, 182);
    manager.distribute_resync_request();
    assert_eq!(apply(&mut new_rx, &mut rib), vec!["table", "eor"]);
}

fn fill(tx: &mpsc::Sender<OutboundRouteUpdate>) {
    while tx.try_send(OutboundRouteUpdate::default()).is_ok() {}
}

fn queued(map: &HashMap<PeerId, HashSet<(Afi, Safi)>>, peer: PeerId) -> bool {
    map.get(&peer)
        .is_some_and(|families| families.contains(&FAMILY))
}

/// The refresh's response is refused by a full writer after it lifted the
/// gate, then the cap passes: the resync tick's retry of the owed response
/// sends the table and one End-of-RIB after it. The refused response is
/// refresh-only debt, so the peer is not dirty. Red proof: dropping both
/// the `pending_refresh` and the gate-lifted clause from the cap's
/// partition sends `["table", "eor", "table", "eor"]`; either clause alone
/// keeps one.
#[tokio::test(start_paused = true)]
async fn refused_refresh_across_the_cap_sends_one_eor_after_the_table() {
    let mut manager = manager();
    let peer = peer_v4(OBSERVER);
    let (tx, mut rx, mut rib) = flapped_of(&mut manager, OBSERVER, Open::HelperOnly, 4);
    assert_eq!(apply(&mut rx, &mut rib), Vec::<&str>::new());
    fill(&tx);
    refresh(&mut manager, 182);
    assert!(!manager.dirty_peers.contains(&peer));
    assert!(queued(&manager.pending_refresh, peer));
    assert!(!queued(&manager.peer_orf_pending, peer), "the gate lifted");
    assert!(manager.eor_behind_orf_table(peer).contains(&FAMILY));
    tokio::time::advance(ORF_EOR_HOLD_CAP).await;
    manager.expire_eor_holds(tokio::time::Instant::now());
    let mut seen = apply(&mut rx, &mut rib);
    manager.resync_dirty_peers_bounded();
    seen.extend(apply(&mut rx, &mut rib));
    assert_eq!(seen.first(), Some(&"table"), "{seen:?}");
    assert_eq!(seen.iter().filter(|&&s| s == "eor").count(), 1, "{seen:?}");
    assert_eq!(rib.get(&host().1), Some(&false));
}

/// The refresh is deferred behind our selection hold, and the peer is dirty
/// at release, which turns the refresh into a `pending_refresh` retry with
/// the gate still up; the cap then passes before the resync. Red proof:
/// releasing a `pending_refresh` family at the cap sends
/// `["eor", "table", "eor"]`.
#[tokio::test(start_paused = true)]
async fn dirty_at_release_then_cap_keeps_table_first() {
    let (mut manager, _waiter, _tx) = held_manager();
    let peer = peer_v4(OBSERVER);
    let (tx, mut rx, mut rib) = flapped_of(&mut manager, OBSERVER, Open::HelperOnly, 4);
    assert!(manager.eor_behind_orf_table(peer).contains(&FAMILY));
    refresh(&mut manager, 182);
    assert!(
        manager
            .selection_deferred_refresh
            .get(&FAMILY)
            .is_some_and(|peers| peers.contains(&peer))
    );
    fill(&tx);
    manager.mark_outbound_dirty(peer);
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: WAITER_SESSION,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    assert!(!manager.selection_convergence_held(FAMILY));
    assert!(manager.dirty_peers.contains(&peer));
    assert!(queued(&manager.pending_refresh, peer));
    assert!(
        queued(&manager.peer_orf_pending, peer),
        "the gate is still up"
    );
    tokio::time::advance(ORF_EOR_HOLD_CAP).await;
    manager.expire_eor_holds(tokio::time::Instant::now());
    let mut seen = apply(&mut rx, &mut rib);
    manager.distribute_resync_request();
    seen.extend(apply(&mut rx, &mut rib));
    assert_eq!(seen, vec!["table", "eor"]);
    assert_eq!(rib.get(&host().1), Some(&false));
}

/// The shared timer fires late for the earlier of two caps, past the later
/// one, while the later peer's ROUTE-REFRESH is still queued: only the due
/// cap expires, so the queued refresh drains before the later cap and its
/// table precedes its End-of-RIB. Red proof: expiring every cap up to
/// `now` sends the later peer's End-of-RIB at the earlier cap.
#[tokio::test(start_paused = true)]
async fn a_later_cap_waits_for_its_own_turn() {
    const LATER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 84);
    let mut manager = manager();
    let (_tx, mut rx, mut rib) = flapped_of(&mut manager, OBSERVER, Open::HelperOnly, 64);
    let first = manager.next_eor_hold_deadline().expect("the first cap");
    tokio::time::advance(Duration::from_secs(10)).await;
    let (_later_tx, mut later_rx, mut later_rib) =
        flapped_of(&mut manager, LATER, Open::HelperOnly, 64);
    assert_eq!(apply(&mut later_rx, &mut later_rib), Vec::<&str>::new());
    tokio::time::advance(ORF_EOR_HOLD_CAP).await;
    manager.expire_eor_holds(first);
    assert_eq!(apply(&mut rx, &mut rib), vec!["eor"]);
    assert_eq!(
        apply(&mut later_rx, &mut later_rib),
        Vec::<&str>::new(),
        "the later cap waits for its own turn"
    );
    refresh_of(&mut manager, LATER, 182);
    let second = manager.next_eor_hold_deadline().expect("the later cap");
    manager.expire_eor_holds(second);
    assert_eq!(apply(&mut later_rx, &mut later_rib), vec!["table", "eor"]);
    assert_eq!(later_rib.get(&host().1), Some(&false));
}

/// A GR restarter whose registration waits in
/// `pending_initial_registrations` past the cap: the cap has nothing to
/// release yet, and the later initial dump sends the End-of-RIB at once
/// instead of holding it with no timer left. Red proof: a predicate that
/// ignores the passed cap holds it through `gr_peers` alone.
#[tokio::test(start_paused = true)]
async fn registration_deferred_past_the_cap_sends_the_eor() {
    let (tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
    let peer = peer_v4(OBSERVER);
    let mut old_rx = register(&mut manager, 82, Open::Gr { restarting: false });
    permit_all_orf(&mut manager, 82);
    inject_host(&mut manager);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib);
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer,
        session_id: 82,
        restart_time: 120,
        stale_routes_time: 360,
        gr_families: vec![FAMILY],
        peer_notification_gr: false,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    });
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }
    manager.initial_dump_defer_min_routes = 0;
    let (new_tx, mut new_rx) = mpsc::channel(16);
    for update in [
        context(182, Open::Gr { restarting: true }),
        peer_up(182, new_tx),
        // Queued work behind the PeerUp defers its registration.
        context(999, Open::NoGr),
    ] {
        tx.try_send(update).unwrap();
    }
    while manager.drain_ready_updates().await {}
    assert!(manager.pending_initial_registrations.contains(&peer));
    assert!(manager.gr_peers.contains_key(&peer));
    tokio::time::advance(ORF_EOR_HOLD_CAP).await;
    manager.expire_eor_holds(tokio::time::Instant::now());
    assert_eq!(manager.next_eor_hold_deadline(), None);
    while !manager.pending_initial_registrations.is_empty() {
        manager.advance_pending_initial_registration();
    }
    assert_eq!(apply(&mut new_rx, &mut rib), vec!["eor"]);
}

/// Releases the startup selection hold through its waiter's End-of-RIB.
fn release_hold(manager: &mut RibManager) {
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: WAITER_SESSION,
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    assert!(!manager.selection_convergence_held(FAMILY));
    manager.distribute_resync_request();
}

/// An ORF peer with no stale retention whose initial dump falls inside our
/// startup selection hold: its marker waits for the gated table, bounded by
/// the cap, so a peer that never refreshes still gets it when the hold
/// ends. Red proof: recording that marker without arming the cap leaves it
/// waiting for a refresh that never comes.
#[tokio::test(start_paused = true)]
async fn held_marker_of_a_non_retaining_peer_has_the_cap() {
    let (mut manager, _waiter, _tx) = held_manager();
    inject_host(&mut manager);
    let mut rx = register(&mut manager, 182, Open::NoGr);
    let mut rib = PeerRib::new();
    assert_eq!(apply(&mut rx, &mut rib), Vec::<&str>::new());
    tokio::time::advance(ORF_EOR_HOLD_CAP).await;
    manager.expire_eor_holds(tokio::time::Instant::now());
    assert_eq!(
        apply(&mut rx, &mut rib),
        Vec::<&str>::new(),
        "the selection hold still holds it"
    );
    release_hold(&mut manager);
    assert_eq!(apply(&mut rx, &mut rib), vec!["eor"]);
}

/// After the cap the release can send an empty marker. Refusal by a full
/// writer keeps that authorized marker runnable even without a peer refresh.
#[tokio::test(start_paused = true)]
async fn capped_orf_marker_refused_at_release_retries_without_a_refresh() {
    let (mut manager, _waiter, _tx) = held_manager();
    let peer = peer_v4(OBSERVER);
    let mut rx = register(&mut manager, 182, Open::NoGr);
    let mut rib = PeerRib::new();
    let writer = manager.outbound_peers[&peer].clone();
    let occupied: Vec<_> = std::iter::from_fn(|| writer.clone().try_reserve_owned().ok()).collect();
    tokio::time::advance(ORF_EOR_HOLD_CAP).await;
    manager.expire_eor_holds(tokio::time::Instant::now());
    release_hold(&mut manager);
    assert!(manager.eor.owes(peer, FAMILY));
    assert_eq!(apply(&mut rx, &mut rib), [] as [&str; 0]);
    drop(occupied);
    let builds = manager.adj_rib_out_commit_stats.resync_builds;
    manager.resync_dirty_peers_bounded();
    assert_eq!(apply(&mut rx, &mut rib), vec!["eor"]);
    assert_eq!(manager.adj_rib_out_commit_stats.resync_builds, builds);
}

/// A stale-holding peer's registration waits past its cap and then dumps
/// inside our selection hold: the selection-held marker is not recorded for
/// a table after the cap, so it goes out when the hold ends. Red proof:
/// owing it behind the ORF table regardless of the cap leaves it with
/// no timer.
#[tokio::test(start_paused = true)]
async fn selection_held_marker_after_the_cap_goes_out_at_release() {
    let (mut manager, _waiter, tx) = held_manager();
    let peer = peer_v4(OBSERVER);
    let _old_rx = register(&mut manager, 82, Open::HelperOnly);
    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 82,
    });
    manager.initial_dump_defer_min_routes = 0;
    let (new_tx, mut rx) = mpsc::channel(16);
    for update in [
        context(182, Open::HelperOnly),
        peer_up(182, new_tx),
        // Queued work behind the PeerUp defers its registration.
        context(999, Open::NoGr),
    ] {
        tx.try_send(update).unwrap();
    }
    while manager.drain_ready_updates().await {}
    assert!(manager.pending_initial_registrations.contains(&peer));
    tokio::time::advance(ORF_EOR_HOLD_CAP).await;
    manager.expire_eor_holds(tokio::time::Instant::now());
    while !manager.pending_initial_registrations.is_empty() {
        manager.advance_pending_initial_registration();
    }
    let mut rib = PeerRib::new();
    assert_eq!(apply(&mut rx, &mut rib), Vec::<&str>::new());
    release_hold(&mut manager);
    assert_eq!(apply(&mut rx, &mut rib), vec!["eor"]);
}

/// A gated family the session withheld at registration (as the transport
/// stages it) and unlocks after the cap, while our selection hold still
/// holds its marker: the marker is not recorded for a table, so it goes out
/// when the hold ends. Red proof: the unlock's held branch recording it into
/// behind the ORF table regardless of the cap leaves it with no timer.
#[tokio::test(start_paused = true)]
async fn unlock_after_the_cap_under_a_hold_goes_out_at_release() {
    let (mut manager, _waiter, _tx) = held_manager();
    let peer = peer_v4(OBSERVER);
    let _old_rx = register(&mut manager, 82, Open::HelperOnly);
    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 82,
    });
    let (tx, mut rx) = mpsc::channel(16);
    manager.handle_update(context(182, Open::HelperOnly));
    manager.handle_update(RibUpdate::SetPeerWithheldFamilies {
        peer,
        session_id: 182,
        families: vec![(
            FAMILY,
            crate::update::ExactExportErrorCode::Ipv4RequiresExtendedNextHop,
        )],
    });
    // The transport's `PeerUp` lists only the families it can export.
    let mut up = peer_up(182, tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        sendable_families.retain(|family| *family != FAMILY);
    }
    manager.handle_update(up);
    tokio::time::advance(ORF_EOR_HOLD_CAP).await;
    manager.expire_eor_holds(tokio::time::Instant::now());
    assert!(manager.orf_eor_cap_passed.contains(&peer));
    manager.handle_update(RibUpdate::PeerFamilySendable {
        peer,
        session_id: 182,
        family: FAMILY,
        add_path_send_limit: None,
    });
    let mut rib = PeerRib::new();
    assert_eq!(apply(&mut rx, &mut rib), Vec::<&str>::new());
    release_hold(&mut manager);
    assert_eq!(apply(&mut rx, &mut rib), vec!["eor"]);
}

/// The transport's per-session outbound channel capacity.
const SESSION_CHANNEL: usize = 4096;

fn local(mut route: Route) -> Route {
    set_peer(&mut route, crate::PeerId::LOCAL);
    route.origin_type = crate::route::RouteOrigin::Local;
    route
}

fn inject(manager: &mut RibManager, route: Route) {
    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::InjectRoute { route, reply });
    while manager.process_next_route_chunk() {}
    result.try_recv().unwrap().unwrap();
}

fn withdraw_injected(manager: &mut RibManager, prefix: Prefix) {
    let (reply, mut removed) = oneshot::channel();
    manager.handle_update(RibUpdate::WithdrawInjected {
        prefix,
        path_id: 0,
        allow_missing: false,
        owner: String::new(),
        override_owner: false,
        reply,
    });
    while manager.process_next_route_chunk() {}
    assert!(removed.try_recv().unwrap().unwrap().removed);
}

/// An IPv4 + IPv6 helper-only session of the observer on a `capacity` channel.
fn register_dual_stack(
    manager: &mut RibManager,
    session_id: u64,
    capacity: usize,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (tx, rx) = mpsc::channel(capacity);
    manager.handle_update(context(session_id, Open::HelperOnly));
    let mut up = peer_up(session_id, tx);
    if let RibUpdate::PeerUp {
        sendable_families, ..
    } = &mut up
    {
        sendable_families.push((Afi::Ipv6, Safi::Unicast));
    }
    manager.handle_update(up);
    rx
}

/// A GR helper reconnects at the transport's channel capacity, holding our
/// host route stale; its ORF-gated IPv4 End-of-RIB waits for its first
/// ROUTE-REFRESH. It reads its initial IPv6 End-of-RIB, then stops reading
/// while one IPv6 route flaps until the channel is full and the session goes
/// dirty with nothing advertised. Its IPv4 refresh is refused and owed, the
/// host route is withdrawn, and the receiver drains. The dirty resync then
/// finds an empty export view; it must still answer the refresh, whose
/// End-of-RIB lets the helper delete the stale host route (RFC 4724 §4.2).
/// Red proof: without the flush and retry on the empty-view exit the refresh
/// is dropped, no End-of-RIB comes (not even at the hold's cap), and the
/// helper keeps the route.
#[tokio::test(start_paused = true)]
async fn empty_view_resync_answers_the_owed_refresh_and_its_held_eor() {
    let mut manager = manager();
    // A full channel is the refusal under test: the default row credit,
    // whatever a credit sweep sets.
    manager.outbound_row_credit_override = None;
    let peer = peer_v4(OBSERVER);
    let mut old_rx = register_dual_stack(&mut manager, 82, 64);
    permit_all_orf(&mut manager, 82);
    inject_host(&mut manager);
    let mut rib = PeerRib::new();
    apply(&mut old_rx, &mut rib);
    assert_eq!(rib.get(&host().1), Some(&false));
    manager.handle_update(RibUpdate::PeerDown {
        peer,
        session_id: 82,
    });
    drop(old_rx);
    for stale in rib.values_mut() {
        *stale = true;
    }

    let mut rx = register_dual_stack(&mut manager, 182, SESSION_CHANNEL);
    assert_eq!(apply(&mut rx, &mut rib), Vec::<&str>::new());
    assert!(manager.eor_behind_orf_table(peer).contains(&FAMILY));
    let prefix = Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48);
    let route = local(crate::test_support::make_v6_route(
        prefix,
        "2001:db8::81".parse().unwrap(),
    ));
    let flapping = Prefix::V6(prefix);
    // Leave capacity for preflight; the final announce loses its slots
    // during staging and must take the empty-view dirty recovery path.
    for _ in 0..SESSION_CHANNEL / 2 - 1 {
        inject(&mut manager, route.clone());
        withdraw_injected(&mut manager, flapping);
    }
    assert_eq!(manager.outbound_peers[&peer].capacity(), 2);
    let fill = FillChannelOnSnapshot::install(&mut manager, peer);
    fill.arm();
    assert!(!manager.dirty_peers.contains(&peer));
    inject(&mut manager, route);
    fill.assert_full();
    assert!(manager.dirty_peers.contains(&peer), "the refused announce");
    withdraw_injected(&mut manager, flapping);
    refresh(&mut manager, 182);
    assert!(queued(&manager.pending_refresh, peer), "the refused answer");
    withdraw_injected(&mut manager, host().1.0);
    assert!(manager.loc_rib.is_empty());
    assert!(
        manager
            .adj_ribs_out
            .get(&peer)
            .is_none_or(AdjRibOut::is_empty),
        "nothing is advertised to the dirty session"
    );

    fill.release();
    let mut seen = apply(&mut rx, &mut rib);
    manager.resync_dirty_peers_bounded();
    seen.extend(apply(&mut rx, &mut rib));
    tokio::time::advance(ORF_EOR_HOLD_CAP).await;
    manager.expire_eor_holds(tokio::time::Instant::now());
    seen.extend(apply(&mut rx, &mut rib));
    assert!(!manager.dirty_peers.contains(&peer));
    assert_eq!(seen, vec!["eor"]);
    assert!(rib.is_empty(), "the helper deleted the stale host route");
}

mod planned_restart_first_session {
    use super::*;
    use crate::manager::eor_sources::EOR_SOURCE_RETURN_LIMIT as RETURN_LIMIT;

    const V4: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
    const V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
    const MARKER: Duration = Duration::from_secs(120);
    const SRC_ADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const HELPER_ADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 2);
    const OTHER_ADDR: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 3);

    fn waiter(peer: PeerId, families: &[(Afi, Safi)]) -> SelectionDeferralWaiterConfig {
        SelectionDeferralWaiterConfig {
            peer: peer.into(),
            families: families.to_vec(),
        }
    }

    fn planned_restart_manager(sources: Vec<SelectionDeferralWaiterConfig>) -> RibManager {
        let (_tx, rx) = mpsc::channel(64);
        let start = tokio::time::Instant::now();
        RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
            .with_selection_deferral(SelectionDeferralConfig {
                timeout: MARKER,
                waiters: sources.clone(),
            })
            .with_eor_source_wait(sources, start, start + MARKER)
    }

    fn connect_peer(
        manager: &mut RibManager,
        peer: PeerId,
        session_id: u64,
        families: &[(Afi, Safi)],
        orf_recv: &[(Afi, Safi)],
        gr_helper: bool,
        restarting: bool,
    ) -> mpsc::Receiver<OutboundRouteUpdate> {
        manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
            peer,
            session_id,
            peer_restart_state: restarting,
            peer_gr_helper: gr_helper,
            peer_restart_time: 120,
            peer_gr_families: if gr_helper {
                preserved(families.to_vec())
            } else {
                vec![]
            },
            peer_enhanced_refresh: true,
            peer_llgr_families: vec![],
            local_llgr_stale_time: 0,
        });
        let (outbound_tx, outbound_rx) = mpsc::channel(64);
        manager.handle_update(RibUpdate::PeerUp {
            supersedes: None,
            per_client_best: false,
            interpret_rfc1997: true,
            session_id,
            peer,
            peer_asn: 65001,
            peer_router_id: Ipv4Addr::UNSPECIFIED,
            outbound_tx,
            export_policy: None,
            sendable_families: families.to_vec(),
            is_ebgp: true,
            route_reflector_client: false,
            sole_neighbor: false,
            orr_vantage: None,
            add_path_send_families: vec![],
            negotiated_orf_recv: orf_recv.to_vec(),
            negotiated_llgr_families: vec![],
        });
        outbound_rx
    }

    fn announce_v4(manager: &mut RibManager, peer: PeerId, session_id: u64, octet: u8) -> Prefix {
        let pfx = Ipv4Prefix::new(Ipv4Addr::new(203, 0, octet, 0), 24);
        let mut route = make_route(pfx, SRC_ADDR);
        set_peer(&mut route, peer);
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id,
            peer,
            announced: vec![route],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(manager);
        Prefix::V4(pfx)
    }

    fn announce_v6(manager: &mut RibManager, peer: PeerId, session_id: u64) -> Prefix {
        let pfx = Ipv6Prefix::new("2001:db8:1::".parse().unwrap(), 48);
        let mut route = make_v6_route(pfx, "2001:db8::1".parse().unwrap());
        set_peer(&mut route, peer);
        manager.handle_update(RibUpdate::RoutesReceived {
            session_id,
            peer,
            announced: vec![route],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(manager);
        Prefix::V6(pfx)
    }

    fn send_eor(manager: &mut RibManager, peer: PeerId, session_id: u64, family: (Afi, Safi)) {
        manager.handle_update(RibUpdate::EndOfRib {
            peer,
            session_id,
            afi: family.0,
            safi: family.1,
        });
    }

    fn send_refresh(manager: &mut RibManager, peer: PeerId, session_id: u64, family: (Afi, Safi)) {
        manager.handle_update(RibUpdate::RouteRefreshRequest {
            peer,
            session_id,
            afi: family.0,
            safi: family.1,
            queued: Arc::default(),
        });
    }

    fn drain_markers(manager: &mut RibManager) {
        for _ in 0..64 {
            if !manager.marker_release_pending() {
                break;
            }
            manager.service_marker_release_backlog(crate::manager::RESYNC_PEERS_PER_TICK);
        }
        manager.assert_eor_settled();
    }

    fn collect(rx: &mut mpsc::Receiver<OutboundRouteUpdate>) -> (Vec<Prefix>, Vec<(Afi, Safi)>) {
        let mut prefixes = Vec::new();
        let mut eors = Vec::new();
        while let Ok(update) = rx.try_recv().map(delivered) {
            prefixes.extend(update.announce.iter().map(|r| r.prefix));
            eors.extend(update.end_of_rib);
        }
        (prefixes, eors)
    }

    /// Original red probe: `src` finishes first and releases selection deferral;
    /// `helper` connects on its first post-restart session with ORF, sends its
    /// own `EoR` before its ORF `ROUTE-REFRESH`, and must keep IPv4 `EoR` held
    /// until its `ROUTE-REFRESH` delivers the table.
    #[tokio::test(start_paused = true)]
    async fn first_session_orf_helper_holds_eor_until_refresh() {
        let src = peer_v4(SRC_ADDR);
        let helper = peer_v4(HELPER_ADDR);
        let mut manager = planned_restart_manager(vec![waiter(src, &[V4]), waiter(helper, &[V4])]);

        let _src_rx = connect_peer(&mut manager, src, 1, &[V4], &[], true, false);
        let pfx = announce_v4(&mut manager, src, 1, 113);
        send_eor(&mut manager, src, 1, V4);
        assert!(!manager.selection_convergence_held(V4));

        // First post-restart session: nothing is known about the helper yet.
        assert!(!manager.peer_may_hold_stale.contains(&helper));
        assert!(!manager.gr_peers.contains_key(&helper));
        let mut helper_rx = connect_peer(&mut manager, helper, 1, &[V4], &[V4], true, false);
        send_eor(&mut manager, helper, 1, V4);
        drain_markers(&mut manager);

        let (prefixes, eors) = collect(&mut helper_rx);
        assert_eq!(prefixes, []);
        assert_eq!(
            eors,
            [],
            "ORF GR helper must not receive empty EoR before its ROUTE-REFRESH"
        );
        assert!(manager.eor_behind_orf_table(helper).contains(&V4));

        send_refresh(&mut manager, helper, 1, V4);
        drain_markers(&mut manager);
        let (prefixes, eors) = collect(&mut helper_rx);
        assert_eq!(prefixes, [pfx]);
        assert_eq!(eors, [V4]);
    }

    /// When the first-session ORF helper never sends `ROUTE-REFRESH`, the
    /// existing 60 s `ORF_EOR_HOLD_CAP` releases End-of-RIB exactly once.
    #[tokio::test(start_paused = true)]
    async fn first_session_orf_cap_releases_eor_once() {
        let src = peer_v4(SRC_ADDR);
        let helper = peer_v4(HELPER_ADDR);
        let mut manager = planned_restart_manager(vec![waiter(src, &[V4]), waiter(helper, &[V4])]);

        let _src_rx = connect_peer(&mut manager, src, 1, &[V4], &[], true, false);
        let _ = announce_v4(&mut manager, src, 1, 113);
        send_eor(&mut manager, src, 1, V4);

        let mut helper_rx = connect_peer(&mut manager, helper, 1, &[V4], &[V4], true, false);
        send_eor(&mut manager, helper, 1, V4);
        drain_markers(&mut manager);
        assert_eq!(collect(&mut helper_rx), (vec![], vec![]));

        // Just before the 60 s cap, EoR is still held.
        tokio::time::advance(ORF_EOR_HOLD_CAP.saturating_sub(Duration::from_millis(1))).await;
        manager.expire_eor_holds(tokio::time::Instant::now());
        drain_markers(&mut manager);
        assert_eq!(collect(&mut helper_rx), (vec![], vec![]));

        // At the 60 s cap, EoR goes out once and never repeats.
        tokio::time::advance(Duration::from_millis(1)).await;
        manager.expire_eor_holds(tokio::time::Instant::now());
        drain_markers(&mut manager);
        assert_eq!(collect(&mut helper_rx), (vec![], vec![V4]));

        manager.settle_eor_now(helper);
        assert_eq!(collect(&mut helper_rx), (vec![], vec![]));
    }

    /// When the helper's `ROUTE-REFRESH` arrives while another route source
    /// still holds End-of-RIB, the ORF table goes out on refresh and End-of-RIB
    /// follows once the remaining source finishes.
    #[tokio::test(start_paused = true)]
    async fn first_session_orf_refresh_before_source_release() {
        let src = peer_v4(SRC_ADDR);
        let helper = peer_v4(HELPER_ADDR);
        let other = peer_v4(OTHER_ADDR);
        let mut manager = planned_restart_manager(vec![
            waiter(src, &[V4]),
            waiter(other, &[V4]),
            waiter(helper, &[V4]),
        ]);

        let _src_rx = connect_peer(&mut manager, src, 1, &[V4], &[], true, false);
        let pfx = announce_v4(&mut manager, src, 1, 113);
        send_eor(&mut manager, src, 1, V4);

        let mut helper_rx = connect_peer(&mut manager, helper, 1, &[V4], &[V4], true, false);
        assert!(manager.eor_behind_orf_table(helper).contains(&V4));
        send_eor(&mut manager, helper, 1, V4);
        drain_markers(&mut manager);
        assert_eq!(collect(&mut helper_rx), (vec![], vec![]));

        // Refresh arrives while `other` is still awaited in `eor_sources`.
        send_refresh(&mut manager, helper, 1, V4);
        drain_markers(&mut manager);
        assert_eq!(collect(&mut helper_rx), (vec![pfx], vec![]));

        // Once `other` finishes, End-of-RIB leaves once without repeating the table.
        let _other_rx = connect_peer(&mut manager, other, 1, &[V4], &[], true, false);
        send_eor(&mut manager, other, 1, V4);
        drain_markers(&mut manager);
        assert_eq!(collect(&mut helper_rx), (vec![], vec![V4]));
    }

    /// A helper connecting after the 30 s `EOR_SOURCE_RETURN_LIMIT` (when
    /// `eor_sources` is gone) but still inside the planned-restart window still
    /// gets the `OrfTable` hold until its `ROUTE-REFRESH` or 60 s cap.
    #[tokio::test(start_paused = true)]
    async fn first_session_orf_helper_after_source_limit_still_waits() {
        let src = peer_v4(SRC_ADDR);
        let helper = peer_v4(HELPER_ADDR);
        let mut manager = planned_restart_manager(vec![waiter(src, &[V4]), waiter(helper, &[V4])]);

        let _src_rx = connect_peer(&mut manager, src, 1, &[V4], &[], true, false);
        let pfx = announce_v4(&mut manager, src, 1, 113);
        send_eor(&mut manager, src, 1, V4);

        // Advance past the 30 s return limit so `eor_sources` expires completely.
        tokio::time::advance(RETURN_LIMIT + Duration::from_secs(5)).await;
        manager.expire_eor_holds(tokio::time::Instant::now());
        assert!(!manager.eor_sources_awaited(None));

        let mut helper_rx = connect_peer(&mut manager, helper, 1, &[V4], &[V4], true, false);
        drain_markers(&mut manager);
        assert_eq!(collect(&mut helper_rx), (vec![], vec![]));
        assert!(manager.eor_behind_orf_table(helper).contains(&V4));

        send_refresh(&mut manager, helper, 1, V4);
        drain_markers(&mut manager);
        assert_eq!(collect(&mut helper_rx), (vec![pfx], vec![V4]));
    }

    /// The restart window and the neighbor wait can end while the hold is
    /// open. The hold is the session's own: End-of-RIB still follows the
    /// table, or the 60 s cap, and goes out once.
    #[tokio::test(start_paused = true)]
    async fn first_session_orf_hold_outlasts_the_restart_window() {
        for refresh in [true, false] {
            let src = peer_v4(SRC_ADDR);
            let helper = peer_v4(HELPER_ADDR);
            let mut manager =
                planned_restart_manager(vec![waiter(src, &[V4]), waiter(helper, &[V4])]);
            let _src_rx = connect_peer(&mut manager, src, 1, &[V4], &[], true, false);
            let pfx = announce_v4(&mut manager, src, 1, 113);
            send_eor(&mut manager, src, 1, V4);

            tokio::time::advance(Duration::from_secs(110)).await;
            manager.expire_eor_holds(tokio::time::Instant::now());
            let mut helper_rx = connect_peer(&mut manager, helper, 1, &[V4], &[V4], true, false);
            tokio::time::advance(Duration::from_secs(20)).await;
            manager.expire_eor_holds(tokio::time::Instant::now());
            manager.settle_eor_now(helper);
            drain_markers(&mut manager);
            assert_eq!(collect(&mut helper_rx), (vec![], vec![]));
            assert!(manager.orf_initial_eor_follows_table(helper));

            let table = if refresh {
                send_refresh(&mut manager, helper, 1, V4);
                vec![pfx]
            } else {
                vec![]
            };
            tokio::time::advance(ORF_EOR_HOLD_CAP).await;
            manager.expire_eor_holds(tokio::time::Instant::now());
            drain_markers(&mut manager);
            assert_eq!(collect(&mut helper_rx), (table, vec![V4]));
        }
    }

    /// Dropping the helper's session while it is waiting on `OrfTable` clears
    /// its ORF hold and deadline cleanly without stranding `EoR` state.
    #[tokio::test(start_paused = true)]
    async fn first_session_orf_helper_drops_while_waiting() {
        let src = peer_v4(SRC_ADDR);
        let helper = peer_v4(HELPER_ADDR);
        let mut manager = planned_restart_manager(vec![waiter(src, &[V4]), waiter(helper, &[V4])]);

        let _src_rx = connect_peer(&mut manager, src, 1, &[V4], &[], true, false);
        let _ = announce_v4(&mut manager, src, 1, 113);
        send_eor(&mut manager, src, 1, V4);

        let mut helper_rx = connect_peer(&mut manager, helper, 1, &[V4], &[V4], true, false);
        assert!(manager.eor_behind_orf_table(helper).contains(&V4));
        assert!(manager.orf_eor_hold.contains_key(&helper));
        assert_eq!(collect(&mut helper_rx), (vec![], vec![]));

        manager.handle_update(RibUpdate::PeerDown {
            peer: helper,
            session_id: 1,
        });
        while manager.source_departure.is_some() {
            manager.advance_source_departure();
        }
        assert!(manager.eor_pending(helper).is_empty());
        assert!(!manager.orf_eor_hold.contains_key(&helper));
        assert!(!manager.orf_eor_cap_passed.contains(&helper));
        drain_markers(&mut manager);
    }

    /// With two negotiated unicast families where only IPv4 uses ORF, IPv6
    /// sends its table and End-of-RIB immediately while IPv4 waits for its
    /// `ROUTE-REFRESH`.
    #[tokio::test(start_paused = true)]
    async fn first_session_orf_two_families_only_orf_family_waits() {
        let src = peer_v4(SRC_ADDR);
        let helper = peer_v4(HELPER_ADDR);
        let mut manager =
            planned_restart_manager(vec![waiter(src, &[V4, V6]), waiter(helper, &[V4, V6])]);

        let _src_rx = connect_peer(&mut manager, src, 1, &[V4, V6], &[], true, false);
        let pfx4 = announce_v4(&mut manager, src, 1, 113);
        let pfx6 = announce_v6(&mut manager, src, 1);
        send_eor(&mut manager, src, 1, V4);
        send_eor(&mut manager, src, 1, V6);

        let mut helper_rx = connect_peer(&mut manager, helper, 1, &[V4, V6], &[V4], true, false);
        send_eor(&mut manager, helper, 1, V4);
        send_eor(&mut manager, helper, 1, V6);
        drain_markers(&mut manager);

        let (prefixes, eors) = collect(&mut helper_rx);
        assert_eq!(prefixes, [pfx6]);
        assert_eq!(eors, [V6], "non-ORF IPv6 sends EoR while ORF IPv4 waits");
        assert_eq!(manager.eor_behind_orf_table(helper), HashSet::from([V4]));

        send_refresh(&mut manager, helper, 1, V4);
        drain_markers(&mut manager);
        let (prefixes, eors) = collect(&mut helper_rx);
        assert_eq!(prefixes, [pfx4]);
        assert_eq!(eors, [V4]);
    }

    /// Outside a planned restart (cold start or after the restart window) and
    /// for peers that are not GR helpers (no GR capability or `R=1` restarting),
    /// an ORF family keeps its immediate honest-empty End-of-RIB.
    #[tokio::test(start_paused = true)]
    async fn non_helper_cold_start_and_post_restart_keep_immediate_eor() {
        let src = peer_v4(SRC_ADDR);
        let helper = peer_v4(HELPER_ADDR);
        let other = peer_v4(OTHER_ADDR);

        // 1. Cold start: helper with ORF gets immediate empty EoR.
        let (_tx, rx) = mpsc::channel(64);
        let mut cold = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        let mut cold_rx = connect_peer(&mut cold, helper, 1, &[V4], &[V4], true, false);
        assert_eq!(collect(&mut cold_rx), (vec![], vec![V4]));

        // 2. Planned restart: non-GR peer and restarting peer (`R=1`) get immediate empty EoR.
        let mut planned = planned_restart_manager(vec![waiter(src, &[V4])]);
        let _src_rx = connect_peer(&mut planned, src, 1, &[V4], &[], true, false);
        send_eor(&mut planned, src, 1, V4);
        let mut plain_rx = connect_peer(&mut planned, helper, 1, &[V4], &[V4], false, false);
        assert_eq!(collect(&mut plain_rx), (vec![], vec![V4]));
        let mut restart_rx = connect_peer(&mut planned, other, 1, &[V4], &[V4], true, true);
        assert_eq!(collect(&mut restart_rx), (vec![], vec![V4]));

        // 3. After the planned-restart window expires: new helper gets immediate empty EoR.
        let late = peer_v4(Ipv4Addr::new(10, 0, 0, 4));
        tokio::time::advance(MARKER + Duration::from_secs(1)).await;
        planned.expire_eor_holds(tokio::time::Instant::now());
        let mut late_rx = connect_peer(&mut planned, late, 1, &[V4], &[V4], true, false);
        assert_eq!(collect(&mut late_rx), (vec![], vec![V4]));
    }
}
