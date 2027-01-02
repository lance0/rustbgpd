//! A session end delivered by a dropped session's hand-off
//! (`RibUpdate::LateSessionEnd`) can arrive after the session was retired
//! and after a later session came and went. With no session registered it
//! must not start retention or end another session's. Every other session
//! end keeps its authoritative handling: the peer manager's `PeerDown` for a
//! session that never registered still purges whatever the peer retains.
use super::*;
use crate::PeerId;
use crate::test_support::peer_v4;

fn test_manager() -> RibManager {
    let (_tx, rx) = mpsc::channel(8);
    RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
}

fn peer() -> PeerId {
    peer_v4(Ipv4Addr::new(192, 0, 2, 1))
}

fn peer_up(manager: &mut RibManager, session_id: u64) {
    peer_up_superseding(manager, session_id, None);
}

/// A `PeerUp` whose session replaces the retired session `supersedes`.
fn peer_up_superseding(manager: &mut RibManager, session_id: u64, supersedes: Option<u64>) {
    let negotiated_llgr_families = manager
        .pending_peer_gr_context
        .get(&(peer(), session_id))
        .map(|context| {
            context
                .peer_llgr_families
                .iter()
                .map(|f| (f.afi, f.safi))
                .collect()
        })
        .unwrap_or_default();
    let (outbound_tx, _outbound_rx) = mpsc::channel(8);
    manager.handle_update(RibUpdate::PeerUp {
        peer: peer(),
        session_id,
        supersedes: supersedes.and_then(std::num::NonZeroU64::new),
        peer_asn: 65001,
        peer_router_id: Ipv4Addr::new(192, 0, 2, 254),
        outbound_tx,
        export_policy: None,
        sendable_families: Vec::new(),
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families,
    });
}

/// One route received from the peer's current session.
fn receive_route(manager: &mut RibManager) {
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24);
    let mut rib = AdjRibIn::new(peer());
    rib.insert(make_route(prefix, Ipv4Addr::new(192, 0, 2, 1)));
    manager.ribs.insert(peer(), rib);
    manager.register_unicast_announcer(peer(), Prefix::V4(prefix));
}

fn peer_down(manager: &mut RibManager, session_id: u64) {
    manager.handle_update(RibUpdate::PeerDown {
        peer: peer(),
        session_id,
    });
}

fn restart_end(session_id: u64) -> RibUpdate {
    restart_end_for(session_id, vec![(Afi::Ipv4, Safi::Unicast)], false)
}

fn restart_end_for(
    session_id: u64,
    gr_families: Vec<(Afi, Safi)>,
    peer_notification_gr: bool,
) -> RibUpdate {
    RibUpdate::PeerGracefulRestart {
        peer: peer(),
        session_id,
        restart_time: 90,
        stale_routes_time: 120,
        gr_families,
        peer_notification_gr,
        peer_llgr_capable: false,
        peer_llgr_families: vec![],
        llgr_stale_time: 0,
    }
}

fn restart(manager: &mut RibManager, session_id: u64) {
    manager.handle_update(restart_end(session_id));
}

/// The session's `PeerDown`, delivered by its hand-off.
fn late_down(manager: &mut RibManager, session_id: u64) {
    manager.handle_update(RibUpdate::LateSessionEnd(Box::new(RibUpdate::PeerDown {
        peer: peer(),
        session_id,
    })));
}

/// The session's restart end, delivered by its hand-off.
fn late_restart(manager: &mut RibManager, session_id: u64) {
    manager.handle_update(RibUpdate::LateSessionEnd(Box::new(restart_end(session_id))));
}

/// `(routes held for the peer, of which retained as stale, in graceful
/// restart)`.
fn retention(manager: &RibManager) -> (usize, u64, bool) {
    let rib = manager.ribs.get(&peer());
    (
        rib.map_or(0, AdjRibIn::len),
        rib.map_or(0, AdjRibIn::retained_stale_count),
        manager.gr_peers.contains_key(&peer()),
    )
}

/// Whether exactly `count` session ends were discarded as stale.
fn discarded(manager: &RibManager, count: u32) -> bool {
    counted(manager, "bgp_rib_stale_peer_down_ignored_total", count)
}

/// Whether the registration failed over exactly `count` times.
fn failed_over(manager: &RibManager, count: u32) -> bool {
    counted(
        manager,
        "bgp_rib_outbound_registration_failover_total",
        count,
    )
}

/// The peer's live-session records, oldest first.
fn live(manager: &RibManager) -> Vec<u64> {
    manager
        .live_sessions
        .get(&peer())
        .into_iter()
        .flatten()
        .map(|record| record.session_id)
        .collect()
}

/// Whether the counter family `name` sums to exactly `count`.
fn counted(manager: &RibManager, name: &str, count: u32) -> bool {
    let total: f64 = manager
        .metrics
        .registry()
        .gather()
        .into_iter()
        .find(|family| family.name() == name)
        .map_or(0.0, |family| {
            family
                .get_metric()
                .iter()
                .map(|metric| metric.get_counter().get_value())
                .sum()
        });
    (total - f64::from(count)).abs() < f64::EPSILON
}

/// Whether every series of the gauge family `name` reads zero.
fn gauge_is_zero(manager: &RibManager, name: &str) -> bool {
    manager
        .metrics
        .registry()
        .gather()
        .into_iter()
        .filter(|family| family.name() == name)
        .all(|family| {
            family
                .get_metric()
                .iter()
                .all(|metric| metric.get_gauge().get_value().abs() < f64::EPSILON)
        })
}

/// Session 1 ended and session 2 then went down under graceful restart.
fn second_session_retained() -> RibManager {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    peer_down(&mut manager, 1);
    peer_up(&mut manager, 2);
    receive_route(&mut manager);
    restart(&mut manager, 2);
    assert_eq!(retention(&manager), (1, 1, true));
    manager
}

/// Mutation-red: with the late check disabled the `PeerDown` of session 1
/// finds no registration and aborts session 2's retention.
#[test]
fn late_peer_down_keeps_another_sessions_retention() {
    let mut manager = second_session_retained();
    late_down(&mut manager, 1);
    assert_eq!(retention(&manager), (1, 1, true));
    assert!(discarded(&manager, 1));
}

/// Mutation-red: with the late check disabled session 1's restart end
/// marks the family stale a second time, which deletes the routes session
/// 2 left.
#[test]
fn late_restart_end_does_not_mark_another_sessions_routes_stale_twice() {
    let mut manager = second_session_retained();
    late_restart(&mut manager, 1);
    assert_eq!(retention(&manager), (1, 1, true));
}

/// Mutation-red: with the late check disabled session 1's held restart end
/// starts graceful-restart state for a session that was already torn down.
#[test]
fn late_restart_end_after_its_own_peer_down_starts_no_retention() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    receive_route(&mut manager);
    peer_down(&mut manager, 1);
    late_restart(&mut manager, 1);
    assert_eq!(retention(&manager), (0, 0, false));
}

/// A late `PeerDown` from the session that created the retention still
/// ends it (a held link-down purge, or the drop closing its own epoch).
/// Mutation-red: discarding every late `PeerDown` that finds retention
/// leaves the routes retained.
#[test]
fn late_peer_down_from_the_owner_purges_what_it_retained() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    receive_route(&mut manager);
    restart(&mut manager, 1);
    assert_eq!(retention(&manager), (1, 1, true));
    late_down(&mut manager, 1);
    assert_eq!(retention(&manager), (0, 0, false));
    assert!(discarded(&manager, 0));
    assert!(manager.retention_owner.is_empty());
}

/// A collision's survivor can be the older session id: 6 registers over 5
/// and goes down, 5 takes the registration back, later retains, and its
/// own late `PeerDown` then purges.
/// Mutation-red: discarding every late `PeerDown` that finds retention
/// leaves the routes stale until the restart timer.
#[test]
fn older_collision_survivor_still_purges_its_own_retention() {
    let mut manager = test_manager();
    peer_up(&mut manager, 5);
    peer_up(&mut manager, 6);
    peer_down(&mut manager, 6);
    receive_route(&mut manager);
    restart(&mut manager, 5);
    assert_eq!(retention(&manager), (1, 1, true));
    late_down(&mut manager, 5);
    assert_eq!(retention(&manager), (0, 0, false));
    assert!(discarded(&manager, 0));
}

/// A held restart end delivered between the neighbor's `PeerDeleted` and
/// its `ReleasePeer` recreates nothing: no graceful-restart state and no
/// metric series under the deleted peer's label.
/// Mutation-red: with the late check disabled the restart end sets
/// `bgp_gr_active` for the deleted peer and starts its restart timer.
#[test]
fn late_restart_end_after_deletion_recreates_nothing() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    receive_route(&mut manager);
    manager.handle_update(RibUpdate::PeerDeleted {
        peer: peer(),
        label: None,
        keep_series: false,
    });
    late_restart(&mut manager, 1);
    assert_eq!(retention(&manager), (0, 0, false));
    assert!(manager.gr_stale_deadlines.get(&peer()).is_none());
    assert_eq!(series_for_peer(&manager), Vec::<String>::new());
}

/// With another session registered, a late end takes the ordinary
/// session-identity dispatch: discarded as a superseded session's, and the
/// registered session is untouched.
/// Mutation-red: none of its own; it pins that the late arm does not
/// bypass the existing stale-session discard.
#[test]
fn late_end_with_another_session_registered_is_the_ordinary_stale_discard() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    peer_up(&mut manager, 2);
    receive_route(&mut manager);
    late_down(&mut manager, 1);
    late_restart(&mut manager, 1);
    assert_eq!(retention(&manager), (1, 0, false));
    assert_eq!(manager.current_session_id(peer()), Some(2));
    assert!(discarded(&manager, 2));
}

/// Every metric family with a series under the test peer's label.
fn series_for_peer(manager: &RibManager) -> Vec<String> {
    let label = peer().label();
    manager
        .metrics
        .registry()
        .gather()
        .into_iter()
        .filter(|family| {
            family.get_metric().iter().any(|metric| {
                metric
                    .get_label()
                    .iter()
                    .any(|pair| pair.name() == "peer" && pair.value() == label)
            })
        })
        .map(|family| family.name().to_owned())
        .collect()
}

/// A late `PeerDown` delivered between the neighbor's `PeerDeleted` and
/// its `ReleasePeer` has nothing to tear down and republishes nothing
/// under the deleted peer's label.
/// Mutation-red: running the ordinary teardown for it republishes
/// `bgp_rib_adj_out_prefixes` for the deleted peer.
#[test]
fn late_peer_down_after_deletion_recreates_nothing() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    receive_route(&mut manager);
    manager.handle_update(RibUpdate::PeerDeleted {
        peer: peer(),
        label: None,
        keep_series: false,
    });
    assert_eq!(series_for_peer(&manager), Vec::<String>::new());
    late_down(&mut manager, 1);
    assert_eq!(retention(&manager), (0, 0, false));
    assert_eq!(series_for_peer(&manager), Vec::<String>::new());
}

/// A late `PeerDown` with nothing retained is discarded without a count:
/// whatever removed the registration already tore the session down. The
/// context the session staged is still dropped.
/// Mutation-red: a discard that skips the staged-context removal leaves
/// the entry behind.
#[test]
fn late_peer_down_without_retention_drops_only_staged_context() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    receive_route(&mut manager);
    peer_down(&mut manager, 1);
    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer: peer(),
        session_id: 1,
        peer_group: None,
    });
    assert_eq!(manager.pending_peer_policy_context.len(), 1);
    late_down(&mut manager, 1);
    assert_eq!(retention(&manager), (0, 0, false));
    assert!(manager.pending_peer_policy_context.is_empty());
    assert!(discarded(&manager, 0));
}

/// A session that inherited its predecessor's registration and never
/// delivered its own `PeerUp` is ended by the peer manager with a late
/// `PeerDown` under its own id. That drops what it staged and nothing
/// else: the predecessor stays registered, or keeps the retention its
/// restart end created.
/// Mutation-red: a late end that ran the peer's teardown clears the
/// registration, or the retained route.
#[test]
fn late_peer_down_of_an_unregistered_heir_drops_only_its_staged_context() {
    let stage = |manager: &mut RibManager| {
        manager.handle_update(RibUpdate::SetPeerPolicyContext {
            peer: peer(),
            session_id: 2,
            peer_group: None,
        });
        assert_eq!(manager.pending_peer_policy_context.len(), 1);
    };

    let mut registered = test_manager();
    peer_up(&mut registered, 1);
    receive_route(&mut registered);
    stage(&mut registered);
    late_down(&mut registered, 2);
    assert!(registered.pending_peer_policy_context.is_empty());
    assert_eq!(registered.current_session_id(peer()), Some(1));
    assert_eq!(retention(&registered), (1, 0, false));

    let mut retained = test_manager();
    peer_up(&mut retained, 1);
    receive_route(&mut retained);
    restart(&mut retained, 1);
    stage(&mut retained);
    late_down(&mut retained, 2);
    assert!(retained.pending_peer_policy_context.is_empty());
    assert_eq!(retention(&retained), (1, 1, true));
}

/// Session id 0 names an emitter without identity and is never late.
/// Mutation-red: dropping the id-0 exemption discards both ends.
#[test]
fn late_end_with_session_id_zero_keeps_accept_all() {
    let mut manager = test_manager();
    receive_route(&mut manager);
    late_restart(&mut manager, 0);
    assert_eq!(retention(&manager), (1, 1, true));

    let mut manager = second_session_retained();
    late_down(&mut manager, 0);
    assert_eq!(retention(&manager), (0, 0, false));
}

/// An authoritative `PeerDown` from a session that does not own the
/// retention still purges it, as before: session 1 retains, and the peer
/// manager ends a replacement that never registered. Covers a reset or
/// BFD-down during the replacement's handshake (id 2), the capacity-disable
/// fence for an inbound candidate that never established (id 9), and a
/// candidate fence sent while the primary owns retention.
/// Mutation-red: applying the late check to an ordinary `PeerDown` discards
/// it and the routes stay retained until the timer.
#[test]
fn authoritative_peer_down_from_a_non_owner_still_purges() {
    for never_registered in [2, 9] {
        let mut manager = test_manager();
        peer_up(&mut manager, 1);
        receive_route(&mut manager);
        restart(&mut manager, 1);
        assert_eq!(retention(&manager), (1, 1, true));
        peer_down(&mut manager, never_registered);
        assert_eq!(retention(&manager), (0, 0, false));
        assert!(discarded(&manager, 0));
    }
}

/// An ordinary restart end that finds no registration keeps the accept-all
/// behaviour it had.
/// Mutation-red: applying the late check to an ordinary restart end
/// discards it.
#[test]
fn authoritative_restart_end_without_registration_still_retains() {
    let mut manager = test_manager();
    receive_route(&mut manager);
    restart(&mut manager, 7);
    assert_eq!(retention(&manager), (1, 1, true));
}

/// The recorded owner goes with the neighbor's handle.
/// Mutation-red: without the removal on release the entry stays.
#[test]
fn release_forgets_the_retention_owner() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    receive_route(&mut manager);
    restart(&mut manager, 1);
    assert_eq!(manager.retention_owner.get(&peer()), Some(&1));
    manager.handle_update(RibUpdate::ReleasePeer { peer: peer() });
    assert!(manager.retention_owner.is_empty());
}

/// Session 1 was retired by the peer manager and its replacement, session
/// 2, named it at `PeerUp`; session 2 then went down under graceful restart
/// before anything more arrived from session 1.
fn replacement_retained() -> RibManager {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    peer_up_superseding(&mut manager, 2, Some(1));
    assert_eq!(live(&manager), [2]);
    receive_route(&mut manager);
    restart(&mut manager, 2);
    manager
}

/// The reported order: the replaced session's `PeerDown` is still in
/// transit when its replacement goes down under graceful restart. The
/// replacement's routes are retained, and the old `PeerDown` then leaves
/// them alone, whether it arrives plain or marked late.
/// Mutation-red: with the superseded record kept, the restart end fails
/// over to session 1 and nothing is retained; with the superseded check
/// removed from the `PeerDown` handler, the plain `PeerDown` finds no
/// registration and purges the retention.
#[test]
fn replacement_restart_end_retains_while_the_replaced_peer_down_is_in_transit() {
    for late in [false, true] {
        let mut manager = replacement_retained();
        assert_eq!(retention(&manager), (1, 1, true));
        assert!(failed_over(&manager, 0));
        if late {
            late_down(&mut manager, 1);
        } else {
            peer_down(&mut manager, 1);
        }
        assert_eq!(retention(&manager), (1, 1, true), "late: {late}");
        assert!(discarded(&manager, 1));
    }
}

/// A restart end from the superseded session after its replacement
/// retained must not mark the family stale a second time.
/// Mutation-red: with the superseded check removed from the restart-end
/// handler, the plain restart end deletes the routes session 2 left.
#[test]
fn superseded_restart_end_does_not_touch_the_replacements_retention() {
    for late in [false, true] {
        let mut manager = replacement_retained();
        if late {
            late_restart(&mut manager, 1);
        } else {
            restart(&mut manager, 1);
        }
        assert_eq!(retention(&manager), (1, 1, true), "late: {late}");
        assert_eq!(manager.retention_owner.get(&peer()), Some(&2));
    }
}

/// A `PeerUp` that names no superseded session keeps the collision
/// handling: either session may survive, so the first stays live and the
/// second's end fails over to it, under graceful restart too. The second
/// half is the reported order without the name, and it still fails over.
#[test]
fn peer_up_naming_no_session_keeps_the_collision_failover() {
    let mut manager = test_manager();
    peer_up(&mut manager, 5);
    peer_up(&mut manager, 6);
    assert_eq!(live(&manager), [5, 6]);
    peer_down(&mut manager, 6);
    assert_eq!(manager.current_session_id(peer()), Some(5));
    assert!(failed_over(&manager, 1));

    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    peer_up(&mut manager, 2);
    receive_route(&mut manager);
    restart(&mut manager, 2);
    assert_eq!(manager.current_session_id(peer()), Some(1));
    assert_eq!(retention(&manager), (0, 0, false));
    assert!(failed_over(&manager, 1));
}

/// A replacement that arrives while a collision is unresolved retires only
/// the session it names. The collision candidate (9) stays live and still
/// takes the registration when the replacement goes down.
/// Mutation-red: retiring every other session at a superseding `PeerUp`
/// leaves no survivor, so the replacement's end tears the peer down.
#[test]
fn replacement_during_a_collision_retires_only_the_named_session() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    peer_up(&mut manager, 9);
    peer_up_superseding(&mut manager, 2, Some(1));
    assert_eq!(live(&manager), [9, 2]);
    peer_down(&mut manager, 1);
    assert_eq!(manager.current_session_id(peer()), Some(2));
    peer_down(&mut manager, 2);
    assert_eq!(manager.current_session_id(peer()), Some(9));
    assert!(failed_over(&manager, 1));
}

/// While the replacement is registered, everything the superseded session
/// still delivers is discarded and the replacement's route stays.
/// Mutation-red: without the `PeerUp` check, session 1's `PeerUp` takes the
/// registration back and resets the replacement's routes.
#[test]
fn superseded_session_messages_leave_the_registered_replacement_alone() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    peer_up_superseding(&mut manager, 2, Some(1));
    receive_route(&mut manager);
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer(),
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    restart(&mut manager, 1);
    peer_down(&mut manager, 1);
    late_down(&mut manager, 1);
    peer_up(&mut manager, 1);
    assert_eq!(live(&manager), [2]);
    assert_eq!(retention(&manager), (1, 0, false));
    assert!(discarded(&manager, 3));
    assert!(failed_over(&manager, 0));
}

/// An End-of-RIB the superseded session still delivers must not complete
/// the sweep of the routes its replacement left retained.
/// Mutation-red: with the superseded record kept there is no retention to
/// sweep (the restart end failed over); the discard itself is the
/// session-identity gate for a peer with no session registered.
#[test]
fn superseded_end_of_rib_does_not_sweep_the_replacements_retention() {
    let mut manager = replacement_retained();
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer(),
        session_id: 1,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
    assert_eq!(retention(&manager), (1, 1, true));
}

/// A replacement over a session that already went down under graceful
/// restart is the ordinary restart reconnect: the retained routes stay for
/// the replacement's End-of-RIB.
#[test]
fn replacement_of_a_restarting_session_keeps_its_retention() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    receive_route(&mut manager);
    restart(&mut manager, 1);
    peer_up_superseding(&mut manager, 2, Some(1));
    assert_eq!(retention(&manager), (1, 1, true));
    late_down(&mut manager, 1);
    assert_eq!(retention(&manager), (1, 1, true));
    assert!(discarded(&manager, 1));
}

/// Context the superseded session staged for a registration it never made
/// goes with it.
/// Mutation-red: without the removal at `PeerUp` the entry stays.
#[test]
fn superseding_peer_up_drops_what_the_retired_session_staged() {
    let mut manager = test_manager();
    manager.handle_update(RibUpdate::SetPeerPolicyContext {
        peer: peer(),
        session_id: 1,
        peer_group: None,
    });
    assert_eq!(manager.pending_peer_policy_context.len(), 1);
    peer_up_superseding(&mut manager, 2, Some(1));
    assert!(manager.pending_peer_policy_context.is_empty());
}

/// A session cannot supersede itself.
/// Mutation-red: without the filter its own id is recorded.
#[test]
fn superseding_itself_names_nothing() {
    let mut manager = test_manager();
    peer_up_superseding(&mut manager, 2, Some(2));
    assert!(manager.superseded_session.is_empty());
    assert_eq!(live(&manager), [2]);
}

/// The recorded superseded session goes with the neighbor's handle.
/// Mutation-red: without the removal on release the entry stays.
#[test]
fn release_forgets_the_superseded_session() {
    let mut manager = test_manager();
    peer_up_superseding(&mut manager, 2, Some(1));
    assert_eq!(manager.superseded_session.get(&peer()), Some(&1));
    manager.handle_update(RibUpdate::ReleasePeer { peer: peer() });
    assert!(manager.superseded_session.is_empty());
}

/// Notification retirement may queue an inherited owner's cleanup while its
/// disabled replacement never registers. Only the inherited ID owns that GR.
#[test]
fn deferred_cleanup_of_an_unregistered_replacement_purges_its_inherited_owner() {
    let mut manager = test_manager();
    peer_up(&mut manager, 41);
    receive_route(&mut manager);
    restart(&mut manager, 41);
    late_down(&mut manager, 42);
    assert_eq!(
        retention(&manager),
        (1, 1, true),
        "the unregistered actor owns no retention"
    );
    late_down(&mut manager, 41);
    assert_eq!(
        retention(&manager),
        (0, 0, false),
        "the final inherited owner must purge its retention"
    );
}

/// A deferred manager cleanup can outlive several independently registered
/// replacements, beyond the latest superseded-session record.
#[test]
fn deferred_old_owner_cleanup_preserves_gr_after_multiple_replacements() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    peer_up_superseding(&mut manager, 2, Some(1));
    peer_up_superseding(&mut manager, 3, Some(2));
    receive_route(&mut manager);
    restart(&mut manager, 3);
    assert_eq!(retention(&manager), (1, 1, true));
    late_down(&mut manager, 1);
    assert_eq!(retention(&manager), (1, 1, true));
    assert!(failed_over(&manager, 0));
}

/// The peer's route to `10.0.octet.0/24`.
fn v4(octet: u8) -> Prefix {
    Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24))
}

/// Session `session_id` announces `10.0.octet.0/24`, added to what the
/// peer already holds.
fn announce(manager: &mut RibManager, session_id: u64, octet: u8) {
    let prefix = Ipv4Prefix::new(Ipv4Addr::new(10, 0, octet, 0), 24);
    announce_routes(
        manager,
        session_id,
        vec![make_route(prefix, Ipv4Addr::new(192, 0, 2, 1))],
    );
}

fn announce_routes(manager: &mut RibManager, session_id: u64, announced: Vec<Route>) {
    manager.handle_update(RibUpdate::RoutesReceived {
        session_id,
        peer: peer(),
        announced,
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

fn end_of_rib(manager: &mut RibManager, session_id: u64) {
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer(),
        session_id,
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
    });
}

/// `(GR-stale, LLGR-stale, selected)` for the peer's route to
/// `10.0.octet.0/24`; `None` when the peer does not hold it.
fn held(manager: &RibManager, octet: u8) -> Option<(bool, bool, bool)> {
    let selected = manager.loc_rib.get(&v4(octet)).is_some();
    manager
        .ribs
        .get(&peer())
        .and_then(|rib| rib.get(&v4(octet), 0))
        .map(|route| (route.is_stale, route.status.is_llgr_stale(), selected))
}

/// Session 1 went down under graceful restart holding route 1; its
/// reconnect, session 2, announced route 2 and was replaced by session 3
/// before anything ended session 2.
fn replacement_before_the_reconnects_end() -> RibManager {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    announce(&mut manager, 1, 1);
    restart(&mut manager, 1);
    peer_up_superseding(&mut manager, 2, Some(1));
    announce(&mut manager, 2, 2);
    assert_eq!(held(&manager, 1), Some((true, false, true)));
    assert_eq!(held(&manager, 2), Some((false, false, true)));
    peer_up_superseding(&mut manager, 3, Some(2));
    manager
}

/// The replaced reconnect's end can still be queued behind its
/// replacement's `PeerUp`, where it is discarded. The `PeerUp` applies the
/// consecutive-restart rule itself (RFC 4724 §4.2): routes still stale from
/// the first restart are deleted and the replaced session's fresh routes
/// become stale, so the replacement's End-of-RIB removes what it does not
/// re-announce.
/// Mutation-red: without the mark at the superseding `PeerUp`, route 1
/// stays stale and route 2 stays fresh and selected after End-of-RIB.
#[test]
fn replacement_before_the_end_of_a_restart_reconnect_sweeps_its_fresh_routes() {
    for late in [false, true] {
        let mut manager = replacement_before_the_reconnects_end();
        assert_eq!(held(&manager, 1), None, "late: {late}");
        assert!(manager.loc_rib.get(&v4(1)).is_none());
        assert_eq!(held(&manager, 2), Some((true, false, true)));
        assert_eq!(retention(&manager), (1, 1, true));

        announce(&mut manager, 3, 3);
        end_of_rib(&mut manager, 3);
        assert_eq!(held(&manager, 2), None);
        assert!(manager.loc_rib.get(&v4(2)).is_none());
        assert_eq!(held(&manager, 3), Some((false, false, true)));
        assert_eq!(retention(&manager), (1, 0, false));

        if late {
            late_down(&mut manager, 2);
            late_restart(&mut manager, 2);
        } else {
            peer_down(&mut manager, 2);
            restart(&mut manager, 2);
        }
        assert_eq!(retention(&manager), (1, 0, false), "late: {late}");
        assert_eq!(held(&manager, 3), Some((false, false, true)));
        assert!(discarded(&manager, 2));
        assert_eq!(live(&manager), [3]);
    }
}

#[tokio::test(start_paused = true)]
async fn end_of_rib_updates_received_prefix_gauges_by_family() {
    let mut m = test_manager();
    let evpn = (Afi::L2Vpn, Safi::Evpn);
    let families = vec![DUAL_STACK[0], evpn];
    peer_up(&mut m, 1);
    announce(&mut m, 1, 1);
    m.handle_update(RibUpdate::RoutesReceived {
        session_id: 1,
        peer: peer(),
        announced: vec![],
        withdrawn: vec![],
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![make_evpn_imet(Ipv4Addr::new(192, 0, 2, 1), 100)],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(&mut m);
    m.handle_update(restart_end_for(1, families.clone(), false));
    m.handle_update(reconnect_context(2, families, vec![]));
    peer_up_superseding(&mut m, 2, Some(1));
    let label = peer().label();
    let gauges = |m: &RibManager| {
        ["ipv4_unicast", "l2vpn_evpn"].map(|family| {
            gauge_metric_value(
                &m.metrics,
                "bgp_rib_prefixes",
                &[("peer", &label), ("family", family)],
            )
        })
    };
    assert_eq!(held(&m, 1), Some((true, false, true)));
    let on_reconnect = gauges(&m);
    // One new prefix republishes the true count before either stale sweep.
    announce(&mut m, 2, 2);
    assert_eq!(gauges(&m), [2.0, 1.0]);
    end_of_rib(&mut m, 2);
    assert_eq!(held(&m, 1), None);
    assert_eq!(held(&m, 2), Some((false, false, true)));
    assert_eq!(m.ribs[&peer()].evpn_len(), 1);
    let after_v4 = gauges(&m);
    m.handle_update(RibUpdate::EndOfRib {
        peer: peer(),
        session_id: 2,
        afi: evpn.0,
        safi: evpn.1,
    });
    assert_eq!(m.ribs[&peer()].evpn_len(), 0);
    assert_eq!(
        [on_reconnect, after_v4, gauges(&m)],
        [[1.0, 1.0], [1.0, 1.0], [1.0, 0.0]]
    );
}

const DUAL_STACK: [(Afi, Safi); 2] = [(Afi::Ipv4, Safi::Unicast), (Afi::Ipv6, Safi::Unicast)];

fn reconnect_context(
    session_id: u64,
    gr_families: Vec<(Afi, Safi)>,
    llgr: Vec<rustbgpd_wire::LlgrFamily>,
) -> RibUpdate {
    RibUpdate::SetPeerGracefulRestartContext {
        peer: peer(),
        session_id,
        peer_restart_state: true,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved(gr_families),
        peer_enhanced_refresh: false,
        peer_llgr_families: llgr,
        local_llgr_stale_time: 3600,
    }
}

/// Session 2 refreshes only route 2 before its end.
fn partial_gr_refresh() -> RibManager {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    announce(&mut manager, 1, 1);
    announce(&mut manager, 1, 2);
    manager.handle_update(restart_end_for(1, vec![DUAL_STACK[0]], true));
    manager.handle_update(reconnect_context(2, vec![DUAL_STACK[0]], vec![]));
    peer_up_superseding(&mut manager, 2, Some(1));
    announce(&mut manager, 2, 2);
    assert_eq!(held(&manager, 1), Some((true, false, true)));
    assert_eq!(held(&manager, 2), Some((false, false, true)));
    manager
}

#[tokio::test(start_paused = true)]
async fn consecutive_gr_resets_use_the_ending_sessions_n_bit() {
    for exchanged in [true, false] {
        for expire in [true, false] {
            let mut manager = partial_gr_refresh();
            let first_deadline = manager.gr_stale_deadlines[&peer()];
            tokio::time::advance(Duration::from_secs(20)).await;
            manager.handle_update(restart_end_for(2, vec![DUAL_STACK[0]], exchanged));
            assert_eq!(
                held(&manager, 1),
                exchanged.then_some((true, false, true)),
                "N={exchanged}"
            );
            assert_eq!(held(&manager, 2), Some((true, false, true)));
            manager.handle_update(reconnect_context(3, vec![DUAL_STACK[0]], vec![]));
            peer_up_superseding(&mut manager, 3, Some(2));
            announce(&mut manager, 3, 2);

            let deadline = manager.gr_stale_deadlines[&peer()];
            if exchanged {
                assert_eq!(deadline, first_deadline);
            }
            if expire {
                tokio::time::advance(deadline - tokio::time::Instant::now()).await;
                assert_eq!(
                    manager.next_gr_deadline(),
                    Some(tokio::time::Instant::now())
                );
                manager.sweep_gr_stale(peer());
            } else {
                end_of_rib(&mut manager, 3);
            }
            assert_eq!(held(&manager, 1), None);
            assert!(manager.loc_rib.get(&v4(1)).is_none());
            assert_eq!(held(&manager, 2), Some((false, false, true)));
            assert_eq!(retention(&manager), (1, 0, false));
        }
    }
}

#[tokio::test(start_paused = true)]
async fn consecutive_gr_resets_cap_restart_time_only_when_old_routes_survive() {
    for refresh_all in [false, true] {
        let mut manager = partial_gr_refresh();
        let first_deadline = manager.gr_stale_deadlines[&peer()];
        tokio::time::advance(Duration::from_secs(100)).await;
        if refresh_all {
            announce(&mut manager, 2, 1);
        }
        manager.handle_update(restart_end_for(2, vec![DUAL_STACK[0]], true));
        let deadline = if refresh_all {
            tokio::time::Instant::now() + Duration::from_secs(90)
        } else {
            first_deadline
        };
        assert_eq!(manager.next_gr_deadline(), Some(deadline));
        assert_eq!(retention(&manager), (2, 2, true));
        tokio::time::advance(deadline - tokio::time::Instant::now()).await;
        manager.sweep_gr_stale(peer());
        assert_eq!(retention(&manager), (0, 0, false));
    }
}

/// `PeerUp` carries only the retired id. Applying the N-bit exception there
/// would retain an earlier-stale route even if the delayed end was a Hard Reset.
#[test]
fn consecutive_gr_resets_require_an_authoritative_gr_end() {
    for overtaken in [false, true] {
        let mut manager = partial_gr_refresh();
        if overtaken {
            peer_up_superseding(&mut manager, 3, Some(2));
            late_down(&mut manager, 2);
        } else {
            peer_down(&mut manager, 2);
            peer_up_superseding(&mut manager, 3, Some(2));
        }
        assert_eq!(held(&manager, 1), None, "overtaken={overtaken}");
        if !overtaken {
            assert_eq!(held(&manager, 2), None);
        }
    }
}

fn ipv6_route_from_peer() -> Route {
    let mut v6_route = make_v6_route(
        Ipv6Prefix::new("2001:db8::".parse().unwrap(), 32),
        "2001:db8::1".parse().unwrap(),
    );
    set_peer(&mut v6_route, peer());
    v6_route
}

/// A family the reconnect completed still belongs to its negotiated GR set.
#[test]
fn superseded_reconnect_retains_completed_unicast_family() {
    let v4_route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24),
        Ipv4Addr::new(192, 0, 2, 1),
    );
    let v6_route = ipv6_route_from_peer();
    for (completed, refreshed, omitted) in [
        (Afi::Ipv4, &v6_route, &v4_route),
        (Afi::Ipv6, &v4_route, &v6_route),
    ] {
        for timer in [false, true] {
            let mut manager = test_manager();
            peer_up(&mut manager, 1);
            manager.handle_update(restart_end_for(1, DUAL_STACK.to_vec(), false));
            manager.handle_update(reconnect_context(2, DUAL_STACK.to_vec(), vec![]));
            peer_up_superseding(&mut manager, 2, Some(1));
            announce_routes(&mut manager, 2, vec![refreshed.clone(), omitted.clone()]);
            manager.handle_update(RibUpdate::EndOfRib {
                peer: peer(),
                session_id: 2,
                afi: completed,
                safi: Safi::Unicast,
            });
            assert_eq!(manager.gr_peers[&peer()].len(), 1);
            manager.handle_update(reconnect_context(3, DUAL_STACK.to_vec(), vec![]));
            peer_up_superseding(&mut manager, 3, Some(2));
            if timer {
                late_down(&mut manager, 2);
            } else {
                manager.handle_update(RibUpdate::LateSessionEnd(Box::new(restart_end_for(
                    2,
                    DUAL_STACK.to_vec(),
                    false,
                ))));
            }
            for route in [omitted, refreshed] {
                assert!(
                    manager
                        .loc_rib
                        .get(&route.prefix)
                        .is_some_and(|r| r.is_stale),
                    "replacement lost {0} before End-of-RIB",
                    route.prefix
                );
            }
            announce_routes(&mut manager, 3, vec![refreshed.clone()]);
            manager.handle_update(RibUpdate::EndOfRib {
                peer: peer(),
                session_id: 3,
                afi: helpers::prefix_family(&refreshed.prefix).0,
                safi: Safi::Unicast,
            });
            assert!(
                manager
                    .loc_rib
                    .get(&omitted.prefix)
                    .is_some_and(|r| r.is_stale)
            );
            if timer {
                assert!(manager.gr_stale_deadlines.contains_key(&peer()));
                manager.sweep_gr_stale(peer());
            } else {
                manager.handle_update(RibUpdate::EndOfRib {
                    peer: peer(),
                    session_id: 3,
                    afi: completed,
                    safi: Safi::Unicast,
                });
            }
            assert!(manager.loc_rib.get(&omitted.prefix).is_none());
            assert!(
                manager
                    .loc_rib
                    .get(&refreshed.prefix)
                    .is_some_and(|r| !r.is_stale)
            );
            peer_down(&mut manager, 3);
            assert_eq!(retention(&manager), (0, 0, false));
        }
    }
}

/// Without End-of-RIB from the replacement, the re-armed stale timer
/// removes what the replaced session left.
/// Mutation-red: without the mark at the superseding `PeerUp`, route 2 is
/// fresh and survives the timer.
#[test]
fn replacement_before_the_end_of_a_restart_reconnect_times_out_its_fresh_routes() {
    let mut manager = replacement_before_the_reconnects_end();
    announce(&mut manager, 3, 3);
    assert!(manager.gr_stale_deadlines.get(&peer()).is_some());
    manager.sweep_gr_stale(peer());
    assert_eq!(held(&manager, 2), None);
    assert!(manager.loc_rib.get(&v4(2)).is_none());
    assert_eq!(held(&manager, 3), Some((false, false, true)));
    assert_eq!(retention(&manager), (1, 0, false));
}

/// When the replacement itself goes down under graceful restart before the
/// replaced session's end arrives, that end leaves the replacement's
/// retention alone.
#[test]
fn replaced_end_after_the_replacement_restarted_keeps_its_retention() {
    let mut manager = replacement_before_the_reconnects_end();
    announce(&mut manager, 3, 3);
    restart(&mut manager, 3);
    assert_eq!(held(&manager, 2), None);
    assert_eq!(held(&manager, 3), Some((true, false, true)));
    late_down(&mut manager, 2);
    late_restart(&mut manager, 2);
    peer_down(&mut manager, 2);
    restart(&mut manager, 2);
    assert_eq!(retention(&manager), (1, 1, true));
    assert_eq!(held(&manager, 3), Some((true, false, true)));
    assert_eq!(manager.retention_owner.get(&peer()), Some(&3));
}

/// Without graceful restart a superseding `PeerUp` clears the replaced
/// session's table, and that session's late ends are discarded.
#[test]
fn replacement_before_the_end_without_restart_clears_the_table() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    announce(&mut manager, 1, 1);
    peer_up_superseding(&mut manager, 2, Some(1));
    assert_eq!(retention(&manager), (0, 0, false));
    assert!(manager.loc_rib.get(&v4(1)).is_none());
    late_down(&mut manager, 1);
    late_restart(&mut manager, 1);
    assert_eq!(retention(&manager), (0, 0, false));
    assert!(discarded(&manager, 2));
    assert_eq!(live(&manager), [2]);
}

/// The last End-of-RIB ends retention. A replacement only names its predecessor
/// and cannot infer a new restart from the predecessor's GR capability.
#[test]
fn superseding_a_completed_reconnect_does_not_restart_retention() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    restart(&mut manager, 1);
    manager.handle_update(reconnect_context(
        2,
        vec![(Afi::Ipv4, Safi::Unicast)],
        vec![],
    ));
    peer_up_superseding(&mut manager, 2, Some(1));
    announce(&mut manager, 2, 1);
    end_of_rib(&mut manager, 2);
    assert_eq!(retention(&manager), (1, 0, false));
    peer_up_superseding(&mut manager, 3, Some(2));
    assert_eq!(retention(&manager), (0, 0, false));
    assert!(manager.loc_rib.get(&v4(1)).is_none());
}

/// The reconnect's end delivered before its replacement's `PeerUp`: the
/// end does the work and the `PeerUp` finds no registered sender, so the
/// reset block is never entered. Mutation-red only for a mark placed
/// outside that block (at every superseding `PeerUp` during retention),
/// which deletes route 2 as already stale; a weakened registered-session
/// check inside the block cannot reach this order.
#[test]
fn in_order_end_then_replacement_is_unchanged() {
    let reconnect = || {
        let mut manager = test_manager();
        peer_up(&mut manager, 1);
        announce(&mut manager, 1, 1);
        restart(&mut manager, 1);
        peer_up_superseding(&mut manager, 2, Some(1));
        announce(&mut manager, 2, 2);
        manager
    };

    let mut manager = reconnect();
    restart(&mut manager, 2);
    assert_eq!(held(&manager, 1), None);
    assert_eq!(held(&manager, 2), Some((true, false, true)));
    peer_up_superseding(&mut manager, 3, Some(2));
    assert_eq!(held(&manager, 2), Some((true, false, true)));
    assert_eq!(retention(&manager), (1, 1, true));

    let mut manager = reconnect();
    peer_down(&mut manager, 2);
    assert_eq!(retention(&manager), (0, 0, false));
    peer_up_superseding(&mut manager, 3, Some(2));
    assert_eq!(retention(&manager), (0, 0, false));
    assert_eq!(live(&manager), [3]);
}

/// Routes promoted to LLGR-stale while the reconnect was registered are
/// kept by the consecutive-restart mark at its replacement's `PeerUp`
/// (RFC 9494 §4.2); the reconnect's fresh route becomes stale.
/// Mutation-red: without the mark route 2 stays fresh; marking only the
/// GR-phase families withdraws the LLGR-stale route 1.
#[tokio::test(start_paused = true)]
async fn supersede_mark_keeps_llgr_stale_routes() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    announce(&mut manager, 1, 1);
    let llgr = vec![rustbgpd_wire::LlgrFamily {
        afi: Afi::Ipv4,
        safi: Safi::Unicast,
        forwarding_preserved: true,
        stale_time: 3600,
    }];
    manager.handle_update(RibUpdate::PeerGracefulRestart {
        peer: peer(),
        session_id: 1,
        restart_time: 90,
        stale_routes_time: 120,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: llgr.clone(),
        llgr_stale_time: 3600,
    });
    manager.handle_update(reconnect_context(2, DUAL_STACK.to_vec(), llgr.clone()));
    peer_up_superseding(&mut manager, 2, Some(1));
    // The reconnect sends no End-of-RIB before the restart timer expires.
    manager.sweep_gr_stale(peer());
    assert!(manager.llgr_peers.contains_key(&peer()));
    assert!(!manager.gr_peers.contains_key(&peer()));
    assert_eq!(manager.current_session_id(peer()), Some(2));
    assert!(held(&manager, 1).is_some_and(|(_, llgr, selected)| llgr && selected));
    announce(&mut manager, 2, 2);
    assert_eq!(held(&manager, 2), Some((false, false, true)));

    let v6 = ipv6_route_from_peer();
    announce_routes(&mut manager, 2, vec![v6.clone()]);
    let llgr_key = (peer(), Afi::Ipv4, Safi::Unicast);
    let original_deadline = manager.llgr_stale_deadlines[&llgr_key];
    tokio::time::advance(Duration::from_secs(30)).await;
    manager.handle_update(reconnect_context(3, DUAL_STACK.to_vec(), llgr));
    peer_up_superseding(&mut manager, 3, Some(2));
    assert!(held(&manager, 1).is_some_and(|(_, llgr, selected)| llgr && selected));
    assert_eq!(held(&manager, 2), Some((true, false, true)));
    assert!(manager.loc_rib.get(&v6.prefix).is_some_and(|r| r.is_stale));
    assert_eq!(
        manager.gr_stale_deadlines[&peer()],
        tokio::time::Instant::now() + Duration::from_secs(120)
    );
    manager.sweep_gr_stale(peer());
    assert!(manager.loc_rib.get(&v6.prefix).is_none());
    assert_eq!(manager.llgr_stale_deadlines[&llgr_key], original_deadline);
    assert!(held(&manager, 1).is_some_and(|(_, llgr, selected)| llgr && selected));
}

/// A `PeerUp` that names no superseded session during retention is a
/// collision: either side may survive, so the registered session's routes
/// are left as they are.
/// Mutation-red: marking for an unnamed collision makes route 2 stale.
#[test]
fn unnamed_collision_during_retention_is_unchanged() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    restart(&mut manager, 1);
    peer_up(&mut manager, 2);
    announce(&mut manager, 2, 2);
    peer_up(&mut manager, 3);
    assert_eq!(held(&manager, 2), Some((false, false, true)));
    assert_eq!(live(&manager), [2, 3]);
}

/// A `PeerUp` that names a session other than the registered one retires
/// only that record; the registered session is still live, so its routes
/// are not marked.
/// Mutation-red: marking whenever the `PeerUp` names any session makes
/// route 2 stale.
#[test]
fn replacement_naming_an_unregistered_session_leaves_the_registered_routes_fresh() {
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    announce(&mut manager, 1, 1);
    restart(&mut manager, 1);
    peer_up(&mut manager, 2);
    announce(&mut manager, 2, 2);
    peer_up_superseding(&mut manager, 3, Some(1));
    assert_eq!(held(&manager, 1), Some((true, false, true)));
    assert_eq!(held(&manager, 2), Some((false, false, true)));
}

fn llgr_both() -> Vec<rustbgpd_wire::LlgrFamily> {
    DUAL_STACK
        .iter()
        .map(|&(afi, safi)| rustbgpd_wire::LlgrFamily {
            afi,
            safi,
            forwarding_preserved: true,
            stale_time: 3600,
        })
        .collect()
}

fn llgr_restart_end(session_id: u64) -> RibUpdate {
    RibUpdate::PeerGracefulRestart {
        peer: peer(),
        session_id,
        restart_time: 90,
        stale_routes_time: 120,
        gr_families: vec![(Afi::Ipv4, Safi::Unicast)],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: llgr_both(),
        llgr_stale_time: 3600,
    }
}

#[tokio::test(start_paused = true)]
async fn zero_llst_reconnect_keeps_the_original_route_across_replacement_and_failover() {
    for failover in [false, true] {
        let mut m = test_manager();
        peer_up(&mut m, 1);
        announce(&mut m, 1, 1);
        // Replacement has only IPv4. Failover also finishes IPv6 first.
        let count = if failover { 2 } else { 1 };
        let mut down = llgr_restart_end(1);
        if let RibUpdate::PeerGracefulRestart {
            peer_llgr_families, ..
        } = &mut down
        {
            peer_llgr_families.truncate(count);
        }
        m.handle_update(down);
        tokio::time::advance(Duration::from_secs(90)).await;
        m.sweep_gr_stale(peer());
        let v4_key = (peer(), Afi::Ipv4, Safi::Unicast);
        let deadline = m.llgr_stale_deadlines[&v4_key];

        let mut llgr = llgr_both();
        llgr.truncate(count);
        llgr[0].stale_time = 0;
        let open = |id| reconnect_context(id, DUAL_STACK[..count].to_vec(), llgr.clone());
        m.handle_update(open(2));
        peer_up_superseding(&mut m, 2, Some(1));
        if failover {
            // Keep session 2 as the collision survivor while 3 waits for EoR.
            m.handle_update(open(3));
            peer_up(&mut m, 3);
        }
        tokio::time::advance(Duration::from_secs(120)).await;
        m.sweep_gr_stale(peer());
        assert_eq!(held(&m, 1), Some((false, true, true)));
        assert_eq!(m.llgr_stale_deadlines[&v4_key], deadline);

        if failover {
            // An unrelated EoR must not clear the last retention entry.
            m.handle_update(RibUpdate::EndOfRib {
                peer: peer(),
                session_id: 3,
                afi: Afi::Ipv6,
                safi: Safi::Unicast,
            });
            peer_down(&mut m, 3);
            assert_eq!(m.current_session_id(peer()), Some(2));
        } else {
            m.handle_update(open(3));
            peer_up_superseding(&mut m, 3, Some(2));
            assert_eq!(m.current_session_id(peer()), Some(3));
        }
        assert_eq!(
            held(&m, 1),
            Some((false, true, true)),
            "failover={failover}"
        );
        assert_eq!(m.next_llgr_deadline(), Some(deadline));
        m.sweep_expired_llgr_stale(deadline);
        assert_eq!(held(&m, 1), None);
    }
}

#[tokio::test(start_paused = true)]
async fn ipv6_eor_keeps_the_original_ipv4_llst_active_after_zero_on_reconnect() {
    use super::gr_llgr::gr_gauges;

    let mut m = test_manager();
    peer_up(&mut m, 1);
    announce(&mut m, 1, 1);
    let v6 = ipv6_route_from_peer();
    let prefix = v6.prefix;
    announce_routes(&mut m, 1, vec![v6]);
    m.handle_update(llgr_restart_end(1));
    m.sweep_gr_stale(peer());
    let deadline = m.next_llgr_deadline().unwrap();

    // Only IPv6 can be promoted again. IPv4 still has its original LLST.
    let mut llgr = llgr_both();
    llgr[0].stale_time = 0;
    m.handle_update(reconnect_context(2, DUAL_STACK.to_vec(), llgr));
    peer_up_superseding(&mut m, 2, Some(1));
    m.sweep_gr_stale(peer());
    assert_eq!(gr_gauges(&m, peer()), (1.0, 2.0));

    m.handle_update(RibUpdate::EndOfRib {
        peer: peer(),
        session_id: 2,
        afi: Afi::Ipv6,
        safi: Safi::Unicast,
    });
    assert!(m.loc_rib.get(&prefix).is_none());
    assert_eq!(held(&m, 1), Some((false, true, true)));
    assert_eq!(m.next_llgr_deadline(), Some(deadline));
    assert_eq!(gr_gauges(&m, peer()), (1.0, 1.0));

    end_of_rib(&mut m, 2);
    assert_eq!(held(&m, 1), None);
    assert_eq!(m.next_llgr_deadline(), None);
    assert_eq!(gr_gauges(&m, peer()), (0.0, 0.0));
}

/// The original IPv4 LLST expires after session 2 has refreshed A but
/// not B. A stays fresh until that session resets (RFC 9494 §4.2).
async fn replay_before_expiry(m: &mut RibManager, with_open: bool) {
    peer_up(m, 1);
    announce(m, 1, 1);
    announce(m, 1, 2);
    let mut end = llgr_restart_end(1);
    if let RibUpdate::PeerGracefulRestart {
        peer_llgr_families, ..
    } = &mut end
    {
        peer_llgr_families[0].stale_time = 20;
    }
    m.handle_update(end);
    tokio::time::advance(Duration::from_secs(90)).await;
    m.sweep_gr_stale(peer());
    assert_eq!(held(m, 1), Some((false, true, true)));
    if with_open {
        m.handle_update(reconnect_context(2, vec![DUAL_STACK[0]], llgr_both()));
    }
    peer_up_superseding(m, 2, Some(1));
    announce(m, 2, 1);
}

#[tokio::test(start_paused = true)]
async fn second_reconnect_must_list_the_original_llgr_family() {
    for (listed, end_first) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut m = test_manager();
        replay_before_expiry(&mut m, true).await;
        let deadline = m.llgr_stale_deadlines[&(peer(), Afi::Ipv4, Safi::Unicast)];
        if end_first {
            m.handle_update(llgr_restart_end(2));
        }

        // The new OPEN always lists IPv4 in GR. Only the LLGR tuple changes.
        let mut llgr = llgr_both();
        if !listed {
            llgr.retain(|f| f.afi != Afi::Ipv4);
        }
        m.handle_update(reconnect_context(3, vec![DUAL_STACK[0]], llgr));
        peer_up_superseding(&mut m, 3, Some(2));
        assert_eq!(
            held(&m, 2),
            listed.then_some((false, true, true)),
            "IPv4 LLGR listed={listed}"
        );
        assert_eq!(m.loc_rib.get(&v4(2)).is_some(), listed);
        assert_eq!(
            m.llgr_stale_deadlines
                .get(&(peer(), Afi::Ipv4, Safi::Unicast)),
            listed.then_some(&deadline)
        );
        // Session 2 refreshed route 1. Session 3's replay still owns it.
        assert_eq!(held(&m, 1), Some((true, false, true)));
        end_of_rib(&mut m, 3);
        assert_eq!(held(&m, 1), None);
    }
}

#[tokio::test(start_paused = true)]
async fn second_reconnect_omitting_only_gr_keeps_the_original_llgr_path() {
    for end_first in [true, false] {
        for expire in [false, true] {
            let mut m = test_manager();
            replay_before_expiry(&mut m, true).await;
            let key = (peer(), Afi::Ipv4, Safi::Unicast);
            let deadline = m.llgr_stale_deadlines[&key];
            if end_first {
                m.handle_update(llgr_restart_end(2));
            }

            // Session 2 refreshed only route 1. Session 3 drops IPv4 from
            // GR, but preserves forwarding and still lists IPv4 for LLGR.
            let mut llgr = llgr_both();
            llgr[0].forwarding_preserved = true;
            m.handle_update(reconnect_context(3, vec![DUAL_STACK[1]], llgr));
            peer_up_superseding(&mut m, 3, Some(2));
            assert_eq!(held(&m, 1), None, "GR-stale path must be removed");
            assert!(m.loc_rib.get(&v4(1)).is_none());
            assert_eq!(
                held(&m, 2),
                Some((false, true, true)),
                "end_first={end_first}"
            );
            assert!(m.loc_rib.get(&v4(2)).unwrap().status.is_llgr_stale());
            assert_eq!(m.llgr_stale_deadlines[&key], deadline);
            assert_eq!(super::gr_llgr::gr_gauges(&m, peer()), (1.0, 1.0));

            announce(&mut m, 3, 1);
            if expire {
                tokio::time::advance(deadline - tokio::time::Instant::now()).await;
                m.sweep_expired_llgr_stale(deadline);
            } else {
                end_of_rib(&mut m, 3);
            }
            assert_eq!(held(&m, 1), Some((false, false, true)));
            assert_eq!(held(&m, 2), None);
            assert!(m.loc_rib.get(&v4(2)).is_none());
            assert!(!m.llgr_stale_deadlines.contains_key(&key));
        }
    }
}

/// A replacement `PeerUp` before the previous session ends must not
/// clear an LLGR-stale path that is retained only by its original
/// deadline after a GR-capability omission removed the final GR waiter.
/// Mutation-red: the reset guard checks only `gr_peers` and `llgr_peers`,
/// so it clears route 2 at the replacement `PeerUp`.
#[tokio::test(start_paused = true)]
async fn replacement_after_gr_only_omission_preserves_llgr_stale_path() {
    let mut m = test_manager();
    replay_before_expiry(&mut m, true).await;
    let key = (peer(), Afi::Ipv4, Safi::Unicast);
    let deadline = m.llgr_stale_deadlines[&key];

    // Session 3 omits IPv4 from GR but still lists it for LLGR (and drops
    // IPv6 entirely); that removes every GR waiter, leaving only the
    // original IPv4 LLST deadline.
    let mut llgr = llgr_both();
    llgr[0].forwarding_preserved = true;
    llgr.truncate(1);
    m.handle_update(reconnect_context(3, Vec::new(), llgr));
    peer_up_superseding(&mut m, 3, Some(2));
    assert_eq!(held(&m, 2), Some((false, true, true)));
    assert!(!m.gr_peers.contains_key(&peer()));
    assert!(!m.llgr_peers.contains_key(&peer()));
    assert!(m.in_graceful_restart(peer()));

    // Session 4 replaces session 3 before session 3 ends.
    peer_up_superseding(&mut m, 4, Some(3));
    assert_eq!(
        held(&m, 2),
        Some((false, true, true)),
        "replacement must preserve the deadline-only LLGR-stale path"
    );
    assert!(
        m.loc_rib
            .get(&v4(2))
            .is_some_and(|r| r.status.is_llgr_stale())
    );
    assert_eq!(m.llgr_stale_deadlines[&key], deadline);
}

fn stage_reconnect_context(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    gr_families: Vec<(Afi, Safi)>,
    llgr_families: Vec<(Afi, Safi)>,
) {
    manager.handle_update(RibUpdate::SetPeerGracefulRestartContext {
        peer,
        session_id,
        peer_restart_state: true,
        peer_gr_helper: true,
        peer_restart_time: 120,
        peer_gr_families: preserved(gr_families),
        peer_enhanced_refresh: false,
        peer_llgr_families: llgr_families
            .into_iter()
            .map(|(afi, safi)| rustbgpd_wire::LlgrFamily {
                afi,
                safi,
                forwarding_preserved: true,
                stale_time: 60,
            })
            .collect(),
        local_llgr_stale_time: 3600,
    });
}

fn peer_up_with_families(
    manager: &mut RibManager,
    peer: PeerId,
    session_id: u64,
    supersedes: Option<u64>,
    sendable: Vec<(Afi, Safi)>,
    llgr: Vec<(Afi, Safi)>,
) -> mpsc::Receiver<OutboundRouteUpdate> {
    let (outbound_tx, outbound_rx) = mpsc::channel(64);
    manager.handle_update(RibUpdate::PeerUp {
        peer,
        session_id,
        supersedes: supersedes.and_then(std::num::NonZeroU64::new),
        peer_asn: 65001,
        peer_router_id: Ipv4Addr::new(192, 0, 2, 254),
        outbound_tx,
        export_policy: None,
        sendable_families: sendable,
        is_ebgp: true,
        route_reflector_client: false,
        sole_neighbor: false,
        orr_vantage: None,
        per_client_best: false,
        interpret_rfc1997: true,
        add_path_send_families: Vec::new(),
        negotiated_orf_recv: Vec::new(),
        negotiated_llgr_families: llgr,
    });
    outbound_rx
}

fn drain_outbound(out_rx: &mut mpsc::Receiver<OutboundRouteUpdate>) {
    while out_rx.try_recv().is_ok() {}
}

/// A reconnect that omits the retained RTC family from GR (still listing
/// LLGR) removes the final GR waiter while preserving the LLGR-stale RTC
/// route and its deadline. Its initial dump must still derive RTC
/// membership from that retained interest and carry the covered VPN route.
/// Mutation-red: the membership guard checks only `gr_peers`, so it installs
/// empty membership and withholds the VPN route.
#[tokio::test(start_paused = true)]
async fn rtc_gr_omission_with_deadline_only_retention_advertises_covered_vpn() {
    let mut m = test_manager();
    let target = peer();
    let target_addr = Ipv4Addr::new(192, 0, 2, 1);
    let source_addr = Ipv4Addr::new(10, 0, 0, 1);
    let source = peer_v4(source_addr);
    let rtc = (Afi::Ipv4, Safi::RtConstrain);

    let mut source_rx =
        peer_up_with_families(&mut m, source, 0, None, vpn_rtc_sendable(), Vec::new());
    drain_outbound(&mut source_rx);
    let vpn = make_vpn_rib_route_with_rts(source_addr, 100, vec![rt(100)]);
    let vpn_key = vpn.key();
    m.handle_update(RibUpdate::VpnRoutesReceived {
        session_id: 0,
        peer: source,
        announced: vec![vpn],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut m);

    let mut target_rx =
        peer_up_with_families(&mut m, target, 1, None, vpn_rtc_sendable(), Vec::new());
    drain_outbound(&mut target_rx);
    m.handle_update(RibUpdate::RtcRoutesReceived {
        session_id: 1,
        peer: target,
        announced: vec![make_rtc_rib_route(target_addr, 100, 100)],
        withdrawn: vec![],
    });
    drain_route_chunks(&mut m);
    drain_outbound(&mut target_rx);

    // Session 1 enters GR with only RTC retained, then its GR timer
    // promotes that family to LLGR while preserving the stale interest.
    m.handle_update(RibUpdate::PeerGracefulRestart {
        peer: target,
        session_id: 1,
        restart_time: 90,
        stale_routes_time: 60,
        gr_families: vec![rtc],
        peer_notification_gr: false,
        peer_llgr_capable: true,
        peer_llgr_families: vec![rustbgpd_wire::LlgrFamily {
            afi: rtc.0,
            safi: rtc.1,
            forwarding_preserved: true,
            stale_time: 60,
        }],
        llgr_stale_time: 60,
    });
    tokio::time::advance(Duration::from_secs(90)).await;
    m.sweep_gr_stale(target);
    let key = (target, rtc.0, rtc.1);
    assert!(m.llgr_peers.get(&target).is_some_and(|s| s.contains(&rtc)));
    assert!(m.llgr_stale_deadlines.contains_key(&key));

    // Session 2 reconnects during LLGR and restores RTC to the GR waiters.
    stage_reconnect_context(&mut m, target, 2, vec![rtc], vec![rtc]);
    let mut second_rx =
        peer_up_with_families(&mut m, target, 2, Some(1), vpn_rtc_sendable(), vec![rtc]);
    drain_outbound(&mut second_rx);
    assert!(m.gr_peers.get(&target).is_some_and(|s| s.contains(&rtc)));

    // Session 3 replaces session 2 before End-of-RIB, omitting RTC from GR
    // but still listing it in LLGR, so the omission leaves deadline-only
    // retention and the membership guard must still see graceful restart.
    stage_reconnect_context(&mut m, target, 3, Vec::new(), vec![rtc]);
    let mut third_rx =
        peer_up_with_families(&mut m, target, 3, Some(2), vpn_rtc_sendable(), vec![rtc]);
    assert!(!m.gr_peers.contains_key(&target));
    assert!(!m.llgr_peers.contains_key(&target));
    assert!(m.in_graceful_restart(target));
    assert!(m.llgr_stale_deadlines.contains_key(&key));
    let updates: Vec<_> = std::iter::from_fn(|| third_rx.try_recv().ok()).collect();
    assert!(
        updates
            .iter()
            .any(|update| update.vpn_announce.iter().any(|r| r.key() == vpn_key)),
        "initial dump must carry the VPN route covered by retained RTC interest"
    );
}

#[tokio::test(start_paused = true)]
async fn original_llst_while_down_expires_both_stale_kinds_without_renewal() {
    let mut m = test_manager();
    replay_before_expiry(&mut m, true).await;
    let v6 = ipv6_route_from_peer();
    let prefix = v6.prefix;
    announce_routes(&mut m, 2, vec![v6]);
    m.handle_update(llgr_restart_end(2));
    assert_eq!(held(&m, 1), Some((true, false, true)));
    assert_eq!(held(&m, 2), Some((false, true, true)));
    let v6_key = (peer(), Afi::Ipv6, Safi::Unicast);
    let deadline = m.llgr_stale_deadlines[&v6_key];
    assert_paced_fallbacks(&m.metrics, &[]);

    tokio::time::advance(Duration::from_secs(20)).await;
    m.sweep_expired_llgr_stale(tokio::time::Instant::now());
    assert_eq!(held(&m, 1), None, "refreshed before the second restart");
    assert_eq!(held(&m, 2), None, "not refreshed");
    assert!(m.loc_rib.get(&v4(1)).is_none());
    assert!(m.loc_rib.get(&v4(2)).is_none());
    assert_eq!(m.next_gr_deadline(), None);
    assert_eq!(m.llgr_stale_deadlines[&v6_key], deadline);
    assert!(m.loc_rib.get(&prefix).unwrap().status.is_llgr_stale());
    assert_paced_fallbacks(&m.metrics, &[("source_departure", "ineligible_shape", 1.0)]);
    late_restart(&mut m, 2);
    assert_eq!(retention(&m), (1, 1, false), "only IPv6 is retained");
    assert_eq!(m.next_gr_deadline(), None);
    tokio::time::advance(Duration::from_secs(70)).await;
    assert_eq!(m.next_llgr_deadline(), Some(deadline));
    tokio::time::advance(deadline - tokio::time::Instant::now()).await;
    m.sweep_expired_llgr_stale(deadline);
    assert!(m.loc_rib.get(&prefix).is_none());
    assert_eq!(m.next_llgr_deadline(), None);
}

#[tokio::test(start_paused = true)]
async fn original_llst_while_down_preserves_another_familys_gr_timer() {
    let mut m = test_manager();
    replay_before_expiry(&mut m, true).await;
    let v6 = ipv6_route_from_peer();
    let prefix = v6.prefix;
    announce_routes(&mut m, 2, vec![v6]);
    let mut end = llgr_restart_end(2);
    if let RibUpdate::PeerGracefulRestart { gr_families, .. } = &mut end {
        gr_families.push(DUAL_STACK[1]);
    }
    m.handle_update(end);
    let deadline = m.next_gr_deadline().unwrap();
    tokio::time::advance(Duration::from_secs(20)).await;
    m.sweep_expired_llgr_stale(tokio::time::Instant::now());
    assert_eq!(held(&m, 1), None);
    assert_eq!(m.next_gr_deadline(), Some(deadline));
    assert!(m.loc_rib.get(&prefix).unwrap().is_stale);
    tokio::time::advance(deadline - tokio::time::Instant::now()).await;
    m.sweep_gr_stale(peer());
    assert!(m.loc_rib.get(&prefix).unwrap().status.is_llgr_stale());
    assert!(
        !m.llgr_stale_deadlines
            .contains_key(&(peer(), Afi::Ipv4, Safi::Unicast))
    );
}

/// The original LLST ends while session 3 replays, registered or still waiting
/// for its outbound registration. Only session 2 sent route 1 again, so it
/// goes with the LLGR-stale route 2 (RFC 9494 §4.2). What session 3 sent
/// stays, path by path, as do the other family and another neighbor.
/// Mutation-red: a sweep of LLGR-stale routes alone keeps route 1.
#[tokio::test(start_paused = true)]
async fn original_llst_during_a_replay_ends_every_unrefreshed_route() {
    let neighbor = peer_v4(Ipv4Addr::new(192, 0, 2, 77));
    let with_path = |path_id| Route {
        path_id,
        ..make_route(
            Ipv4Prefix::new(Ipv4Addr::new(10, 0, 3, 0), 24),
            Ipv4Addr::new(192, 0, 2, 1),
        )
    };
    for deferred in [false, true] {
        let (tx, rx) = mpsc::channel(8);
        let mut m = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new());
        register_test_peer(&mut m, neighbor, 1);
        let mut route = make_route(
            Ipv4Prefix::new(Ipv4Addr::new(10, 9, 0, 0), 24),
            Ipv4Addr::new(192, 0, 2, 77),
        );
        set_peer(&mut route, neighbor);
        let theirs = route.prefix;
        let mut update = llgr_restart_end(1);
        if let RibUpdate::PeerGracefulRestart { peer, .. } = &mut update {
            *peer = neighbor;
        }
        m.handle_update(RibUpdate::RoutesReceived {
            session_id: 1,
            peer: neighbor,
            announced: vec![route],
            withdrawn: vec![],
            flowspec_announced: vec![],
            flowspec_withdrawn: vec![],
            evpn_announced: vec![],
            evpn_withdrawn: vec![],
            validated_with: None,
        });
        drain_route_chunks(&mut m);
        m.handle_update(update);

        replay_before_expiry(&mut m, true).await;
        let v6 = ipv6_route_from_peer();
        let v6_prefix = v6.prefix;
        announce_routes(&mut m, 2, vec![with_path(0), with_path(7), v6]);
        m.handle_update(restart_end_with(2, DUAL_STACK.to_vec(), [3600, 3600]));
        if deferred {
            register_deferred_test_peer(&mut m, &tx, peer(), 3);
        } else {
            peer_up(&mut m, 3);
        }
        announce_routes(&mut m, 3, vec![with_path(7)]);
        let wait = m.next_gr_deadline();
        assert_eq!(held(&m, 1), Some((true, false, true)), "{deferred}");

        tokio::time::advance(Duration::from_secs(20)).await;
        m.sweep_expired_llgr_stale(tokio::time::Instant::now());
        assert_eq!(held(&m, 1), None, "sent by session 2 only, {deferred}");
        assert!(m.loc_rib.get(&v4(1)).is_none(), "{deferred}");
        assert_eq!(held(&m, 2), None, "sent by session 1 only, {deferred}");
        let paths = |m: &RibManager| {
            let rib = &m.ribs[&peer()];
            [0, 7].map(|path| rib.get(&v4(3), path).map(|route| route.is_stale))
        };
        assert_eq!(paths(&m), [None, Some(false)], "{deferred}");
        assert!(m.loc_rib.get(&v6_prefix).unwrap().is_stale, "{deferred}");
        assert!(m.loc_rib.get(&theirs).unwrap().is_stale, "{deferred}");
        // The wait for End-of-RIB goes on, and finds nothing else to remove.
        assert_eq!(m.next_gr_deadline(), wait, "{deferred}");
        assert!(m.gr_peers[&peer()].contains(&DUAL_STACK[0]));
        end_of_rib(&mut m, 3);
        assert_eq!(paths(&m), [None, Some(false)], "{deferred}");
        assert!(!m.gr_peers[&peer()].contains(&DUAL_STACK[0]));
    }
}

/// Session 3 no longer lists IPv4 in one of the two capabilities. Its OPEN
/// ends that kind of stale route, and the original LLST only ends what LLGR
/// still retains.
#[tokio::test(start_paused = true)]
async fn original_llst_during_a_replay_respects_the_new_open() {
    let [v4_family, v6_family] = DUAL_STACK;
    for (gr, llgr, left) in [
        // Without LLGR no LLST is left. Route 1 waits for End-of-RIB.
        (v4_family, v6_family, [Some((true, false, true)), None]),
        (v6_family, v4_family, [None, Some((false, true, true))]),
    ] {
        let mut m = test_manager();
        replay_before_expiry(&mut m, true).await;
        m.handle_update(llgr_restart_end(2));
        let mut listed = llgr_both();
        listed.retain(|entry| (entry.afi, entry.safi) == llgr);
        m.handle_update(reconnect_context(3, vec![gr], listed));
        peer_up(&mut m, 3);
        assert_eq!([1, 2].map(|octet| held(&m, octet)), left);
        tokio::time::advance(Duration::from_secs(20)).await;
        m.sweep_expired_llgr_stale(tokio::time::Instant::now());
        assert_eq!(held(&m, 1), left[0]);
        assert_eq!(held(&m, 2), None);
    }
}

/// A family that session 3 has completed, by End-of-RIB or because the startup
/// selection timer ended its wait, is not replaying when the original LLST
/// would end.
#[tokio::test(start_paused = true)]
async fn original_llst_leaves_a_synchronized_session_alone() {
    let mut m = test_manager();
    replay_before_expiry(&mut m, true).await;
    m.handle_update(llgr_restart_end(2));
    peer_up(&mut m, 3);
    announce(&mut m, 3, 3);
    end_of_rib(&mut m, 3);
    tokio::time::advance(Duration::from_secs(20)).await;
    m.sweep_expired_llgr_stale(tokio::time::Instant::now());
    assert_eq!(held(&m, 3), Some((false, false, true)));
    m.handle_update(llgr_restart_end(3));
    assert_eq!(held(&m, 3), Some((true, false, true)), "a new restart");

    for excluded in [false, true] {
        let mut m = test_manager();
        replay_before_expiry(&mut m, true).await;
        m.handle_update(llgr_restart_end(2));
        peer_up(&mut m, 3);
        let mut m = m.with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: Duration::from_secs(5),
            waiters: vec![crate::SelectionDeferralWaiterConfig {
                peer: peer().into(),
                families: vec![DUAL_STACK[0]],
            }],
        });
        let transitions = m.selection_deferral.as_mut().unwrap().classify_session(
            peer(),
            3,
            excluded,
            &HashSet::from([DUAL_STACK[0]]),
            &m.metrics,
        );
        m.apply_selection_deferral_transitions(transitions, "reconnect");
        tokio::time::advance(Duration::from_secs(5)).await;
        m.expire_selection_deferral();
        drain_unicast_release(&mut m);
        tokio::time::advance(Duration::from_secs(15)).await;
        m.sweep_expired_llgr_stale(tokio::time::Instant::now());
        // The timer synchronizes only a session it waited for.
        assert_eq!(held(&m, 1), (!excluded).then_some((true, false, true)));
        assert_eq!(held(&m, 2), None);
    }
}

async fn expired_during_replay() -> RibManager {
    let mut m = test_manager();
    replay_before_expiry(&mut m, true).await;
    tokio::time::advance(Duration::from_secs(20)).await;
    m.sweep_expired_llgr_stale(tokio::time::Instant::now());
    assert_eq!(held(&m, 2), None);
    assert_eq!(held(&m, 1), Some((false, false, true)));
    m
}

#[tokio::test(start_paused = true)]
async fn expired_llst_before_eor_forbids_retention_on_either_reset_order() {
    for replacement_first in [false, true] {
        let mut m = expired_during_replay().await;
        end_of_rib(&mut m, 1); // an old session cannot complete session 2
        announce_routes(&mut m, 2, vec![ipv6_route_from_peer()]);
        if replacement_first {
            m.handle_update(reconnect_context(3, vec![DUAL_STACK[0]], llgr_both()));
            peer_up_superseding(&mut m, 3, Some(2));
            late_restart(&mut m, 2);
        } else {
            m.handle_update(llgr_restart_end(2));
        }
        assert_eq!(held(&m, 1), None, "replacement first: {replacement_first}");
        assert!(m.loc_rib.get(&v4(1)).is_none());
        assert_eq!(retention(&m).0, 1, "IPv6 still has time left");
        assert!(
            !m.llgr_stale_deadlines
                .contains_key(&(peer(), Afi::Ipv4, Safi::Unicast))
        );
    }
}

#[tokio::test(start_paused = true)]
async fn expired_llst_before_eor_does_not_outlive_sync_or_teardown() {
    for teardown in [false, true] {
        let mut m = expired_during_replay().await;
        if teardown {
            peer_down(&mut m, 2);
            peer_up(&mut m, 3);
            announce(&mut m, 3, 1);
            restart(&mut m, 3);
        } else {
            end_of_rib(&mut m, 2);
            restart(&mut m, 2);
        }
        assert_eq!(held(&m, 1), Some((true, false, true)));
    }
}

#[tokio::test(start_paused = true)]
async fn expired_llst_before_eor_also_excludes_waiters_without_staged_open() {
    let mut m = test_manager();
    replay_before_expiry(&mut m, false).await;
    tokio::time::advance(Duration::from_secs(20)).await;
    m.sweep_expired_llgr_stale(tokio::time::Instant::now());
    peer_up_superseding(&mut m, 3, Some(2));
    assert_eq!(held(&m, 1), None);
    assert_eq!(held(&m, 2), None);
}

#[tokio::test(start_paused = true)]
async fn expired_llst_before_eor_selection_timer_synchronizes_only_its_waiter() {
    for (excluded, timer_first, reset_first) in [
        (false, false, false),
        (true, false, false),
        (false, true, false),
        (true, true, false),
        (false, true, true),
        (true, true, true),
    ] {
        let replay = if timer_first {
            let mut m = test_manager();
            replay_before_expiry(&mut m, true).await;
            m
        } else {
            expired_during_replay().await
        };
        let mut m = replay.with_selection_deferral(crate::SelectionDeferralConfig {
            timeout: Duration::from_secs(5),
            waiters: vec![crate::SelectionDeferralWaiterConfig {
                peer: peer().into(),
                families: vec![DUAL_STACK[0]],
            }],
        });
        let transitions = m.selection_deferral.as_mut().unwrap().classify_session(
            peer(),
            2,
            excluded,
            &HashSet::from([DUAL_STACK[0]]),
            &m.metrics,
        );
        m.apply_selection_deferral_transitions(transitions, "reconnect");
        tokio::time::advance(Duration::from_secs(5)).await;
        m.expire_selection_deferral();
        drain_unicast_release(&mut m);
        if reset_first {
            restart(&mut m, 2);
        }
        if timer_first {
            tokio::time::advance(Duration::from_secs(15)).await;
            m.sweep_expired_llgr_stale(tokio::time::Instant::now());
        }
        if !reset_first {
            restart(&mut m, 2);
        }
        assert_eq!(held(&m, 1), (!excluded).then_some((true, false, true)));
        assert_eq!(held(&m, 2), None, "not refreshed by session 2");
        assert_eq!(m.gr_peers.contains_key(&peer()), !excluded);
    }
}

/// The release of a larger table spans turns. The LLST that fires between
/// them finds a family the selection timer has already synchronized.
#[tokio::test(start_paused = true)]
async fn llst_expiry_inside_the_selection_timers_paged_release_keeps_retention() {
    let mut m = test_manager();
    replay_before_expiry(&mut m, true).await;
    for octet in 3..60 {
        announce(&mut m, 2, octet);
    }
    let mut m = m.with_selection_deferral(crate::SelectionDeferralConfig {
        timeout: Duration::from_secs(20),
        waiters: vec![crate::SelectionDeferralWaiterConfig {
            peer: peer().into(),
            families: vec![DUAL_STACK[0]],
        }],
    });
    let _ = m.selection_deferral.as_mut().unwrap().classify_session(
        peer(),
        2,
        false,
        &HashSet::from([DUAL_STACK[0]]),
        &m.metrics,
    );
    tokio::time::advance(Duration::from_secs(20)).await;
    m.expire_selection_deferral();
    assert!(m.unicast_release_runnable(), "the release spans turns");
    m.sweep_expired_llgr_stale(tokio::time::Instant::now());
    assert_eq!(held(&m, 2).map(|row| row.1), None);
    drain_unicast_release(&mut m);
    restart(&mut m, 2);
    assert_eq!(held(&m, 1), Some((true, false, true)));
}

/// Session 3 still lists IPv4 for LLGR, but local promotion is disabled.
/// Its GR timer ends the wait. End-of-RIB still retires the original LLST,
/// which must not fire later and mark a synchronized session.
#[tokio::test(start_paused = true)]
async fn late_eor_retires_an_llst_that_outlived_its_waiters() {
    let mut m = test_manager();
    peer_up(&mut m, 1);
    announce(&mut m, 1, 1);
    announce(&mut m, 1, 2);
    m.handle_update(llgr_restart_end(1));
    tokio::time::advance(Duration::from_secs(90)).await;
    m.sweep_gr_stale(peer());
    m.handle_update(reconnect_context(2, vec![DUAL_STACK[0]], llgr_both()));
    peer_up_superseding(&mut m, 2, Some(1));
    m.handle_update(llgr_restart_end(2));
    let mut open = reconnect_context(3, vec![DUAL_STACK[0]], llgr_both());
    if let RibUpdate::SetPeerGracefulRestartContext {
        peer_llgr_families,
        local_llgr_stale_time,
        ..
    } = &mut open
    {
        peer_llgr_families.retain(|f| f.afi == Afi::Ipv4);
        *local_llgr_stale_time = 0;
    }
    m.handle_update(open);
    peer_up_superseding(&mut m, 3, Some(2));
    announce(&mut m, 3, 1);
    m.sweep_gr_stale(peer());
    assert_eq!(held(&m, 2), Some((false, true, true)));
    end_of_rib(&mut m, 3);
    assert_eq!(held(&m, 2), None, "not re-advertised by session 3");
    assert_eq!(m.next_llgr_deadline(), None);
    assert!(gauge_is_zero(&m, "bgp_gr_active_peers"));
    tokio::time::advance(Duration::from_secs(3600)).await;
    m.sweep_expired_llgr_stale(tokio::time::Instant::now());
    restart(&mut m, 3);
    assert_eq!(held(&m, 1), Some((true, false, true)));
}

#[tokio::test(start_paused = true)]
async fn expired_llst_before_eor_cannot_be_renewed_by_the_gr_stale_timer() {
    let mut m = expired_during_replay().await;
    m.sweep_gr_stale(peer());
    assert!(
        !m.llgr_stale_deadlines
            .contains_key(&(peer(), Afi::Ipv4, Safi::Unicast))
    );
    m.handle_update(llgr_restart_end(2));
    assert_eq!(held(&m, 1), None);
}

#[tokio::test(start_paused = true)]
async fn expired_llst_before_eor_leaves_no_new_restart_when_only_family_expires() {
    let mut m = expired_during_replay().await;
    restart(&mut m, 2);
    assert_eq!(retention(&m), (0, 0, false));
    assert_eq!(m.next_gr_deadline(), None);
    assert_eq!(m.next_llgr_deadline(), None);
}

/// The replacement's OPEN does not list a family the reconnect completed:
/// its routes go at the replacement's `PeerUp`, not at End-of-RIB.
/// Mutation-red: skipping the unlisted-family removal keeps the IPv4 route.
#[test]
fn superseded_completed_family_unlisted_by_replacement_is_removed() {
    let v4_route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24),
        Ipv4Addr::new(192, 0, 2, 1),
    );
    let v6_route = ipv6_route_from_peer();
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    manager.handle_update(restart_end_for(1, DUAL_STACK.to_vec(), false));
    manager.handle_update(reconnect_context(2, DUAL_STACK.to_vec(), vec![]));
    peer_up_superseding(&mut manager, 2, Some(1));
    announce_routes(&mut manager, 2, vec![v4_route.clone(), v6_route.clone()]);
    end_of_rib(&mut manager, 2);
    manager.handle_update(reconnect_context(
        3,
        vec![(Afi::Ipv6, Safi::Unicast)],
        vec![],
    ));
    peer_up_superseding(&mut manager, 3, Some(2));
    assert!(
        manager.loc_rib.get(&v4_route.prefix).is_none(),
        "replacement kept a completed family its OPEN does not list"
    );
    assert!(
        manager
            .loc_rib
            .get(&v6_route.prefix)
            .is_some_and(|r| r.is_stale)
    );
}

/// IPv6 is listed only in the LLGR capability. Returns whether the IPv4
/// route is selected, and whether the IPv6 route is selected and LLGR-stale,
/// after the replacement registers, with the reconnect's restart end
/// delivered before or after its replacement.
fn llgr_only_scenario(complete_v6: bool, superseded_first: bool) -> (bool, bool, bool) {
    let v4_route = make_route(
        Ipv4Prefix::new(Ipv4Addr::new(10, 0, 1, 0), 24),
        Ipv4Addr::new(192, 0, 2, 1),
    );
    let v6_route = ipv6_route_from_peer();
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    manager.handle_update(llgr_restart_end(1));
    manager.handle_update(reconnect_context(
        2,
        vec![(Afi::Ipv4, Safi::Unicast)],
        llgr_both(),
    ));
    peer_up_superseding(&mut manager, 2, Some(1));
    announce_routes(&mut manager, 2, vec![v4_route.clone(), v6_route.clone()]);
    if complete_v6 {
        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer(),
            session_id: 2,
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        });
    }
    manager.handle_update(reconnect_context(
        3,
        vec![(Afi::Ipv4, Safi::Unicast)],
        llgr_both(),
    ));
    if superseded_first {
        peer_up_superseding(&mut manager, 3, Some(2));
        manager.handle_update(RibUpdate::LateSessionEnd(Box::new(llgr_restart_end(2))));
    } else {
        manager.handle_update(llgr_restart_end(2));
        peer_up_superseding(&mut manager, 3, Some(2));
    }
    (
        manager.loc_rib.get(&v4_route.prefix).is_some(),
        manager.loc_rib.get(&v6_route.prefix).is_some(),
        manager
            .ribs
            .get(&peer())
            .and_then(|rib| rib.get(&v6_route.prefix, 0))
            .is_some_and(|route| route.status.is_llgr_stale()),
    )
}

/// The reconnect completed an LLGR-only family: in order, its end retains it
/// LLGR-stale (RFC 9494 §4.2), and so must its replacement.
/// Mutation-red: carrying only the GR families withdraws the IPv6 route.
#[test]
fn llgr_only_completed_family_retained_in_both_orders() {
    let in_order = llgr_only_scenario(true, false);
    let superseded = llgr_only_scenario(true, true);
    assert_eq!(in_order, (true, true, true));
    assert_eq!(
        in_order, superseded,
        "completed LLGR-only family: in-order {in_order:?} vs superseded {superseded:?}"
    );
}

/// The reconnect still owes End-of-RIB for an LLGR-only family: it stays in
/// the LLGR phase, which the replacement's LLGR capability lists.
/// Mutation-red: leaving it a GR waiter removes it as unlisted.
#[test]
fn llgr_only_pending_family_retained_in_both_orders() {
    let in_order = llgr_only_scenario(false, false);
    let superseded = llgr_only_scenario(false, true);
    assert_eq!(in_order, (true, true, true));
    assert_eq!(
        in_order, superseded,
        "pending LLGR-only family: in-order {in_order:?} vs superseded {superseded:?}"
    );
}

/// Session 2 reconnects during retention with an OPEN that lists IPv4 and a
/// zero Restart Time, refreshes only route 2, and is replaced by session 3.
/// Its end arrives before or after the replacement's `PeerUp`. Session 1
/// retains IPv4 by a positive Restart Time when LLGR does not list it.
async fn zero_restart_time_replaced(
    families: Vec<rustbgpd_wire::LlgrFamily>,
    superseded_first: bool,
) -> RibManager {
    let llgr_v4 = families.iter().any(|family| family.afi == Afi::Ipv4);
    let end = |session_id, zero: bool| {
        let mut end = llgr_restart_end(session_id);
        if let RibUpdate::PeerGracefulRestart {
            restart_time,
            peer_llgr_capable,
            peer_llgr_families,
            ..
        } = &mut end
        {
            if zero {
                *restart_time = 0;
            }
            *peer_llgr_capable = !families.is_empty();
            peer_llgr_families.clone_from(&families);
        }
        end
    };
    let context = |session_id| {
        let mut context = reconnect_context(session_id, vec![DUAL_STACK[0]], families.clone());
        if let RibUpdate::SetPeerGracefulRestartContext {
            peer_restart_time, ..
        } = &mut context
        {
            *peer_restart_time = 0;
        }
        context
    };
    let mut manager = test_manager();
    peer_up(&mut manager, 1);
    announce(&mut manager, 1, 1);
    manager.handle_update(end(1, llgr_v4));
    tokio::time::advance(Duration::from_secs(5)).await;
    manager.handle_update(context(2));
    peer_up_superseding(&mut manager, 2, Some(1));
    announce(&mut manager, 2, 2);
    assert!(held(&manager, 1).is_some());
    manager.handle_update(context(3));
    if superseded_first {
        peer_up_superseding(&mut manager, 3, Some(2));
        manager.handle_update(RibUpdate::LateSessionEnd(Box::new(end(2, true))));
        assert!(discarded(&manager, 1));
    } else {
        manager.handle_update(end(2, true));
        peer_up_superseding(&mut manager, 3, Some(2));
    }
    manager
}

/// A zero Restart Time skips the GR phase (RFC 9494 §4.2) whether the
/// replaced session's end arrives before or after the replacement.
/// Mutation-red: rebuilding the retention from the listed families alone
/// leaves route 2 GR-stale past the original LLGR deadline.
#[tokio::test(start_paused = true)]
async fn zero_restart_time_enters_llgr_in_both_orders() {
    for superseded_first in [false, true] {
        let start = tokio::time::Instant::now();
        let mut manager = zero_restart_time_replaced(llgr_both(), superseded_first).await;
        for octet in [1, 2] {
            assert!(
                held(&manager, octet).is_some_and(|(_, llgr, selected)| llgr && selected),
                "route {octet}, superseded first: {superseded_first}"
            );
        }
        let deadline = start + Duration::from_hours(1);
        assert_eq!(
            manager.llgr_stale_deadlines[&(peer(), Afi::Ipv4, Safi::Unicast)],
            deadline
        );
        manager.sweep_expired_llgr_stale(deadline);
        assert_eq!((held(&manager, 1), held(&manager, 2)), (None, None));
    }
}

/// Without an LLGR period for IPv4 its routes go in either order, and with
/// no LLGR at all no retention state or series outlives the replaced session.
/// Mutation-red: as above, keeping IPv4 a GR waiter beside an LLGR-only
/// IPv6, or withdrawing the routes without ending the retention, which
/// leaves `bgp_gr_active` set.
#[tokio::test(start_paused = true)]
async fn zero_restart_time_without_llgr_retains_nothing_in_both_orders() {
    for superseded_first in [false, true] {
        let manager = zero_restart_time_replaced(llgr_both()[1..].to_vec(), superseded_first).await;
        assert_eq!((held(&manager, 1), held(&manager, 2)), (None, None));
        assert!(manager.loc_rib.get(&v4(2)).is_none());

        let mut manager = zero_restart_time_replaced(vec![], superseded_first).await;
        assert_eq!(
            retention(&manager),
            (0, 0, false),
            "superseded first: {superseded_first}"
        );
        assert!(manager.loc_rib.get(&v4(2)).is_none());
        assert_eq!(live(&manager), [3]);
        assert_eq!(manager.next_gr_deadline(), None);
        assert_eq!(manager.next_llgr_deadline(), None);
        assert!(manager.retention_owner.is_empty());
        let label = peer().label();
        let active = gauge_metric_value(&manager.metrics, "bgp_gr_active", &[("peer", &label)]);
        assert!(active.abs() < f64::EPSILON);
    }
}

mod retained_through;

/// Both arrival orders of a session's end and its replacement's `PeerUp`.
fn replace_session(
    m: &mut RibManager,
    end: RibUpdate,
    open: RibUpdate,
    retired: u64,
    end_first: bool,
) {
    m.handle_update(open);
    if end_first {
        m.handle_update(end);
        peer_up_superseding(m, retired + 1, Some(retired));
    } else {
        peer_up_superseding(m, retired + 1, Some(retired));
        m.handle_update(RibUpdate::LateSessionEnd(Box::new(end)));
    }
}

/// [`llgr_restart_end`] with other GR families and IPv4 / IPv6 stale times.
fn restart_end_with(session_id: u64, gr: Vec<(Afi, Safi)>, stale_times: [u32; 2]) -> RibUpdate {
    let mut end = llgr_restart_end(session_id);
    if let RibUpdate::PeerGracefulRestart {
        gr_families,
        peer_llgr_families,
        ..
    } = &mut end
    {
        *gr_families = gr;
        for (family, stale_time) in peer_llgr_families.iter_mut().zip(stale_times) {
            family.stale_time = stale_time;
        }
    }
    end
}

/// [`reconnect_context`] listing IPv4 for LLGR, with LLGR turned off locally.
fn open_without_local_llgr(session_id: u64, gr: Vec<(Afi, Safi)>) -> RibUpdate {
    let mut open = reconnect_context(session_id, gr, vec![llgr_both()[0]]);
    if let RibUpdate::SetPeerGracefulRestartContext {
        local_llgr_stale_time,
        ..
    } = &mut open
    {
        *local_llgr_stale_time = 0;
    }
    open
}

/// Route 1 is LLGR-stale under its original LLST and nothing else is
/// retained when session 3, with LLGR off locally, announces route 2 and is
/// replaced. Route 2 must get the GR stale timer.
/// Mutation-red: arming the timer only from an earlier timer leaves route 2
/// GR-stale with no deadline.
#[tokio::test(start_paused = true)]
async fn replacement_during_llst_only_retention_times_out_refreshed_routes() {
    for end_first in [true, false] {
        let mut m = test_manager();
        peer_up(&mut m, 1);
        announce(&mut m, 1, 1);
        m.handle_update(llgr_restart_end(1));
        m.sweep_gr_stale(peer());
        m.handle_update(reconnect_context(2, vec![DUAL_STACK[0]], llgr_both()));
        peer_up_superseding(&mut m, 2, Some(1));
        m.handle_update(llgr_restart_end(2));
        m.handle_update(open_without_local_llgr(3, vec![DUAL_STACK[0]]));
        peer_up_superseding(&mut m, 3, Some(2));
        m.sweep_gr_stale(peer());
        assert_eq!(m.next_gr_deadline(), None);
        assert!(m.next_llgr_deadline().is_some());
        announce(&mut m, 3, 2);

        replace_session(
            &mut m,
            restart_end(3),
            open_without_local_llgr(4, vec![DUAL_STACK[0]]),
            3,
            end_first,
        );
        assert_eq!(held(&m, 1), Some((false, true, true)));
        assert_eq!(held(&m, 2), Some((true, false, true)));
        assert_eq!(
            m.next_gr_deadline(),
            Some(tokio::time::Instant::now() + Duration::from_secs(120)),
            "end_first={end_first}"
        );
        m.sweep_gr_stale(peer());
        assert_eq!(held(&m, 2), None);
        assert_eq!(held(&m, 1), Some((false, true, true)));
    }
}

/// Session 2 is late with End-of-RIB, so its GR stale timer promotes what is
/// left; it then refreshes route 1 and is replaced by session 3. Returns
/// routes 1 (refreshed) and 2 (LLGR-stale) after session 3 registers.
fn replaced_after_llgr_promotion(
    gr: Vec<(Afi, Safi)>,
    llgr: Vec<rustbgpd_wire::LlgrFamily>,
    end_first: bool,
) -> [Option<(bool, bool, bool)>; 2] {
    let mut m = test_manager();
    peer_up(&mut m, 1);
    announce(&mut m, 1, 1);
    announce(&mut m, 1, 2);
    m.handle_update(llgr_restart_end(1));
    m.sweep_gr_stale(peer());
    m.handle_update(reconnect_context(2, vec![DUAL_STACK[0]], llgr_both()));
    peer_up_superseding(&mut m, 2, Some(1));
    m.sweep_gr_stale(peer());
    announce(&mut m, 2, 1);
    let open = reconnect_context(3, gr, llgr);
    replace_session(&mut m, llgr_restart_end(2), open, 2, end_first);
    [held(&m, 1), held(&m, 2)]
}

/// An OPEN that lists the family for GR but not LLGR ends its LLGR-stale
/// route. The route session 2 refreshed is GR-stale and waits for
/// End-of-RIB (RFC 4724 §4.2).
/// Mutation-red: keeping the family an LLGR waiter removes route 1 too.
#[tokio::test(start_paused = true)]
async fn llgr_only_omission_keeps_the_refreshed_route_after_promotion() {
    for end_first in [true, false] {
        assert_eq!(
            replaced_after_llgr_promotion(vec![DUAL_STACK[0]], vec![llgr_both()[1]], end_first),
            [Some((true, false, true)), None],
            "end_first={end_first}"
        );
    }
}

/// The reverse: listed for LLGR but not GR.
/// Mutation-red: leaving the family out of the GR waiters keeps route 1.
#[tokio::test(start_paused = true)]
async fn gr_only_omission_removes_the_gr_stale_route_after_promotion() {
    for end_first in [true, false] {
        assert_eq!(
            replaced_after_llgr_promotion(vec![DUAL_STACK[1]], llgr_both(), end_first),
            [None, Some((false, true, true))],
            "end_first={end_first}"
        );
    }
}

/// Session 2 lists IPv4 only for LLGR, with a zero stale time, so its end
/// retains no IPv4 route although the family is still an LLGR waiter.
/// Mutation-red: retaining every LLGR waiter keeps route 1.
#[tokio::test(start_paused = true)]
async fn replaced_session_with_zero_llst_retains_nothing_for_an_llgr_waiter() {
    for end_first in [true, false] {
        let mut m = test_manager();
        peer_up(&mut m, 1);
        announce(&mut m, 1, 2);
        m.handle_update(restart_end_with(1, vec![], [3600, 3600]));
        let open = |id| {
            let mut llgr = llgr_both();
            llgr[0].stale_time = 0;
            reconnect_context(id, vec![], llgr)
        };
        m.handle_update(open(2));
        peer_up_superseding(&mut m, 2, Some(1));
        announce(&mut m, 2, 1);
        m.sweep_gr_stale(peer());
        let end = restart_end_with(2, vec![], [0, 3600]);
        replace_session(&mut m, end, open(3), 2, end_first);
        assert_eq!(held(&m, 1), None, "end_first={end_first}");
        assert_eq!(held(&m, 2), None, "end_first={end_first}");
    }
}

/// Session 2 no longer retains IPv4, so its end withdraws IPv4 and must
/// also end the LLST session 1 started; IPv6 keeps its own.
/// Mutation-red: leaving that LLST keeps the peer in retention, with no
/// routes, after IPv6 finishes.
#[tokio::test(start_paused = true)]
async fn an_end_that_withdraws_a_family_ends_its_original_llst() {
    use super::gr_llgr::gr_gauges;
    let v4_key = (peer(), Afi::Ipv4, Safi::Unicast);
    let retained = || {
        let mut m = test_manager();
        peer_up(&mut m, 1);
        announce(&mut m, 1, 1);
        m.handle_update(restart_end_with(1, vec![], [3600, 20]));
        let open = |id| {
            let mut llgr = llgr_both();
            llgr[0].stale_time = 0;
            llgr[1].stale_time = 20;
            reconnect_context(id, vec![], llgr)
        };
        m.handle_update(open(2));
        peer_up_superseding(&mut m, 2, Some(1));
        announce_routes(&mut m, 2, vec![ipv6_route_from_peer()]);
        assert!(m.llgr_stale_deadlines.contains_key(&v4_key));
        (m, restart_end_with(2, vec![], [0, 20]), open(3))
    };

    for end_first in [true, false] {
        let (mut m, end, open) = retained();
        replace_session(&mut m, end, open, 2, end_first);
        assert_eq!(held(&m, 1), None);
        assert!(!m.llgr_stale_deadlines.contains_key(&v4_key));
        assert_eq!(gr_gauges(&m, peer()), (1.0, 1.0), "end_first={end_first}");
        m.handle_update(RibUpdate::EndOfRib {
            peer: peer(),
            session_id: 3,
            afi: Afi::Ipv6,
            safi: Safi::Unicast,
        });
        assert_eq!(gr_gauges(&m, peer()), (0.0, 0.0), "end_first={end_first}");
    }

    // The peer never returns: the IPv6 LLST ends its retention.
    let (mut m, end, _) = retained();
    m.handle_update(end);
    tokio::time::advance(Duration::from_secs(20)).await;
    m.sweep_expired_llgr_stale(tokio::time::Instant::now());
    assert_eq!(m.next_llgr_deadline(), None);
    assert_eq!(gr_gauges(&m, peer()), (0.0, 0.0));
}

/// Only an original LLST is left when session 3 ends without retention. Its
/// LLGR parameters end with it, so a later session without LLGR loses its
/// routes at GR expiry.
/// Mutation-red: keeping the parameters promotes route 1 for another LLST.
#[tokio::test(start_paused = true)]
async fn ending_llst_only_retention_forgets_the_llgr_parameters() {
    for end_first in [true, false] {
        let mut m = test_manager();
        peer_up(&mut m, 1);
        announce(&mut m, 1, 1);
        m.handle_update(llgr_restart_end(1));
        m.sweep_gr_stale(peer());
        m.handle_update(reconnect_context(2, vec![DUAL_STACK[0]], llgr_both()));
        peer_up_superseding(&mut m, 2, Some(1));
        m.handle_update(llgr_restart_end(2));
        // Dropping IPv4 from GR alone leaves only its original LLST.
        m.handle_update(open_without_local_llgr(3, vec![]));
        peer_up_superseding(&mut m, 3, Some(2));
        assert!(m.next_llgr_deadline().is_some());
        assert!(!m.gr_peers.contains_key(&peer()));

        m.handle_update(reconnect_context(4, vec![DUAL_STACK[0]], vec![]));
        if end_first {
            peer_down(&mut m, 3);
        }
        peer_up_superseding(&mut m, 4, Some(3));
        assert_eq!(held(&m, 1), None);
        assert!(!m.in_graceful_restart(peer()));
        assert!(!m.llgr_peer_config.contains_key(&peer()));
        announce(&mut m, 4, 1);
        restart(&mut m, 4);
        m.sweep_gr_stale(peer());
        assert_eq!(held(&m, 1), None, "end_first={end_first}");
        assert_eq!(m.next_llgr_deadline(), None);
    }
}

/// Session 2 refreshes route 2, not route 1, and drops before End-of-RIB.
/// The peer never sends the N bit. With LLGR, route 1 stays until the
/// Long-Lived Stale Time ends (RFC 9494 §4.2); without it, the second drop
/// deletes it (RFC 4724 §4.2).
#[tokio::test(start_paused = true)]
async fn second_drop_before_eor_keeps_unrefreshed_routes_only_with_llgr() {
    for llgr in [true, false] {
        for end_first in [true, false] {
            let case = format!("llgr={llgr}, end_first={end_first}");
            let end = |id| {
                if llgr {
                    llgr_restart_end(id)
                } else {
                    restart_end(id)
                }
            };
            let open = |id| {
                let listed = if llgr { llgr_both() } else { vec![] };
                reconnect_context(id, vec![DUAL_STACK[0]], listed)
            };
            let mut m = test_manager();
            peer_up(&mut m, 1);
            announce(&mut m, 1, 1);
            announce(&mut m, 1, 2);
            m.handle_update(end(1));
            m.handle_update(open(2));
            peer_up_superseding(&mut m, 2, Some(1));
            announce(&mut m, 2, 2);
            assert_eq!(held(&m, 1), Some((true, false, true)), "{case}");
            assert_eq!(held(&m, 2), Some((false, false, true)), "{case}");

            replace_session(&mut m, end(2), open(3), 2, end_first);
            assert_eq!(held(&m, 2), Some((true, false, true)), "{case}");
            assert_eq!(held(&m, 1), llgr.then_some((true, false, true)), "{case}");
        }
    }
}

/// The rule is per family, by the parameters of the session that ends: route
/// 1 (IPv4) has a Long-Lived Stale Time there and the IPv6 route has none.
/// With LLGR off locally, or a zero stale time, both are deleted.
/// Mutation-red: keeping every retained family keeps the IPv6 route.
#[tokio::test(start_paused = true)]
async fn second_drop_before_eor_decides_each_family_by_the_ending_session() {
    for (local, stale_time, kept) in [(3600, 3600, true), (0, 3600, false), (3600, 0, false)] {
        for end_first in [true, false] {
            let case = format!("local={local}, stale_time={stale_time}, end_first={end_first}");
            let open = |id| {
                let mut llgr = llgr_both();
                llgr[0].stale_time = stale_time;
                llgr[1].stale_time = 0;
                let mut open = reconnect_context(id, DUAL_STACK.to_vec(), llgr);
                if let RibUpdate::SetPeerGracefulRestartContext {
                    local_llgr_stale_time,
                    ..
                } = &mut open
                {
                    *local_llgr_stale_time = local;
                }
                open
            };
            let mut m = test_manager();
            peer_up(&mut m, 1);
            announce(&mut m, 1, 1);
            let v6 = ipv6_route_from_peer();
            let v6_prefix = v6.prefix;
            announce_routes(&mut m, 1, vec![v6]);
            m.handle_update(restart_end_with(1, DUAL_STACK.to_vec(), [3600, 3600]));
            m.handle_update(open(2));
            peer_up_superseding(&mut m, 2, Some(1));
            assert!(m.loc_rib.get(&v6_prefix).unwrap().is_stale, "{case}");

            let mut end = restart_end_with(2, DUAL_STACK.to_vec(), [stale_time, 0]);
            if let RibUpdate::PeerGracefulRestart {
                llgr_stale_time, ..
            } = &mut end
            {
                *llgr_stale_time = local;
            }
            replace_session(&mut m, end, open(3), 2, end_first);
            assert_eq!(held(&m, 1), kept.then_some((true, false, true)), "{case}");
            assert!(m.loc_rib.get(&v6_prefix).is_none(), "{case}");
        }
    }
}

/// The peer keeps dropping before End-of-RIB. The first End-of-RIB deadline
/// and then the first Long-Lived Stale Time stay where they are, so route 1,
/// sent once, goes when that time ends.
/// Mutation-red: a new wait at each drop moves the first deadline.
#[tokio::test(start_paused = true)]
async fn repeated_drops_before_eor_extend_neither_deadline() {
    for end_first in [true, false] {
        let mut m = test_manager();
        peer_up(&mut m, 1);
        announce(&mut m, 1, 1);
        m.handle_update(llgr_restart_end(1));
        let open = |id| reconnect_context(id, vec![DUAL_STACK[0]], llgr_both());
        m.handle_update(open(2));
        peer_up_superseding(&mut m, 2, Some(1));
        let promotion = m.next_gr_deadline().unwrap();
        // Each session sends route 2 again and drops.
        let drop_session = |m: &mut RibManager, id| {
            announce(m, id, 2);
            replace_session(m, llgr_restart_end(id), open(id + 1), id, end_first);
        };
        for id in 2..5 {
            tokio::time::advance(Duration::from_secs(30)).await;
            drop_session(&mut m, id);
            assert_eq!(held(&m, 1), Some((true, false, true)), "{end_first} {id}");
            assert_eq!(m.next_gr_deadline(), Some(promotion), "{end_first} {id}");
        }
        tokio::time::advance(promotion - tokio::time::Instant::now()).await;
        m.sweep_gr_stale(peer());
        // IPv6, listed for LLGR alone, has an earlier timer of its own.
        let v4_key = (peer(), Afi::Ipv4, Safi::Unicast);
        let expiry = m.llgr_stale_deadlines[&v4_key];
        assert_eq!(expiry, promotion + Duration::from_secs(3600));
        for id in 5..10 {
            tokio::time::advance(Duration::from_secs(600)).await;
            m.sweep_gr_stale(peer());
            drop_session(&mut m, id);
            assert_eq!(held(&m, 1), Some((false, true, true)), "{end_first} {id}");
            assert_eq!(m.llgr_stale_deadlines[&v4_key], expiry, "{end_first} {id}");
        }
        tokio::time::advance(expiry - tokio::time::Instant::now()).await;
        m.sweep_expired_llgr_stale(expiry);
        assert_eq!(held(&m, 1), None, "{end_first}");
    }
}

/// IPv4 has a Long-Lived Stale Time and IPv6 has none. Only the stale IPv6
/// route was not sent again, and the second drop deletes it. No older route is
/// left, so the first deadline does not shorten the wait for the refreshed one.
/// Mutation-red: a stale route of any retained family keeps the first deadline.
#[tokio::test(start_paused = true)]
async fn a_deleted_familys_stale_route_does_not_cap_the_next_wait() {
    let mut m = test_manager();
    peer_up(&mut m, 1);
    announce(&mut m, 1, 1);
    announce_routes(&mut m, 1, vec![ipv6_route_from_peer()]);
    let end = |id| restart_end_with(id, DUAL_STACK.to_vec(), [3600, 0]);
    let mut llgr = llgr_both();
    llgr[1].stale_time = 0;
    let wait = |m: &mut RibManager| m.next_gr_deadline().unwrap() - tokio::time::Instant::now();
    m.handle_update(end(1));
    let restart = wait(&mut m);
    m.handle_update(reconnect_context(2, DUAL_STACK.to_vec(), llgr));
    peer_up_superseding(&mut m, 2, Some(1));
    announce(&mut m, 2, 1);
    tokio::time::advance(wait(&mut m).saturating_sub(Duration::from_secs(1))).await;
    m.handle_update(end(2));
    assert_eq!(retention(&m).0, 1);
    assert_eq!(wait(&mut m), restart);
}

/// The peer lists IPv4 twice for LLGR. The shorter Long-Lived Stale Time
/// counts, so with a zero one the family has no LLGR: the second drop deletes
/// route 1, and route 2 ends with the GR phase.
/// Mutation-red: any positive entry keeps route 1 and promotes route 2.
#[tokio::test(start_paused = true)]
async fn the_shortest_of_a_familys_stale_times_decides_retention() {
    for times in [[0, 3600], [3600, 0]] {
        for end_first in [true, false] {
            let case = format!("{times:?}, end_first={end_first}");
            let listed = || {
                times.map(|stale_time| rustbgpd_wire::LlgrFamily {
                    stale_time,
                    ..llgr_both()[0]
                })
            };
            let open = |id| reconnect_context(id, vec![DUAL_STACK[0]], listed().to_vec());
            let end = |id| {
                let mut end = llgr_restart_end(id);
                if let RibUpdate::PeerGracefulRestart {
                    peer_llgr_families, ..
                } = &mut end
                {
                    *peer_llgr_families = listed().to_vec();
                }
                end
            };
            let mut m = test_manager();
            peer_up(&mut m, 1);
            announce(&mut m, 1, 1);
            m.handle_update(end(1));
            m.handle_update(open(2));
            peer_up_superseding(&mut m, 2, Some(1));
            announce(&mut m, 2, 2);
            replace_session(&mut m, end(2), open(3), 2, end_first);
            assert_eq!(held(&m, 1), None, "{case}");
            assert_eq!(held(&m, 2), Some((true, false, true)), "{case}");
            m.sweep_gr_stale(peer());
            assert_eq!(held(&m, 2), None, "{case}");
            assert_eq!(m.next_llgr_deadline(), None, "{case}");
        }
        let listed = times.map(|stale_time| rustbgpd_wire::LlgrFamily {
            stale_time,
            ..llgr_both()[0]
        });
        let phases = crate::update::retention_phases(0, vec![], &listed, 3600);
        assert_eq!(phases, (vec![], vec![]), "{times:?} without a GR phase");
    }
}
