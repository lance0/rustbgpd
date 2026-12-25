//! Wire admission for an unheld family when its sibling lacks a GR hold proof.

use std::collections::HashMap;

use super::outbound_prefix_limits::{apply, limit_config, prepare};
use super::selection_deferral_dirty_rtbh::{
    WAITER, apply_wire, connect, connect_session, inject_host, manager_with_dormant_waiter,
};
use super::*;
use crate::update::OutboundRouteUpdate;

const FAMILY: (Afi, Safi) = (Afi::Ipv4, Safi::Unicast);
const FAMILY_V6: (Afi, Safi) = (Afi::Ipv6, Safi::Unicast);
const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 91);
const OBSERVER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 92);

type Writer = mpsc::Receiver<OutboundRouteUpdate>;
type Wire = HashMap<(Prefix, u32), Route>;

fn observer() -> PeerId {
    peer_v4(OBSERVER)
}

fn v6(addr: Ipv6Addr, len: u8) -> Prefix {
    Prefix::V6(Ipv6Prefix::new(addr, len))
}

fn register(
    manager: &mut RibManager,
    address: Ipv4Addr,
    session_id: u64,
    families: Vec<(Afi, Safi)>,
) -> Writer {
    let (outbound_tx, outbound_rx) = mpsc::channel(16);
    let mut up = super::lifecycle::test_peer_up(peer_v4(address), session_id, outbound_tx);
    if let RibUpdate::PeerUp {
        peer_router_id,
        sendable_families,
        ..
    } = &mut up
    {
        *peer_router_id = address;
        *sendable_families = families;
    }
    manager.handle_update(up);
    outbound_rx
}

fn received(prefix: Prefix, local_pref: u32) -> Route {
    let mut route = match prefix {
        Prefix::V4(prefix) => make_route(prefix, SOURCE),
        Prefix::V6(prefix) => {
            make_v6_route(prefix, Ipv6Addr::new(0x2001, 0xdb8, 0xff, 0, 0, 0, 0, 1))
        }
    };
    set_peer(&mut route, peer_v4(SOURCE));
    AttrSet::edit(&mut route.attributes, |attributes| {
        attributes.push(PathAttribute::LocalPref(local_pref));
    });
    route
}

fn routes(manager: &mut RibManager, announced: Vec<Route>, withdrawn: Vec<(Prefix, u32)>) {
    manager.handle_update(RibUpdate::RoutesReceived {
        peer: peer_v4(SOURCE),
        session_id: 91,
        announced,
        withdrawn,
        flowspec_announced: vec![],
        flowspec_withdrawn: vec![],
        evpn_announced: vec![],
        evpn_withdrawn: vec![],
        validated_with: None,
    });
    drain_route_chunks(manager);
}

fn slow(manager: &mut RibManager, slow: bool) {
    manager.handle_update(RibUpdate::PeerSlowState {
        peer: observer(),
        session_id: 92,
        slow,
    });
}

/// A grouped dual-stack receiver with one pre-hold row per family, then an
/// IPv4-only hold armed by refusing its activation capture for the peer
/// limit. The clean capture also freezes the peer's projected receipt.
fn fixture(blocked: Option<Prefix>) -> (RibManager, Writer, Wire, Prefix, Writer) {
    let mut manager = manager_with_dormant_waiter();
    let _source = register(&mut manager, SOURCE, 91, vec![]);
    let mut writer = register(&mut manager, OBSERVER, 92, vec![FAMILY, FAMILY_V6]);
    assert!(manager.grouped_member_of(observer()).is_some());
    let mut wire = HashMap::new();
    apply_wire(&mut writer, &mut wire);
    let received_v6 = v6(Ipv6Addr::new(0x2001, 0xdb8, 1, 0, 0, 0, 0, 0), 64);
    routes(
        &mut manager,
        vec![
            received(
                Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24)),
                100,
            ),
            received(received_v6, 100),
        ],
        vec![],
    );
    apply_wire(&mut writer, &mut wire);
    assert_eq!(wire.len(), 2, "both families have a pre-hold row");
    if let Some(prefix) = blocked {
        prepare(
            &mut manager,
            1,
            limit_config(&[(observer(), None, Some(1))], &[]),
        )
        .unwrap();
        apply(&mut manager, 1, true).unwrap();
        routes(&mut manager, vec![received(prefix, 100)], vec![]);
        apply_wire(&mut writer, &mut wire);
        assert!(
            !wire.contains_key(&(prefix, 0)),
            "the limit withheld the second IPv6 prefix"
        );
    }

    manager.pending_group_admitted.set_test_peer_limit(0);
    let waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    assert!(!manager.selection_deferred(FAMILY_V6));
    assert_eq!(
        manager.group_recovery_fallback(observer()),
        Some(crate::manager::update_groups::RecoveryFallbackCause::PeerLimit)
    );
    assert!(
        !manager.pending_group_admitted.contains_record(observer()),
        "the activation capture was refused"
    );
    (manager, writer, wire, received_v6, waiter)
}

fn release(manager: &mut RibManager, writer: &mut Writer, wire: &mut Wire) {
    manager
        .pending_group_admitted
        .set_test_peer_limit(crate::manager::update_groups::admitted_recovery::PEER_LIMIT_BYTES);
    manager.handle_update(RibUpdate::EndOfRib {
        peer: peer_v4(WAITER),
        session_id: u64::from(WAITER.octets()[3]),
        afi: FAMILY.0,
        safi: FAMILY.1,
    });
    manager.distribute_resync_request();
    apply_wire(writer, wire);
    assert!(
        !manager.selection_deferred(FAMILY),
        "the IPv4 hold released"
    );
}

#[test]
fn selection_deferral_clean_unheld_family_commits_during_a_refused_proof_hold() {
    let (mut manager, mut writer, mut wire, _, _waiter) = fixture(None);
    let before = manager
        .initial_group_admitted_counts(observer())
        .expect("a clean activation refusal freezes its projected receipt");
    apply_wire(&mut writer, &mut wire);

    // A received IPv6 route changes while IPv4 is held; its producer is
    // clean, so the live event commits without waiting for the other family.
    let live_v6 = v6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0), 64);
    routes(&mut manager, vec![received(live_v6, 100)], vec![]);
    apply_wire(&mut writer, &mut wire);
    assert!(wire.contains_key(&(live_v6, 0)));
    let mut admitted = before;
    admitted[1] += 1;
    admitted[5] += 1;
    assert_eq!(
        manager.initial_group_admitted_counts(observer()),
        Some(admitted),
        "the receipt advanced exactly with the admitted IPv6 row"
    );

    // A live IPv6 withdrawal in the unheld family commits as well.
    routes(&mut manager, vec![], vec![(live_v6, 0)]);
    apply_wire(&mut writer, &mut wire);
    assert!(!wire.contains_key(&(live_v6, 0)));
    assert_eq!(
        manager.initial_group_admitted_counts(observer()),
        Some(before),
        "the withdrawal returns the receipt to its exact pre-announce value"
    );

    release(&mut manager, &mut writer, &mut wire);
    assert!(!wire.contains_key(&(live_v6, 0)));
}

/// The wait this test once pinned protected two things. A body for a key that
/// the refused record cannot name could not be counted, and a withdrawal could
/// not be proved. A resync names every row of a family that is not held, so
/// its own rows are the count, and it withdraws whatever the client may have.
/// That is what the release sends too, so nothing is gained by waiting for it.
#[test]
fn selection_deferral_dirty_unheld_family_does_not_wait_for_a_refused_proof_hold_release() {
    let (mut manager, mut writer, mut wire, received_v6, _waiter) = fixture(None);
    apply_wire(&mut writer, &mut wire);
    assert_eq!(wire[&(received_v6, 0)].local_pref(), 100);

    // IPv6's own best path changes while the receiver's writer is full.
    let full = manager.outbound_peers[&observer()].clone();
    let occupied: Vec<_> = std::iter::from_fn(|| full.clone().try_reserve_owned().ok()).collect();
    assert!(!occupied.is_empty(), "the receiver writer is full");
    routes(&mut manager, vec![received(received_v6, 200)], vec![]);
    drop(occupied);
    manager.distribute_scoped_resync([observer()], HashMap::new(), false);
    apply_wire(&mut writer, &mut wire);
    assert_eq!(
        wire[&(received_v6, 0)].local_pref(),
        200,
        "the missed IPv6 body must not wait for the IPv4 release"
    );
    assert!(manager.selection_deferred(FAMILY) && manager.dirty_peers.contains(&observer()));
    assert_eq!(manager.actual_unicast_advertised_count(observer()), 2);
    // It is sent once. The next ticks have nothing to do.
    for _ in 0..4 {
        manager.resync_dirty_peers_bounded();
        assert!(apply_wire(&mut writer, &mut wire).is_empty());
    }

    release(&mut manager, &mut writer, &mut wire);
    assert_eq!(wire.len(), 2);
    assert_eq!(wire[&(received_v6, 0)].local_pref(), 200);
}

#[test]
fn removed_ipv6_limit_does_not_lend_its_blocked_route_to_the_live_prior() {
    let blocked = v6(Ipv6Addr::new(0x2001, 0xdb8, 3, 0, 0, 0, 0, 0), 64);
    let (mut manager, mut writer, mut wire, _, _waiter) = fixture(Some(blocked));
    let old = manager.initial_group_admitted_counts(observer()).unwrap();
    assert_eq!(old[1], 1);
    prepare(&mut manager, 2, limit_config(&[], &[])).unwrap();
    apply(&mut manager, 2, true).unwrap();
    assert_eq!(
        manager.outbound_limit_recovery_for(observer()),
        vec![Afi::Ipv6]
    );
    routes(&mut manager, vec![received(blocked, 200)], vec![]);
    apply_wire(&mut writer, &mut wire);
    let received = wire
        .keys()
        .filter(|(p, _)| matches!(p, Prefix::V6(_)))
        .count();
    if let Some([_, keys, _, _, _, prefixes, ..]) =
        manager.initial_group_admitted_counts(observer())
    {
        assert_eq!(
            (keys, prefixes),
            (received, received),
            "removing a limit does not admit its blocked row"
        );
    }
}

/// The recovery of the removed limit waits behind the withdrawal that the
/// resync owes. The resync sends both while the other family is still held.
#[test]
fn removed_ipv6_limit_recovers_while_the_other_family_is_held() {
    let blocked = v6(Ipv6Addr::new(0x2001, 0xdb8, 3, 0, 0, 0, 0, 0), 64);
    let (mut manager, mut writer, mut wire, sent, _waiter) = fixture(Some(blocked));
    let full = super::outbound_prefix_limits::fill_writer(&manager, observer());
    routes(&mut manager, vec![], vec![(sent, 0)]);
    assert!(manager.dirty_peers.contains(&observer()));
    prepare(&mut manager, 2, limit_config(&[], &[])).unwrap();
    apply(&mut manager, 2, true).unwrap();
    drop(full);
    let usage = |manager: &RibManager| {
        manager
            .outbound_prefix_limit_rows(observer())
            .into_iter()
            .find(|row| row.family == "ipv6_unicast")
            .unwrap()
            .usage
    };
    let held = |wire: &Wire| {
        let keys = wire.keys().filter(|(p, _)| matches!(p, Prefix::V6(_)));
        keys.count() as u64
    };
    let mut times = 0;
    for _ in 0..8 {
        manager.resync_dirty_peers_bounded();
        for update in apply_wire(&mut writer, &mut wire) {
            let rows = update.announce.iter();
            times += rows.filter(|row| row.prefix == blocked).count();
        }
        assert!(usage(&manager) >= held(&wire));
    }
    assert_eq!(times, 1, "the resync sent the recovery's routes too");
    assert!(manager.selection_deferred(FAMILY));
    assert!(wire.contains_key(&(blocked, 0)) && !wire.contains_key(&(sent, 0)));
    assert_eq!((usage(&manager), held(&wire)), (1, 1));
    // The release withdraws the route again: the group keeps the withdrawals
    // that a member may have missed until the member is clean.
    wire.insert((sent, 0), received(sent, 100));
    release(&mut manager, &mut writer, &mut wire);
    drain_resync_ticks(&mut manager);
    apply_wire(&mut writer, &mut wire);
    assert!(!manager.outbound_limit_recovery_pending());
    assert!(!manager.outbound_prefix_limits.contains_key(&observer()));
    assert!(wire.contains_key(&(blocked, 0)) && !wire.contains_key(&(sent, 0)));
    assert_eq!((usage(&manager), held(&wire)), (1, 1));
}

#[test]
fn blocked_ipv6_withdrawal_does_not_debit_an_admitted_route() {
    let blocked = v6(Ipv6Addr::new(0x2001, 0xdb8, 3, 0, 0, 0, 0, 0), 64);
    let (mut manager, mut writer, mut wire, _, _waiter) = fixture(Some(blocked));
    let old = manager.initial_group_admitted_counts(observer()).unwrap();
    assert_eq!(old[1], 1);
    routes(&mut manager, vec![], vec![(blocked, 0)]);
    apply_wire(&mut writer, &mut wire);
    assert_eq!(manager.initial_group_admitted_counts(observer()), Some(old));
    assert!(
        manager.dirty_peers.contains(&observer()),
        "an unproved withdrawal must wait for release"
    );
}

#[test]
fn held_ipv4_best_change_reaches_the_receiver_at_release() {
    let (mut manager, mut writer, mut wire, _, _waiter) = fixture(None);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    routes(&mut manager, vec![received(prefix, 200)], vec![]);
    apply_wire(&mut writer, &mut wire);
    assert_eq!(wire[&(prefix, 0)].local_pref(), 100, "IPv4 is still held");
    release(&mut manager, &mut writer, &mut wire);
    assert_eq!(wire[&(prefix, 0)].local_pref(), 200);
}

#[test]
fn an_unreconcilable_partial_withdrawal_retires_the_receipt() {
    let (mut manager, mut writer, mut wire, received_v6, _waiter) = fixture(None);
    // Seed the inconsistent count an earlier undercount could leave behind.
    // The live prior still proves this exact writer received the route.
    let mut counts = manager.initial_group_admitted_counts(observer()).unwrap();
    counts[1] = 0;
    manager.set_initial_group_admitted_counts(observer(), counts);
    routes(&mut manager, vec![], vec![(received_v6, 0)]);
    apply_wire(&mut writer, &mut wire);
    assert!(!wire.contains_key(&(received_v6, 0)));
    assert_eq!(manager.initial_group_admitted_counts(observer()), None);
}

/// A dual-stack session that registered private inside an IPv4-only hold
/// joins a group whose capture is refused. A parked resync could not send the
/// IPv6 body its full writer missed, so the receipt the join stores must not
/// park it. The IPv6 send then clears that receipt.
#[test]
fn refused_group_join_does_not_park_a_family_outside_the_hold() {
    let mut manager = manager_with_dormant_waiter();
    let _source = register(&mut manager, SOURCE, 91, vec![]);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let mut writer = register(&mut manager, OBSERVER, 92, vec![FAMILY, FAMILY_V6]);
    slow(&mut manager, true);
    assert!(manager.grouped_member_of(observer()).is_none());
    let mut wire = HashMap::new();
    apply_wire(&mut writer, &mut wire);

    let full = manager.outbound_peers[&observer()].clone();
    let occupied: Vec<_> = std::iter::from_fn(|| full.clone().try_reserve_owned().ok()).collect();
    let live = v6(Ipv6Addr::new(0x2001, 0xdb8, 2, 0, 0, 0, 0, 0), 64);
    routes(&mut manager, vec![received(live, 100)], vec![]);
    drop(occupied);
    apply_wire(&mut writer, &mut wire);
    assert!(wire.is_empty(), "the full writer missed the IPv6 route");
    manager.pending_group_admitted.set_test_peer_limit(0);
    slow(&mut manager, false);
    assert!(manager.grouped_member_of(observer()).is_some());
    apply_wire(&mut writer, &mut wire);
    assert!(manager.selection_deferred(FAMILY), "IPv4 is still held");
    assert!(
        wire.contains_key(&(live, 0)),
        "the unheld family must not wait for the IPv4 release"
    );
    assert_eq!(stored_receipt(&manager), None);
}

/// The receipt this writer's session record stores, offered or not.
fn stored_receipt(manager: &RibManager) -> Option<[usize; 8]> {
    let record = manager.live_sessions[&observer()].last().unwrap();
    record
        .selection_initial_admitted_valid
        .then_some(record.selection_initial_admitted)
}

/// A group join takes the private session's receipt while nothing is parked,
/// so nothing offers it. One waiter's release then sends received rows, and a
/// second rostered waiter holds the family again. The stored receipt must
/// never fall behind the wire: the second hold would expose it, and a low
/// count proves a host the peer already has absent.
#[test]
fn a_second_hold_never_reads_a_receipt_the_first_release_outran() {
    const LATE_WAITER: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 84);
    let (_tx, rx) = mpsc::channel(16);
    let mut manager = RibManager::new(rx, dummy_query_rx(), None, None, BgpMetrics::new())
        .with_selection_deferral(SelectionDeferralConfig {
            timeout: Duration::from_secs(60),
            waiters: [WAITER, LATE_WAITER]
                .map(|waiter| SelectionDeferralWaiterConfig {
                    peer: peer_v4(waiter).into(),
                    families: vec![FAMILY],
                })
                .to_vec(),
        });
    let _source = register(&mut manager, SOURCE, 91, vec![]);
    let _ended = connect_session(&mut manager, WAITER, 11, 64, true, false, false);
    let _waiter = connect_session(&mut manager, WAITER, 12, 64, true, false, false);
    assert!(manager.selection_deferred(FAMILY));
    let host = |n| Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, n), 32);
    let held = Prefix::V4(host(9));
    routes(
        &mut manager,
        vec![received(held, 100), received(Prefix::V4(host(8)), 100)],
        vec![],
    );

    let mut writer = register(&mut manager, OBSERVER, 92, vec![FAMILY]);
    slow(&mut manager, true);
    inject_host(&mut manager, host(1));
    let mut wire = HashMap::new();
    apply_wire(&mut writer, &mut wire);
    assert_eq!(wire.len(), 1, "the private session sent the local host");
    manager.pending_group_admitted.set_test_peer_limit(0);
    slow(&mut manager, false);
    assert!(manager.grouped_member_of(observer()).is_some());
    manager.distribute_resync_request();
    apply_wire(&mut writer, &mut wire);
    assert_eq!(stored_receipt(&manager), Some([1, 0, 0, 0, 1, 0, 1, 0]));

    manager.handle_update(RibUpdate::PeerDown {
        peer: peer_v4(WAITER),
        session_id: 12,
    });
    for _ in 0..64 {
        manager.advance_unicast_release();
        if !manager.release_delivery_pending() {
            manager.resync_dirty_peers_bounded();
        }
        apply_wire(&mut writer, &mut wire);
        assert!(
            stored_receipt(&manager).is_none_or(|receipt| receipt[0] == wire.len()),
            "{:?} for {} rows",
            stored_receipt(&manager),
            wire.len()
        );
    }
    assert!(!manager.selection_deferred(FAMILY));
    assert_eq!(wire.len(), 3, "the release sent both received hosts");

    let _late = connect(&mut manager, LATE_WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY), "the hold came back");
    apply_wire(&mut writer, &mut wire);
    assert_eq!(
        manager.initial_group_admitted_counts(observer()),
        Some([3, 0, 0, 0, 3, 0, 3, 0]),
        "the second hold counts the released rows"
    );
    assert_ne!(
        manager.refusal_unicast_key_admitted(observer(), held, 0),
        Some(false),
        "the peer holds this host"
    );
    inject_host(&mut manager, host(9));
    manager.distribute_resync_request();
    apply_wire(&mut writer, &mut wire);
    assert_eq!(
        wire[&(held, 0)].peer,
        peer_v4(SOURCE),
        "an unproven replacement waits for the release"
    );
}

/// A private session sent an exempt host inside the hold. Its new export
/// policy moves it into a group whose capture is refused, and changes that
/// host's body or denies it. The peer already holds the host, so the change
/// goes out inside the hold, whether or not a received row stays frozen.
#[test]
fn refused_group_join_still_sends_a_policy_change_to_a_held_host() {
    let tag = |community| {
        super::update_groups::community_chain(community).policies[0]
            .policy
            .clone()
    };
    for (frozen, denied) in [(false, false), (true, false), (false, true), (true, true)] {
        let mut manager = manager_with_dormant_waiter();
        let _source = register(&mut manager, SOURCE, 91, vec![]);
        if frozen {
            let aggregate = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
            routes(
                &mut manager,
                vec![received(Prefix::V4(aggregate), 100)],
                vec![],
            );
        }
        let _waiter = connect(&mut manager, WAITER, 64, true, false);
        assert!(manager.selection_deferred(FAMILY));
        let (tx, mut writer) = mpsc::channel(16);
        let mut up = super::lifecycle::test_peer_up(observer(), 92, tx);
        if let RibUpdate::PeerUp {
            peer_router_id,
            sendable_families,
            export_policy,
            ..
        } = &mut up
        {
            *peer_router_id = OBSERVER;
            *sendable_families = vec![FAMILY];
            let private = super::update_groups::peer_context_chain().policies[0]
                .policy
                .clone();
            *export_policy = Some(rustbgpd_policy::PolicyChain::new(vec![
                private,
                tag(0x0001_0001),
            ]));
        }
        manager.handle_update(up);
        assert!(manager.grouped_member_of(observer()).is_none());
        let host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
        inject_host(&mut manager, host);
        let key = (Prefix::V4(host), 0);
        let mut wire = HashMap::new();
        apply_wire(&mut writer, &mut wire);
        assert_eq!(wire[&key].communities(), [0x0001_0001]);

        manager.pending_group_admitted.set_test_peer_limit(0);
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
            peer: observer(),
            expected_registration: None,
            export_policy: Some(if denied {
                deny_prefixes_chain(&[key.0])
            } else {
                rustbgpd_policy::PolicyChain::new(vec![tag(0x0002_0002)])
            }),
            reply,
        });
        result.try_recv().unwrap().unwrap();
        assert!(manager.grouped_member_of(observer()).is_some());
        manager.distribute_resync_request();
        apply_wire(&mut writer, &mut wire);
        assert!(manager.selection_deferred(FAMILY));
        assert_eq!(
            wire.get(&key).map(|row| row.communities().to_vec()),
            (!denied).then(|| vec![0x0002_0002]),
            "frozen={frozen}, denied={denied}"
        );
    }
}

/// A dual-stack session takes its receipt into a group although IPv6 is
/// outside the hold. A new IPv4 host still goes out inside the hold, and a
/// live IPv6 change never leaves the stored receipt behind the wire.
#[test]
fn dual_stack_group_join_keeps_an_honest_receipt() {
    let mut manager = manager_with_dormant_waiter();
    let _source = register(&mut manager, SOURCE, 91, vec![]);
    let live = |n| v6(Ipv6Addr::new(0x2001, 0xdb8, n, 0, 0, 0, 0, 0), 64);
    let aggregate = Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24);
    routes(
        &mut manager,
        vec![received(live(2), 100), received(Prefix::V4(aggregate), 100)],
        vec![],
    );
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let mut writer = register(&mut manager, OBSERVER, 92, vec![FAMILY, FAMILY_V6]);
    slow(&mut manager, true);
    let mut wire = HashMap::new();
    apply_wire(&mut writer, &mut wire);
    assert_eq!(wire.len(), 1, "only the IPv6 route is outside the hold");
    manager.pending_group_admitted.set_test_peer_limit(0);
    slow(&mut manager, false);
    assert!(manager.grouped_member_of(observer()).is_some());
    assert_eq!(stored_receipt(&manager), Some([0, 1, 0, 0, 0, 1, 0, 0]));
    let host = Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, 1), 32);
    for step in 0..3 {
        match step {
            0 => inject_host(&mut manager, host),
            1 => routes(&mut manager, vec![received(live(3), 100)], vec![]),
            _ => routes(&mut manager, vec![], vec![(live(2), 0)]),
        }
        manager.distribute_resync_request();
        apply_wire(&mut writer, &mut wire);
        let rows = |v6| {
            wire.keys()
                .filter(|key| matches!(key.0, Prefix::V6(_)) == v6)
                .count()
        };
        assert_eq!([rows(false), rows(true)], [[1, 1], [1, 2], [1, 1]][step]);
        assert!(
            stored_receipt(&manager)
                .is_none_or(|receipt| receipt[..2] == [rows(false), rows(true)]),
            "step {step}: {:?}",
            stored_receipt(&manager)
        );
    }
    assert!(manager.selection_deferred(FAMILY), "IPv4 is still held");
}

/// A shared cohort transition sends its rows past the per-member commit, so
/// it clears a stored receipt itself. The moved member joined the source
/// group with a refused capture, and the new policy adds a local host.
#[test]
fn shared_cohort_move_clears_a_receipt_it_cannot_count() {
    use super::update_groups::batch_replacements;
    let sibling = Ipv4Addr::new(192, 0, 2, 93);
    let [sent, denied] = [1, 2].map(|n| Ipv4Prefix::new(Ipv4Addr::new(198, 51, 100, n), 32));
    let mut manager = manager_with_dormant_waiter();
    let _source = register(&mut manager, SOURCE, 91, vec![]);
    let mut sibling_writer = register(&mut manager, sibling, 93, vec![FAMILY]);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    let mut writer = register(&mut manager, OBSERVER, 92, vec![FAMILY]);
    slow(&mut manager, true);
    for peer in [observer(), peer_v4(sibling)] {
        let (reply, mut result) = oneshot::channel();
        manager.handle_update(RibUpdate::ReplacePeerExportPolicy {
            peer,
            expected_registration: None,
            export_policy: Some(deny_prefixes_chain(&[Prefix::V4(denied)])),
            reply,
        });
        result.try_recv().unwrap().unwrap();
    }
    inject_host(&mut manager, sent);
    inject_host(&mut manager, denied);
    let mut wire = HashMap::new();
    apply_wire(&mut writer, &mut wire);
    assert_eq!(wire.len(), 1);
    manager.pending_group_admitted.set_test_peer_limit(0);
    slow(&mut manager, false);
    apply_wire(&mut writer, &mut wire);
    while sibling_writer.try_recv().is_ok() {}
    assert_eq!(stored_receipt(&manager), Some([1, 0, 0, 0, 1, 0, 1, 0]));
    let cohort = [observer(), peer_v4(sibling)];
    assert_eq!(
        manager.grouped_member_of(cohort[0]),
        manager.grouped_member_of(cohort[1])
    );

    let open = super::update_groups::community_chain(0x0002_0002);
    manager
        .apply_export_policy_replacements_synchronously(batch_replacements(&cohort, &open))
        .unwrap();
    let transition = manager.authoritative_transition_receipts.last().unwrap();
    assert_eq!(transition.shared_members, 2, "the shared path moved both");
    apply_wire(&mut writer, &mut wire);
    assert_eq!(wire.len(), 2);
    assert!(manager.selection_deferred(FAMILY));
    assert!(
        stored_receipt(&manager).is_none_or(|receipt| receipt[0] == 2),
        "{:?}",
        stored_receipt(&manager)
    );
}

/// The paced shared transition also sends past the per-member commit. No
/// known schedule brings a stored receipt this far, so the test stores one.
#[test]
fn paced_shared_transition_clears_a_stored_receipt() {
    use crate::update::ExportPolicyCohortOutcome;
    let mut manager = manager_with_dormant_waiter();
    let _source = register(&mut manager, SOURCE, 91, vec![]);
    let sibling = Ipv4Addr::new(192, 0, 2, 93);
    let mut sibling_writer = register(&mut manager, sibling, 93, vec![FAMILY]);
    let mut writer = register(&mut manager, OBSERVER, 92, vec![FAMILY]);
    let prefix = Prefix::V4(Ipv4Prefix::new(Ipv4Addr::new(203, 0, 113, 0), 24));
    routes(&mut manager, vec![received(prefix, 100)], vec![]);
    while sibling_writer.try_recv().is_ok() {}
    let mut wire = HashMap::new();
    apply_wire(&mut writer, &mut wire);
    manager.set_initial_group_admitted_counts(observer(), [1, 0, 0, 0, 1, 0, 0, 0]);

    let (reply, mut result) = oneshot::channel();
    manager.handle_update(RibUpdate::ReplacePeerExportPolicies {
        preparation: None,
        replacements: super::update_groups::batch_replacements(
            &[observer(), peer_v4(sibling)],
            &super::update_groups::community_chain(0x0002_0002),
        ),
        reply,
    });
    super::lifecycle::finish_clean_transition(&mut manager);
    assert_eq!(
        result.try_recv().unwrap().unwrap(),
        ExportPolicyCohortOutcome::Committed
    );
    apply_wire(&mut writer, &mut wire);
    assert_eq!(wire[&(prefix, 0)].communities(), [0x0002_0002]);
    assert_eq!(stored_receipt(&manager), None);
}

/// A selection hold starts while a client holds two IPv6 routes, and its
/// admission record is refused. The receipt of the hold still counts both, also
/// after the group lost one of them or the client left the group. A lower limit
/// must not pass while the client's set is being rebuilt.
#[test]
fn a_low_limit_during_a_rebuild_is_checked_against_the_receipt() {
    let mut accepted = Vec::new();
    for (left, removed, shrunk) in [false, true]
        .into_iter()
        .flat_map(|left| [false, true].map(|removed| (left, removed)))
        .flat_map(|(left, removed)| [false, true].map(|shrunk| (left, removed, shrunk)))
    {
        let what = format!("left={left} removed={removed} shrunk={shrunk}");
        let mut manager = manager_with_dormant_waiter();
        let _source = register(&mut manager, SOURCE, 91, vec![]);
        let mut writer = register(&mut manager, OBSERVER, 92, vec![FAMILY, FAMILY_V6]);
        let mut wire = HashMap::new();
        let row = |n| v6(Ipv6Addr::new(0x2001, 0xdb8, n, 0, 0, 0, 0, 0), 64);
        let sent = vec![received(row(1), 100), received(row(2), 100)];
        routes(&mut manager, sent, vec![]);
        apply_wire(&mut writer, &mut wire);
        assert_eq!(wire.len(), 2);
        manager.pending_group_admitted.set_test_peer_limit(0);
        let _waiter = connect(&mut manager, WAITER, 64, true, false);
        let full = super::outbound_prefix_limits::fill_writer(&manager, observer());
        if shrunk {
            routes(&mut manager, vec![], vec![(row(1), 0)]);
        } else {
            routes(&mut manager, vec![received(row(3), 100)], vec![]);
        }
        let edit = |manager: &mut RibManager, txn, limit| {
            prepare(
                manager,
                txn,
                limit_config(&[(observer(), None, limit)], &[]),
            )
            .map(|()| apply(manager, txn, true).unwrap())
        };
        edit(&mut manager, 1, Some(5)).unwrap();
        if removed {
            edit(&mut manager, 2, None).unwrap();
        }
        if left {
            slow(&mut manager, true);
        }
        assert_eq!(manager.grouped_member_of(observer()).is_none(), left);
        if edit(&mut manager, 3, Some(1)).is_ok() {
            accepted.push(what.clone());
        }
        drop(full);
        manager.handle_update(RibUpdate::EndOfRib {
            peer: peer_v4(WAITER),
            session_id: u64::from(WAITER.octets()[3]),
            afi: FAMILY.0,
            safi: FAMILY.1,
        });
        for _ in 0..8 {
            drain_unicast_release(&mut manager);
            manager.resync_dirty_peers_bounded();
            while let Ok(update) = writer.try_recv().map(delivered) {
                // Without a record, a withdrawal can go out twice.
                for key in update.unicast_withdrawals() {
                    wire.remove(key);
                }
                let rows = update.announce.iter();
                wire.extend(rows.map(|row| ((row.prefix, row.path_id), row.clone())));
            }
        }
        if !accepted.contains(&what) {
            assert_eq!(wire.len(), if shrunk { 1 } else { 3 }, "{what}");
        }
        assert!(!manager.outbound_limit_recovery_pending(), "{what}");
    }
    assert!(accepted.is_empty(), "limit 1 for two held: {accepted:#?}");
}
