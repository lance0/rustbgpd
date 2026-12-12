//! Wire admission for an unheld family when its sibling lacks a GR hold proof.

use std::collections::HashMap;

use super::outbound_prefix_limits::{apply, limit_config, prepare};
use super::selection_deferral_dirty_rtbh::{
    WAITER, apply_wire, connect, manager_with_dormant_waiter,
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

#[test]
fn selection_deferral_dirty_unheld_family_waits_for_a_refused_proof_hold_release() {
    let (mut manager, mut writer, mut wire, received_v6, _waiter) = fixture(None);
    apply_wire(&mut writer, &mut wire);
    assert_eq!(wire[&(received_v6, 0)].local_pref(), 100);

    // IPv6's own best path changes while the receiver's writer is full. The
    // refused proof cannot name the changed key, so the body stays owed.
    let full = manager.outbound_peers[&observer()].clone();
    let occupied: Vec<_> = std::iter::from_fn(|| full.clone().try_reserve_owned().ok()).collect();
    assert!(!occupied.is_empty(), "the receiver writer is full");
    routes(&mut manager, vec![received(received_v6, 200)], vec![]);
    drop(occupied);
    manager.distribute_scoped_resync([observer()], HashMap::new(), false);
    apply_wire(&mut writer, &mut wire);
    assert_eq!(
        wire[&(received_v6, 0)].local_pref(),
        100,
        "the missed IPv6 body must wait for the refused peer-wide proof"
    );

    release(&mut manager, &mut writer, &mut wire);
    assert_eq!(
        wire[&(received_v6, 0)].local_pref(),
        200,
        "release delivers the IPv6 body that waited"
    );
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
/// joins a group whose capture is refused. Keeping a receipt would park its
/// resync, and a parked resync cannot send the IPv6 body its full writer
/// missed, so the join takes none and IPv6 goes out inside the hold.
#[test]
fn refused_group_join_does_not_park_a_family_outside_the_hold() {
    let mut manager = manager_with_dormant_waiter();
    let _source = register(&mut manager, SOURCE, 91, vec![]);
    let _waiter = connect(&mut manager, WAITER, 64, true, false);
    assert!(manager.selection_deferred(FAMILY));
    let slow = |manager: &mut RibManager, slow| {
        manager.handle_update(RibUpdate::PeerSlowState {
            peer: observer(),
            session_id: 92,
            slow,
        });
    };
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
    assert_eq!(manager.initial_group_admitted_counts(observer()), None);
}
